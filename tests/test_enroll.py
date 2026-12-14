"""Exercise registration and immutable build input resolution without cloud or Docker."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from trusted_build import plan
from trusted_build.enroll import enroll, resolve_local
from trusted_build.trial import git


class Enrollment(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.settings = {
            "organization": "northwind-labs",
            "owner_id": 71000,
            "project": "northwind-builds",
            "number": "71000001",
            "registry_revision": "a" * 40,
        }
        self.bindings = [
            {
                "repository": f"northwind-labs/{name}",
                "repositoryId": number,
                "name": name,
                "profile": profile,
                "domain": domain,
                "ownerGroup": domain + "-engineering",
                "registryRevision": "a" * 40,
                "registrationRevision": number[-1] * 40,
                "reviewTeam": domain + "-review",
                "environments": ["development", "staging", "production"],
            }
            for name, number, profile, domain in (
                ("booking-api", "71001", "http", "booking"),
                ("confirmation-worker", "71002", "worker", "messaging"),
            )
        ]
        self.index = enroll(self.bindings, **self.settings)
        self.path = self.root / "registrations.json"
        self.path.write_text(json.dumps(self.index))

    def source(self, binding):
        source = self.root / binding["name"]
        source.mkdir()
        git(source, "init", "-q", "-b", "main")
        (source / "workload.yaml").write_text(
            f"name: {binding['name']}\ndomain: {binding['domain']}\nruntime: {binding['profile']}\n"
            'build: {language: python, version: "3.13"}\ndependencies: []\n'
        )
        entry = "server.py" if binding["profile"] == "http" else "main.py"
        (source / entry).write_bytes(b"print('committed')")
        git(source, "add", ".")
        git(source, "commit", "-qm", "Trial application")
        (source / entry).write_bytes(b"print('uncommitted')")
        return {
            "owner_id": self.settings["owner_id"],
            "source": source,
            "revision": git(source, "rev-parse", "HEAD"),
            "workflow_revision": "e" * 40,
            "context": self.root / ("context-" + binding["name"]),
        }

    def test_both_profiles_use_registered_source_and_owner(self):
        self.assertEqual(self.index, enroll(self.bindings[::-1], **self.settings))
        for binding, recipe, entry in zip(
            self.bindings, ("http", "task"), ("server.py", "main.py"), strict=True
        ):
            with self.subTest(entry=entry):
                args = self.source(binding)
                path, info = resolve_local(self.path, binding, **args)
                self.assertEqual(path.name, f"python-3.13-{recipe}.Dockerfile")
                self.assertEqual(info["source"], args["revision"])
                self.assertEqual(info["repositoryId"], binding["repositoryId"])
                self.assertEqual(
                    info["builder"],
                    "northwind-labs/platform-workflows/.github/workflows/publish.yml@"
                    + "e" * 40,
                )
                self.assertEqual(
                    (args["context"] / entry).read_bytes(), b"print('committed')"
                )

    def test_reject_conflicting_or_untrusted_bindings(self):
        first, second = self.bindings
        for change in (
            {"repositoryId": first["repositoryId"]},
            {"repository": first["repository"], "name": first["name"]},
            {"repository": "another-team/confirmation-worker"},
            {"domain": first["domain"]},
            {"repositoryId": "0"},
            {"ownerGroup": ""},
            {"registryRevision": "b" * 40},
            {"registrationRevision": "main"},
            {"profile": "unknown"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                enroll([first, second | change], **self.settings)
        for change in (
            {"owner_id": False},
            {"registry_revision": "main"},
            {"number": "0"},
            {"project": "!"},
            {"organization": "another-org"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                enroll(self.bindings, **(self.settings | change))
        with self.assertRaises(ValueError):
            enroll([], **self.settings)

    def test_reject_changed_binding_and_mismatched_sources(self):
        first, second = self.bindings
        args = self.source(first)
        for key in (
            "ownerGroup",
            "domain",
            "profile",
            "repository",
            "repositoryId",
            "name",
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                resolve_local(self.path, first | {key: second[key]}, **args)
        for change in (
            {"owner_id": 72},
            {"workflow_revision": "main"},
            {"revision": "a" * 40},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                resolve_local(self.path, first, **(args | change))
        with self.assertRaisesRegex(ValueError, "Registration mismatch"):
            resolve_local(self.path, first, **self.source(second))

    def test_local_installation_cannot_supply_hosted_authority(self):
        first = self.bindings[0]
        with (
            patch.object(plan, "ROOT", self.root),
            self.assertRaisesRegex(ValueError, "registration format or scope"),
        ):
            plan.installation(first["repository"], first["repositoryId"], "71000")
        args = self.source(first)
        self.path.write_text(json.dumps(self.index | {"scope": "hosted"}))
        with self.assertRaisesRegex(ValueError, "registration format or scope"):
            resolve_local(self.path, first, **args)
        self.path.write_text('{"scope":"local-only","scope":"local-only"}')
        with self.assertRaisesRegex(ValueError, "Ambiguous mapping"):
            resolve_local(self.path, first, **args)
