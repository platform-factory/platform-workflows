"""Test a temporary signed private registration without credentials or publication."""

import json
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from trusted_build import managed, plan, trial


class Managed(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "control"
        self.root.mkdir()
        trial.git(self.root, "init", "-q", "-b", "main")
        self.binding = {
            "domain": "ledger",
            "name": "record-api",
            "profile": "http",
            "repository": "atlas/record-api",
            "repositoryId": "6001",
            "registryRevision": "d" * 40,
            "registrationRevision": "a" * 40,
            "ownerGroup": "ledger-team",
            "reviewTeam": "ledger-review",
            "environments": ["development"],
        }
        self.config = {
            "organization": "atlas",
            "owner_id": 111,
            "project": "atlas-images",
            "number": "123123",
            "registry_revision": "d" * 40,
            "workflow_id": "8008",
            "signing": {
                "provider": "openbao",
                "endpoint": "https://sign.atlas.example/v1/sign",
                "keyRef": "openbao://atlas",
                "keySHA256": "a" * 64,
            },
            "valid_from": "2026-10-01T00:00:00Z",
            "expires": "2027-10-01T00:00:00Z",
        }
        self.candidate = managed.enrollment([self.binding], **self.config)
        self.now = datetime(2026, 12, 1, tzinfo=UTC)

    def sign(self):
        key = self.root.parent / "registrar"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True
        )
        (self.root / "registrar.allowed_signers").write_text(
            "pf-registrar " + key.with_suffix(".pub").read_text()
        )
        manifest = self.root / "registrations.json"
        manifest.write_text(json.dumps(self.candidate))
        subprocess.run(
            [
                "ssh-keygen",
                "-q",
                "-Y",
                "sign",
                "-n",
                managed.PURPOSE,
                "-f",
                str(key),
                str(manifest),
            ],
            check=True,
        )
        trial.git(self.root, "add", ".")
        trial.git(self.root, "commit", "-qm", "Signed synthetic registration")
        sha = trial.git(self.root, "rev-parse", "HEAD")
        return {
            "PF_CONTROL_WORKFLOW": "publish.yml",
            "GITHUB_REPOSITORY": "atlas/record-api",
            "GITHUB_REPOSITORY_ID": "6001",
            "GITHUB_REPOSITORY_OWNER_ID": "111",
            "GITHUB_REPOSITORY_OWNER": "atlas",
            "CONTROL_ID": "8008",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF": "refs/heads/main",
            "CONTROL_SHA": sha,
            "APPROVED_WORKFLOW_SHA": sha,
        }

    def test_requires_a_signed_immutable_approved_index(self):
        env = self.sign()
        row = managed.reviewed(self.root, env, self.now)
        self.assertEqual(row["repositoryId"], "6001")
        self.assertEqual(
            plan.workflow(row), "atlas/platform-workflows/.github/workflows/publish.yml"
        )
        for field, value in (
            ("GITHUB_REPOSITORY", "atlas/another"),
            ("GITHUB_REPOSITORY", "other/record-api"),
            ("GITHUB_REPOSITORY_ID", "9999"),
            ("GITHUB_REPOSITORY_OWNER_ID", "99"),
            ("GITHUB_REPOSITORY_OWNER", "other"),
            ("GITHUB_EVENT_NAME", "pull_request"),
            ("CONTROL_ID", "123"),
            ("APPROVED_WORKFLOW_SHA", "e" * 40),
            ("GITHUB_REF", "refs/heads/topic"),
            ("PF_CONTROL_WORKFLOW", "publish-native.yml"),
            ("CONTROL_SHA", "main"),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                managed.reviewed(self.root, env | {field: value}, self.now)
        for when in (
            datetime(2026, 9, 1, tzinfo=UTC),
            datetime(2027, 10, 1, tzinfo=UTC),
        ):
            with self.assertRaises(ValueError):
                managed.reviewed(self.root, env, when)
        (self.root / "registrations.json").write_text(json.dumps(self.candidate) + " ")
        with self.assertRaises(ValueError):
            managed.reviewed(self.root, env, self.now)
        trial.git(self.root, "commit", "-qam", "Changed after signing")
        sha = trial.git(self.root, "rev-parse", "HEAD")
        with self.assertRaisesRegex(ValueError, "signature"):
            managed.reviewed(
                self.root,
                env | {"APPROVED_WORKFLOW_SHA": sha, "CONTROL_SHA": sha},
                self.now,
            )

    def test_unchanged_empty_release_is_valid_but_inactive(self):
        manifest = self.root / "registrations.json"
        manifest.write_text('{"version":1,"registrations":[]}')
        trial.git(self.root, "add", ".")
        trial.git(self.root, "commit", "-qm", "Disabled")
        sha = trial.git(self.root, "rev-parse", "HEAD")
        self.assertIsNone(
            managed.verify_index(self.root, sha, self.now, allow_empty=True)
        )
        with self.assertRaises(ValueError):
            managed.verify_index(self.root, sha, self.now)
        manifest.write_text(json.dumps(self.candidate))
        with self.assertRaises(ValueError):
            managed.verify_index(self.root, sha, self.now, allow_empty=True)

    def test_local_missing_and_cross_owner_inputs_rejected(self):
        for invalid in (
            self.candidate,
            self.candidate["registrations"],
            [],
            [self.binding] * 2,
            [self.binding | {"repository": "wrong/record-api"}],
            [self.binding | {"repositoryId": "8008"}],
        ):
            with self.assertRaises(ValueError):
                managed.enrollment(invalid, **self.config)
        with self.assertRaises(ValueError):
            managed.validate({"version": 1, "registrations": []})
        for change in (
            {"version": 1},
            {"version": 2},
            {"signing": dict(self.config["signing"], provider="github-native")},
            {"scope": "local-only"},
            {"workflowRepositoryId": "0"},
            {"validFrom": "2029-01-01T00:00:00Z"},
        ):
            with self.assertRaises(ValueError):
                managed.validate(self.candidate | change)
