import tempfile
import unittest
from base64 import b64encode
from pathlib import Path
from unittest.mock import Mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from trusted_build.examples import fixture
from trusted_build.plan import digest
from trusted_build.provenance import canonical, seal
from trusted_build.remediate import Queue, authorization
from trusted_build.repair import patch_package


class Fixes(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.db = Path(temporary.name) / "index.sqlite"
        self.queue = Queue(self.db)
        self.addCleanup(self.queue.close)
        self.authority = Ed25519PrivateKey.generate()
        self.custodian = Ed25519PrivateKey.generate()
        self.binding = {
            "domain": "orders",
            "name": "hello-world",
            "ownerGroup": "orders-team",
            "repositoryId": "10001",
            "repository": "example/hello-world",
            "registryRevision": "8" * 40,
            "environments": ["development", "staging"],
        }
        self.raw = canonical(
            {
                "results": [
                    {"packages": [{"package": {"purl": "pkg:nuget/Example@1.0.0"}}]}
                ]
            }
        )
        self.packet, self.signer, self.expected = fixture(scanDigest=digest(self.raw))
        self.custody = {
            "build_key": self.custodian.public_key(),
            "expected": {
                k: self.packet["record"][k]
                for k in (
                    "image",
                    "candidateImage",
                    "recipe",
                    "builder",
                    "registryRevision",
                )
            },
            "test": True,
        }
        self.base = {
            "finding": "test",
            "kind": "platform",
            "affected": "sha256:" + "0" * 64,
            "replacement": "sha256:" + "1" * 64,
        }
        self.register()

    def register(self, environment="development"):
        self.queue.register(
            environment,
            self.binding,
            self.packet,
            self.signer,
            self.expected,
            self.raw,
            test=True,
        )

    def permission(self, key):
        signature = self.authority.sign(authorization(self.queue.work(key), 120))
        return {"signature": b64encode(signature).decode(), "expires": 120}

    def dispatch(self, key, worker, **changes):
        return self.queue.dispatch(
            key,
            self.permission(key),
            self.authority.public_key(),
            60,
            worker,
            **(self.custody | changes),
        )

    def outcome(self, job):
        is_package = job["kind"] == "dependency"
        record = dict(self.packet["record"], digest=digest(b"candidate"))
        report = self.raw
        if is_package:
            record["source"] = "e" * 40
            purl = job["affected"].split("@")[0] + "@" + job["replacement"]
            report = canonical(
                {
                    "nuget": {
                        "report": {
                            "results": [{"packages": [{"package": {"purl": purl}}]}]
                        }
                    }
                }
            )
        else:
            record["bases"] = ["registry.example/sdk@" + job["replacement"]]
        record.update(scanDigest=digest(report), inventoryDigest=digest(b"inventory"))
        return {
            "source": job["source"],
            "testedSource": record["source"],
            "replacement": job["replacement"],
            "tested": True,
            "artifact": record["digest"],
            "receipt": seal(record, self.custodian, test=True),
            "scan": report,
            "inventory": b"inventory",
        }

    def test_repeated_events_share_job_across_environments(self):
        self.register("staging")
        (key,) = self.queue.observe(**self.base)
        self.assertEqual(self.queue.observe(**self.base), [key])
        worker = Mock(side_effect=self.outcome)
        self.assertEqual(self.dispatch(key, worker), "tested")
        self.assertEqual(self.dispatch(key, worker), "tested")
        worker.assert_called_once()
        with self.assertRaises(ValueError):
            self.register("production")
        (event,) = self.queue.events()
        self.assertEqual(len(event["deployments"]), 2)
        other = Queue(self.db)
        self.addCleanup(other.close)
        self.assertEqual(other.status(key), "tested")

    def test_later_fix_requires_proposal_and_separate_approval(self):
        advisory = {
            "finding": "later",
            "affected": "pkg:nuget/Example@1.0.0",
            "kind": "dependency",
        }
        self.assertEqual(self.queue.observe(**advisory), [])
        (key,) = self.queue.observe(**advisory, replacement="2.0.0", major=True)
        self.assertTrue(self.queue.work(key)["requiresReview"])
        self.assertEqual(self.dispatch(key, self.outcome), "proposal")
        (event,) = self.queue.events()
        self.assertNotEqual(event["testedSource"], event["source"])
        self.assertEqual(event["inventoryDigest"], digest(b"inventory"))
        self.assertEqual(self.queue.observe(**dict(self.base, affected="missing")), [])

    def test_expiry_wrong_or_swapped_trigger_never_starts_build(self):
        (key,) = self.queue.observe(**self.base)
        (different,) = self.queue.observe(
            **dict(self.base, replacement=digest(b"other"))
        )
        worker = Mock()
        for approval, now, keypair in (
            (key, 120, self.authority),
            (different, 61, self.authority),
            (key, 60, Ed25519PrivateKey.generate()),
        ):
            with self.assertRaises(ValueError):
                self.queue.dispatch(
                    key,
                    self.permission(approval),
                    keypair.public_key(),
                    now,
                    worker,
                    **self.custody,
                )
        self.queue.retire("development/orders/hello-world")
        with self.assertRaises(ValueError):
            self.dispatch(key, worker)
        worker.assert_not_called()

    def test_failed_or_wrong_checkout_cannot_advance(self):
        for index, worker in enumerate(
            (
                lambda job: dict(self.outcome(job), source="a" * 40),
                lambda job: dict(self.outcome(job), tested=False),
                Mock(side_effect=RuntimeError("sensitive build output")),
            )
        ):
            (key,) = self.queue.observe(
                **dict(self.base, replacement=digest(str(index).encode()))
            )
            self.assertEqual(self.dispatch(key, worker), "failed")
            self.assertEqual(self.dispatch(key, self.outcome), "failed")
        events = list(self.queue.events())
        self.assertEqual(len(events), 3)
        self.assertTrue(all(event["owner"] == "orders-team" for event in events))
        self.assertNotIn("sensitive", str(events))

    def test_swapped_missing_and_untrusted_evidence_fail_closed(self):
        for index, change in enumerate(
            (
                {"inventory": b"wrong"},
                {"scan": b"wrong"},
                {"testedSource": "c" * 40},
                {"artifact": digest(b"other")},
                {"receipt": None},
                {"receipt": self.packet},
            )
        ):
            (key,) = self.queue.observe(
                **dict(self.base, replacement=digest(str(index).encode()))
            )
            self.assertEqual(
                self.dispatch(
                    key, lambda job, change=change: self.outcome(job) | change
                ),
                "failed",
            )
        (key,) = self.queue.observe(**self.base)
        with self.assertRaisesRegex(ValueError, "independent"):
            self.dispatch(key, self.outcome, build_key=self.authority.public_key())
        self.assertEqual(self.dispatch(key, self.outcome, test=False), "failed")
        self.assertTrue(all("artifact" not in event for event in self.queue.events()))

    def test_authenticated_but_uncorrected_component_fails(self):
        def unchanged(job):
            outcome = self.outcome(job)
            record = dict(
                outcome["receipt"]["record"], bases=self.packet["record"]["bases"]
            )
            record["scanDigest"] = digest(self.raw)
            return dict(
                outcome, receipt=seal(record, self.custodian, test=True), scan=self.raw
            )

        for advisory in (
            self.base,
            dict(
                self.base,
                kind="dependency",
                affected="pkg:nuget/Example@1.0.0",
                replacement="1.0.1",
            ),
        ):
            (key,) = self.queue.observe(**advisory)
            self.assertEqual(self.dispatch(key, unchanged), "failed")

    def test_new_target_rechecks_advisories_and_withdrawn_fix_stops(self):
        self.queue.retire("development/orders/hello-world")
        self.assertEqual(self.queue.observe(**self.base), [])
        (key,) = self.queue.register(
            "development",
            self.binding,
            self.packet,
            self.signer,
            self.expected,
            self.raw,
            test=True,
        )
        self.queue.observe(**dict(self.base, replacement=None))
        with self.assertRaisesRegex(ValueError, "Stale"):
            self.dispatch(key, self.outcome)

    def test_signature_and_dependency_hash_are_required(self):
        with self.assertRaisesRegex(ValueError, "Unregistered"):
            self.queue.register(
                "development",
                dict(self.binding, name="other"),
                self.packet,
                self.signer,
                self.expected,
                self.raw,
                test=True,
            )
        for signer, raw in ((fixture()[1], self.raw), (self.signer, b"{}")):
            with self.assertRaises(ValueError):
                self.queue.register(
                    "development",
                    self.binding,
                    self.packet,
                    signer,
                    self.expected,
                    raw,
                    test=True,
                )

    def test_fix_withdrawn_during_build_cannot_advance(self):
        (key,) = self.queue.observe(**self.base)

        def withdrawn(job):
            self.queue.observe(**dict(self.base, replacement=None))
            return self.outcome(job)

        self.assertEqual(self.dispatch(key, withdrawn), "failed")
        (event,) = self.queue.events()
        self.assertNotIn("artifact", event)
        self.assertEqual(event["reason"], "HistoricalReleaseChanged")

    def test_refuse_downgrade_and_unexpected_source_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "src").mkdir()
            project = path / "src/Api.csproj"
            project.write_text(
                '<Project><PackageReference Include="A" Version="1.0.0"/></Project>'
            )
            for version, fixed in [("1.0.0", "0.9.0"), ("1.1.0", "1.2.0")]:
                with self.assertRaises(ValueError):
                    patch_package(path, f"pkg:nuget/A@{version}", fixed)
            patch_package(path, "pkg:nuget/A@1.0.0", "2.0.0")
            self.assertIn('Version="2.0.0"', project.read_text())
