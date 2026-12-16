"""Exercise the publisher, broker, registry readback and independent custody with local identities."""

import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import jwt
import yaml
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from flow_fixture import pack, setup

from trusted_build import archive, bundle, plan, provenance, request_signature, signer
from trusted_build import authority as auth


class BrokerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.issuer = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.policy, self.claims, self.record, self.expected, self.pem = setup(self.key)
        self.db = self.path / "requests.db"
        signer.ledger(self.db, initialize=True).close()
        self.fake(signer, "jwk", return_value=self.issuer.public_key())

    def fake(self, obj, fn, **kwargs):
        m = patch.object(obj, fn, **kwargs)
        self.addCleanup(m.stop)
        return m.start()

    def token(self, **overrides):
        return jwt.encode(self.claims | overrides, self.issuer, algorithm="RS256")

    def call(self, record=None, **overrides):
        return signer.issue(
            self.policy, self.token(**overrides), record or self.record, self.db
        )

    def test_reject_invalid_jwt_and_caller(self):
        for key, value in {
            "aud": "other",
            "iss": "https://example.org",
            "exp": 1,
            "ref": "refs/heads/staging",
            "repository_id": "9999",
            "repository_owner": "unknown",
            "repository_owner_id": "112",
            "repository": "atlas/foreign",
            "repository_visibility": "public",
            "job_workflow_sha": "b" * 40,
            "job_workflow_ref": "main",
            "event_name": "pull_request",
            "runner_environment": "self-hosted",
            "sha": "0" * 40,
            "run_id": "0",
            "run_attempt": "3",
            "jti": "",
        }.items():
            with self.subTest(key=key), self.assertRaises((ValueError, jwt.PyJWTError)):
                self.call(**{key: value})
        with self.assertRaises(jwt.PyJWTError):
            signer.authenticate(
                jwt.encode(self.claims, "x" * 64, algorithm="HS256"), self.policy
            )
        with self.assertRaises(ValueError):
            auth.parse(b'{"repository_id":"1","repository_id":"2"}')

    def test_never_sign_unknown_evidence_or_disagreeing_identity(self):
        signing = self.fake(signer, "sign")
        for change in (
            {"source": "9" * 40},
            {"digest": "main"},
            {"builder": "unknown"},
            {"image": "unregistered"},
            {"authority": {}},
            {"profile": "worker"},
            {"ownerGroup": "other"},
            {"repositoryId": "5000"},
            {"architecture": "arm64"},
            {"bases": []},
            {"language": "custom"},
            {"tag": "latest"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.call(self.record | change)
        signing.assert_not_called()

    def test_no_replay_after_failed_registry_or_duplicate_attempt(self):
        self.fake(auth, "github_evidence")
        lookup = self.fake(
            auth, "registry_evidence", side_effect=ValueError("Different manifest")
        )
        signing = self.fake(signer, "sign")
        with self.assertRaisesRegex(ValueError, "Different manifest"):
            self.call()
        for overrides in ({}, {"jti": "replacement-jti"}):
            with self.assertRaises(sqlite3.IntegrityError):
                self.call(**overrides)
        lookup.assert_called_once()
        signing.assert_not_called()
        with self.assertRaises(FileExistsError):
            signer.ledger(self.db, initialize=True)

    def test_native_enrollment_never_enters_team_signer(self):
        with self.assertRaises(ValueError):
            signer.authenticate(self.token(), setup(self.key, "github-native")[0])

    def test_service_does_not_log_or_return_provider_errors(self):
        self.fake(auth, "load", return_value=self.policy)
        self.fake(signer, "preflight")
        self.fake(signer, "issue", side_effect=ValueError("sensitive provider detail"))
        statuses = []
        with patch.dict(
            os.environ, PF_SIGNING_POLICY="fixture", PF_SIGNING_LEDGER="fixture"
        ):
            service = signer.application()
            out = service(
                {
                    "REQUEST_METHOD": "POST",
                    "PATH_INFO": "/v1/sign",
                    "CONTENT_TYPE": "application/json",
                    "CONTENT_LENGTH": "2",
                    "HTTP_AUTHORIZATION": "Bearer secret",
                    "wsgi.input": io.BytesIO(b"{}"),
                },
                lambda status, _: statuses.append(status),
            )
        self.assertEqual(statuses, ["403 Forbidden"])
        self.assertNotIn(b"sensitive", out[0])
        self.assertNotIn(b"secret", out[0])

    def test_no_verify_from_an_unapproved_key_or_provider(self):
        with self.assertRaises(ValueError):
            bundle.check_key(
                self.policy.signing, setup(ec.generate_private_key(ec.SECP256R1()))[4]
            )
        proof = {
            "claims": self.claims,
            "iss": auth.ISSUER,
            "signing": self.policy.signing,
            "jtiSHA256": "a" * 64,
        }
        with self.assertRaises(ValueError):
            auth.check_binding(
                proof, setup(self.key, "gcp-kms")[0].signing, self.claims
            )

    def test_reusable_workflow_permissions_are_distinct(self):
        jobs = {}
        for filename in ("publish.yml", "publish-native.yml"):
            spec = yaml.load(
                (plan.ROOT / ".github/workflows" / filename).read_text(),
                Loader=yaml.BaseLoader,
            )
            self.assertEqual(spec["env"]["PF_CONTROL_WORKFLOW"], filename)
            steps = spec["jobs"]["publish"]
            self.assertEqual(spec["jobs"]["build"]["permissions"], {"contents": "read"})
            self.assertIn(
                "/" + filename + "@", spec["jobs"]["resolve"]["steps"][0]["run"]
            )
            jobs[filename] = steps
        team = jobs["publish.yml"]
        self.assertNotIn("attestations", team["permissions"])
        self.assertNotIn("actions/attest@", str(team))
        self.assertIn("trusted_build.request_signature", str(team))
        self.assertEqual(
            jobs["publish-native.yml"]["permissions"]["attestations"], "write"
        )
        self.assertIn("actions/attest@", str(jobs["publish-native.yml"]))

    def test_validated_attempt_evidence(self):
        owner = {"id": 111, "login": "atlas"}
        run = {
            "event": "push",
            "head_branch": "main",
            "head_sha": self.claims["sha"],
            "id": 9801,
            "run_attempt": 2,
            "repository": {
                "owner": owner,
                "full_name": "atlas/record-api",
                "id": 6001,
                "private": True,
            },
            "status": "completed",
            "conclusion": "success",
            "referenced_workflows": [
                {"path": self.record["builder"], "sha": self.policy.sha}
            ],
        }
        auth.attempt_data(run, self.claims, completed=True)
        for bad in (
            {"status": "in_progress"},
            {"conclusion": "failure"},
            {"run_attempt": 1},
            {"id": 12},
            {"head_sha": "1" * 40},
            {"referenced_workflows": []},
            {"head_branch": "next"},
            {"referenced_workflows": run["referenced_workflows"] * 2},
        ):
            with self.assertRaises(ValueError):
                auth.attempt_data(run | bad, self.claims, completed=True)
        with self.assertRaises(ValueError):
            auth.attempt_data(run, self.claims, completed=False)

    def test_full_private_handoff(self):
        for provider in ("openbao", "gcp-kms"):
            with self.subTest(provider=provider):
                self.handoff(provider)

    def handoff(self, provider):
        policy, claims, record, expected, public = setup(self.key, provider)
        root = self.path / provider
        folder = root / "candidate"
        folder.mkdir(mode=0o700, parents=True)
        db = root / "ledger.db"
        root.chmod(0o700)
        signer.ledger(db, initialize=True).close()
        (folder / "predicate.json").write_bytes(provenance.canonical(record))
        (folder / "findings.json").write_bytes(b"scan")
        (folder / "image.spdx.json").write_bytes(b"sbom")
        run_key = ed25519.Ed25519PrivateKey.generate()
        env = {
            "RUNNER_TEMP": str(root),
            "GITHUB_SHA": expected["source"],
            "GITHUB_RUN_ID": "9801",
            "GITHUB_RUN_ATTEMPT": "2",
            "CONTROL_SHA": policy.sha,
            "CONTROL_ID": "8008",
            "PF_SIGNING_PUBLIC_KEY": public.decode(),
            "ACTIONS_ID_TOKEN_REQUEST_URL": "https://test.actions.githubusercontent.com/token?x=1",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic",
        }
        statuses = []

        def response(status, _headers):
            statuses.append(status)

        def exchange(url, token, data=None):
            if data is None:
                self.assertEqual(
                    parse_qs(urlsplit(url).query)["audience"],
                    [policy.signing["endpoint"]],
                )
                return json.dumps(
                    {"value": jwt.encode(claims, self.issuer, algorithm="RS256")}
                ).encode()
            self.assertEqual(url, policy.signing["endpoint"])
            return service(
                {
                    "REQUEST_METHOD": "POST",
                    "PATH_INFO": "/v1/sign",
                    "CONTENT_TYPE": "application/json",
                    "HTTP_AUTHORIZATION": "Bearer " + token,
                    "CONTENT_LENGTH": str(len(data)),
                    "wsgi.input": io.BytesIO(data),
                },
                response,
            )[0]

        with (
            patch.dict(
                os.environ, PF_SIGNING_POLICY="trial", PF_SIGNING_LEDGER=str(db)
            ),
            patch.object(auth, "load", return_value=policy),
            patch.object(auth, "github_evidence") as gh,
            patch.object(auth, "registry_evidence", return_value=b"manifest"),
            patch.object(signer, "preflight"),
            patch.object(request_signature, "exchange", side_effect=exchange),
            patch.object(
                request_signature.managed,
                "installed",
                return_value=policy.row("atlas/record-api", "6001"),
            ),
            patch.object(
                signer,
                "sign",
                side_effect=lambda statement, p: pack(statement, self.key, p.signing),
            ),
        ):
            service = signer.application()
            health = auth.parse(
                service({"REQUEST_METHOD": "GET", "PATH_INFO": "/v1/health"}, response)[
                    0
                ]
            )
            self.assertEqual(health["provider"], provider)
            path = request_signature.request(env)
            self.assertEqual(statuses, ["200 OK", "200 OK"])
            args = folder, path, expected, run_key, root / "protected"
            opts = {
                "policy": policy,
                "run_id": "9801",
                "attempt": "2",
                "public_pem": public,
            }
            for change in ({"attempt": "3"}, {"run_id": "123"}, {"public_pem": None}):
                with self.assertRaises(ValueError):
                    archive.archive(*args, **(opts | change))
            gh.side_effect = ValueError("failed run")
            with self.assertRaisesRegex(ValueError, "failed run"):
                archive.archive(*args, **opts)
            self.assertFalse((root / "protected").exists())
            gh.side_effect = None
            proof = archive.archive(*args, **opts)
            self.assertEqual(
                provenance.verify(proof, run_key.public_key(), expected), expected
            )
            self.assertEqual(archive.archive(*args, **opts), proof)
            self.assertEqual(
                [call.kwargs["completed"] for call in gh.call_args_list],
                [False, True, True, True],
            )
            (folder / "image.spdx.json").write_bytes(b"modified")
            with self.assertRaises(ValueError):
                archive.archive(*args, **opts)

    def test_protection_readback_excludes_bypass_and_weak_rules(self):
        reviews = {
            "required_approving_review_count": 1,
            "dismiss_stale_reviews": True,
            "require_code_owner_reviews": True,
            "require_last_push_approval": True,
        }
        checks = {"strict": True, "checks": [{"context": "verify", "app_id": 15368}]}
        rules = {
            "enforce_admins": {"enabled": True},
            "allow_force_pushes": {"enabled": False},
            "allow_deletions": {"enabled": False},
            "required_pull_request_reviews": reviews,
            "required_status_checks": checks,
        }
        auth.protection(rules, "verify")
        for edit in (
            {"enforce_admins": {"enabled": False}},
            {
                "required_pull_request_reviews": reviews
                | {"bypass_pull_request_allowances": {"users": [123]}}
            },
            {"required_status_checks": checks | {"strict": False}},
        ):
            with self.assertRaises(ValueError):
                auth.protection(rules | edit, "verify")
        with self.assertRaises(ValueError):
            auth.protection(rules, "verify registered builds")

    def test_only_recent_offline_capability_check_and_matching_public_key_are_healthy(
        self,
    ):
        pem = self.path / "public.pem"
        pem.write_bytes(self.pem)
        reader = self.path / "reader"
        reader.write_bytes(b"temporary")
        reader.chmod(0o600)
        with (
            patch.dict(
                os.environ,
                PF_RUN_TOKEN_FILE=str(reader),
                PF_SIGNING_PUBLIC_KEY_FILE=str(pem),
            ),
            patch.object(signer, "sign") as sign,
        ):
            with self.assertRaises(ValueError):
                signer.preflight(self.policy, self.db, probe=False)
            signer.preflight(self.policy, self.db)
            signer.preflight(self.policy, self.db, probe=False)
            with (
                patch.object(signer.time, "time", return_value=1),
                self.assertRaises(ValueError),
            ):
                signer.preflight(self.policy, self.db, probe=False)
            pem.write_bytes(setup(ec.generate_private_key(ec.SECP256R1()))[4])
            with self.assertRaises(ValueError):
                signer.preflight(self.policy, self.db, probe=False)
            sign.assert_called_once()
