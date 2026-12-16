import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from flow_fixture import setup

from trusted_build.archive import PREDICATE, approved_manifest, archive
from trusted_build.examples import fixture
from trusted_build.provenance import verify


class Verification(unittest.TestCase):
    def test_missing_invalid_wrong_or_test_signatures(self):
        packet, key, binding = fixture()
        self.assertEqual(verify(packet, key, binding, test=True), packet["record"])
        with self.assertRaises(ValueError):
            verify(packet, key, binding)
        with self.assertRaises(ValueError):
            verify(packet, fixture()[1], binding, test=True)
        for change in (
            None,
            {},
            dict(packet, trust="managed"),
            dict(packet, signature="bad"),
        ):
            with self.assertRaises(ValueError):
                verify(change, key, binding, test=True)
        for field in binding:
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify(packet, key, dict(binding, **{field: "other"}), test=True)
        for field in packet["record"]:
            forged = deepcopy(packet)
            forged["record"][field] = "changed"
            with self.assertRaises(ValueError):
                verify(forged, key, binding, test=True)

    def test_no_receipt_until_archived_and_matched(self):
        policy, _, predicate, record, _ = setup(
            ec.generate_private_key(ec.SECP256R1()), "github-native"
        )
        expected = record
        options = {
            "policy": policy,
            "run_id": "9801",
            "attempt": "2",
            "public_pem": None,
        }
        statement = {
            "predicateType": PREDICATE,
            "subject": [
                {
                    "name": record["candidateImage"],
                    "digest": {"sha256": record["digest"][7:]},
                }
            ],
            "predicate": predicate,
        }
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("trusted_build.archive.read_bundle", return_value=statement),
            patch(
                "trusted_build.authority.github_evidence",
                side_effect=ValueError("failed attempt"),
            ) as run,
            patch(
                "trusted_build.authority.registry_evidence", return_value=b"manifest"
            ),
        ):
            root = Path(tmp)
            (root / "findings.json").write_bytes(b"scan")
            (root / "image.spdx.json").write_bytes(b"sbom")
            bundle = root / "bundle.json"
            bundle.write_bytes(b"test")
            private = Ed25519PrivateKey.generate()
            args = root, bundle, record, private, root / "protected"
            with self.assertRaises(ValueError):
                archive(*args, **options)
            self.assertFalse((root / "protected").exists())
            run.side_effect = None
            receipt = archive(*args, **options)
            self.assertEqual(verify(receipt, private.public_key(), expected), record)
            self.assertEqual(receipt, archive(*args, **options))
            (root / "image.spdx.json").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                archive(*args, **options)
            approved_manifest(record, record["image"], b"manifest")
            for name, value in [
                (record["candidateImage"], b"manifest"),
                (record["image"], b"different"),
            ]:
                with self.assertRaises(ValueError):
                    approved_manifest(record, name, value)
