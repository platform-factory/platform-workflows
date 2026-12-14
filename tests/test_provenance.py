import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from trusted_build.archive import PREDICATE, approved_manifest, archive
from trusted_build.examples import fixture
from trusted_build.plan import digest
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
        packet, _, expected = fixture(
            scanDigest=digest(b"scan"),
            inventoryDigest=digest(b"sbom"),
            digest=digest(b"manifest"),
        )
        record = packet["record"]
        statement = {
            "predicateType": PREDICATE,
            "subject": [
                {
                    "name": record["candidateImage"],
                    "digest": {"sha256": record["digest"][7:]},
                }
            ],
            "predicate": dict(record, image=record["candidateImage"]),
        }
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("trusted_build.archive.read_bundle", return_value=statement),
        ):
            root = Path(tmp)
            (root / "findings.json").write_bytes(b"scan")
            (root / "image.spdx.json").write_bytes(b"sbom")
            bundle = root / "bundle.json"
            bundle.write_bytes(b"test")
            private = Ed25519PrivateKey.generate()
            args = root, bundle, record, private, root / "protected"
            with self.assertRaises(ValueError):
                archive(*args, successful_run=False)
            self.assertFalse((root / "protected").exists())
            receipt = archive(*args, successful_run=True)
            self.assertEqual(verify(receipt, private.public_key(), expected), record)
            self.assertEqual(receipt, archive(*args, successful_run=True))
            (root / "image.spdx.json").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                archive(*args, successful_run=True)
            approved_manifest(record, record["image"], b"manifest")
            for name, value in [
                (record["candidateImage"], b"manifest"),
                (record["image"], b"different"),
            ]:
                with self.assertRaises(ValueError):
                    approved_manifest(record, name, value)
