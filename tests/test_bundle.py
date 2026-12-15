"""Offline provider, private Cosign and DSSE boundary tests."""

import base64
import copy
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from trusted_build import bundle

KMS = "gcpkms://projects/atlas-images/locations/us-central1/keyRings/team/cryptoKeys/signing/versions/2"
NATIVE = {
    "provider": "github-native",
    "keyRef": None,
    "keySHA256": None,
    "endpoint": None,
}
BAO = {
    "provider": "openbao",
    "endpoint": "https://broker.example.org/v1/sign",
    "keyRef": "openbao://trial",
    "keySHA256": "a" * 64,
}


def b64(data):
    return base64.b64encode(data).decode()


def policy(key, provider="openbao"):
    fmt = serialization.PublicFormat.SubjectPublicKeyInfo
    digest = hashlib.sha256(
        key.public_bytes(serialization.Encoding.DER, fmt)
    ).hexdigest()
    return (
        dict(
            BAO,
            provider=provider,
            keySHA256=digest,
            keyRef=KMS if provider == "gcp-kms" else BAO["keyRef"],
        ),
        key.public_bytes(serialization.Encoding.PEM, fmt),
    )


class PrivateBundleTests(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.policy, self.pem = policy(self.key.public_key())
        self.statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {"name": "example.test/candidates/api", "digest": {"sha256": "e" * 64}}
            ],
            "predicateType": bundle.PREDICATE,
            "predicate": {"fixture": True},
        }

    def fixture(self, body=None):
        data = json.dumps(self.statement).encode() if body is None else body
        payload_type = b"application/vnd.in-toto+json"
        pae = b" ".join(
            [
                b"DSSEv1",
                str(len(payload_type)).encode(),
                payload_type,
                str(len(data)).encode(),
                data,
            ]
        )
        signature = self.key.sign(pae, ec.ECDSA(hashes.SHA256()))
        return {
            "mediaType": bundle.BUNDLE,
            "verificationMaterial": {
                "publicKey": {"hint": b64(bytes.fromhex(self.policy["keySHA256"]))}
            },
            "dsseEnvelope": {
                "payload": b64(data),
                "payloadType": payload_type.decode(),
                "signatures": [{"sig": b64(signature)}],
            },
        }

    def verify(self, data):
        return bundle.verify(json.dumps(data).encode(), self.policy, self.pem)

    def test_real_cosign_316_bundle(self):
        # Cosign attest-blob with private configuration and an ephemeral test key.
        # No private key or credentials are retained.
        pem = b"""-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEFPCLVp2NXpvOCjUp0tZpm6YZ7wd3
h5wZEozBLM4+zOLWaM1WnM6g6j5xKp3ECDZC9ysTGAaD1ZRmI38fn3Xr/g==
-----END PUBLIC KEY-----
"""
        sample = {
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "publicKey": {"hint": "AIfSLHcu59Ji407ua1FaCoEjTReXz7rrx0X+Xs6Q6ro="}
            },
            "dsseEnvelope": {
                "payload": (
                    "eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJzdWJqZWN0IjpbeyJuYW"
                    "1lIjoicmVnaXN0cnkuZXhhbXBsZS9jYW5kaWRhdGVzL2hlbGxvLXdvcmxkIiwiZGlnZXN0Ijp7InNo"
                    "YTI1NiI6ImRjNTFiOGM5NmMyZDc0NWRmM2JkNTU5MGQ5OTAyMzBhNDgyZmQyNDcxMjM1OTk1NDhlMD"
                    "YzMmZkYmY5N2ZjMjIifX1dLCJwcmVkaWNhdGVUeXBlIjoiaHR0cHM6Ly9wbGF0Zm9ybS1mYWN0b3J5"
                    "LmdpdGh1Yi5pby9idWlsZC92MSIsInByZWRpY2F0ZSI6eyJ0ZXN0Ijp0cnVlfX0K"
                ),
                "payloadType": "application/vnd.in-toto+json",
                "signatures": [
                    {
                        "sig": (
                            "MEUCIAX6oLd0eMvoFka3aV1op3gcuDQnAs3rKR7zmpuZELEdAiEAp7lLxpYNdpM7w+95mTcZd/vNQd"
                            "bXMK9WdNQxxMhcAkc="
                        )
                    }
                ],
            },
        }
        config, _ = policy(serialization.load_pem_public_key(pem))
        out = bundle.verify(json.dumps(sample).encode(), config, pem)
        self.assertEqual(out["predicate"], {"test": True})
        self.assertEqual(
            out["subject"][0]["digest"]["sha256"], hashlib.sha256(b"ok\n").hexdigest()
        )

    def test_signer_policy(self):
        config = dict(self.policy, provider="gcp-kms", keyRef=KMS)
        for expected in (config, self.policy, NATIVE):
            self.assertEqual(
                bundle.validate_signing(expected, "atlas-images"), expected
            )
        for rejected in [
            dict(BAO, provider="unknown"),
            dict(BAO, token="untrusted"),
            {},
            dict(NATIVE, endpoint=BAO["endpoint"]),
            dict(BAO, keyRef=KMS),
            dict(BAO, keySHA256="0" * 64),
            dict(config, keyRef=KMS.split("/versions")[0]),
            dict(config, keyRef=KMS[:-1] + "0"),
            dict(config, keyRef=KMS[:-1] + "latest"),
            dict(config, keyRef=KMS.replace("atlas-images", "other-images")),
            dict(BAO, keyRef="openbao://../service"),
            dict(BAO, keyRef="openbao://key?override"),
            *[
                dict(BAO, endpoint=f"https://{host}/v1/sign")
                for host in (
                    "user@broker.test",
                    "BOB.net",
                    "127.0.0.1",
                    "vault.internal",
                    "a.b:123",
                    "localhost",
                    "a.net/other",
                    "a.test?foo",
                )
            ],
        ]:
            with self.subTest(rejected), self.assertRaises(ValueError):
                bundle.validate_signing(rejected, "atlas-images")
        with self.assertRaises(ValueError):
            bundle.verify(json.dumps(self.fixture()).encode(), NATIVE, self.pem)

    def test_pin_and_algorithm(self):
        rotated = ec.generate_private_key(ec.SECP256R1())
        new, new_pem = policy(rotated.public_key())
        raw = json.dumps(self.fixture()).encode()
        self.assertEqual(bundle.verify(raw, self.policy, self.pem), self.statement)
        for p, k in [
            (new, self.pem),
            (self.policy, new_pem),
            (new, new_pem),
            policy(ec.generate_private_key(ec.SECP384R1()).public_key()),
            (self.policy, self.pem * 2),
        ]:
            with self.assertRaises(ValueError):
                bundle.verify(raw, p, k)

    def test_no_unauthenticated_metadata_or_ambiguous_envelope(self):
        original = self.fixture()
        env = original["dsseEnvelope"]
        for obj in [
            dict(original, extra=True),
            dict(original, mediaType="application/json"),
            dict(original, verificationMaterial={"publicKey": {"hint": "foreign"}}),
            dict(
                original,
                verificationMaterial=dict(
                    original["verificationMaterial"], tlogEntries=[]
                ),
            ),
            *[
                dict(original, dsseEnvelope=dict(env, **override))
                for override in (
                    {"payload": env["payload"] + " "},
                    {"payload": b64(b"changed")},
                    {"payloadType": "application/json"},
                    {"signatures": []},
                    {"signatures": env["signatures"] * 2},
                    {"signatures": [{"sig": b64(b"bad")}]},
                    {"signatures": [dict(env["signatures"][0], keyid="wrong")]},
                )
            ],
        ]:
            with self.assertRaises(ValueError):
                self.verify(obj)
        with self.assertRaises(ValueError):
            bundle.verify(
                b'{"mediaType":0,' + json.dumps(original).encode()[1:],
                self.policy,
                self.pem,
            )

    def test_valid_signature_cannot_admit_wrong_statement_shape(self):
        src = self.statement
        for data in [
            b'{"predicate":{},' + json.dumps(src).encode()[1:],
            json.dumps(src).replace("true", "NaN").encode(),
            json.dumps(src).replace("true", "1e999").encode(),
            *[
                json.dumps(obj).encode()
                for obj in (
                    dict(src, subject=src["subject"] * 2),
                    dict(src, predicateType="https://other.test"),
                    dict(
                        src,
                        subject=[
                            dict(src["subject"][0], name="registry.example/api:latest")
                        ],
                    ),
                    dict(
                        src,
                        subject=[dict(src["subject"][0], digest={"sha256": "f" * 63})],
                    ),
                    dict(src, subject=[dict(src["subject"][0], alternate="other")]),
                )
            ],
        ]:
            with self.assertRaises(ValueError):
                self.verify(self.fixture(data))

    def test_private_signing_provider_contract(self):
        # Exercise both CLI invocations and key-specific environments with synthetic
        # ECDSA output. The KMS branch deliberately performs no live Google calls.
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "cosign"
            binary.write_bytes(b"reviewed")
            binary.chmod(0o500)
            checksum = hashlib.sha256(binary.read_bytes()).hexdigest()
            for name in ("gcp-kms", "openbao"):
                configuration, pem = policy(self.key.public_key(), name)

                def run(
                    argv, *, env, cwd, name=name, configuration=configuration, **kwargs
                ):
                    self.assertEqual(argv[1], "attest-blob")
                    self.assertEqual(
                        argv[argv.index("--key") + 1], configuration["keyRef"]
                    )
                    self.assertEqual(
                        json.loads(
                            (
                                cwd / argv[argv.index("--signing-config") + 1]
                            ).read_bytes()
                        ),
                        {
                            "mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json",
                            "rekorTlogConfig": {},
                            "tsaConfig": {},
                        },
                    )
                    self.assertEqual(
                        json.loads((cwd / "statement.json").read_bytes()),
                        self.statement,
                    )
                    self.assertNotIn("GITHUB_TOKEN", env)
                    self.assertNotIn("VAULT_ADDR", env)
                    self.assertNotIn("HTTPS_PROXY", env)
                    if name == "openbao":
                        self.assertEqual(env["BAO_TOKEN"], "synthetic")
                        self.assertEqual(env["VAULT_CACERT"], str(binary))
                        self.assertNotIn("GOOGLE_APPLICATION_CREDENTIALS", env)
                    else:
                        self.assertNotIn("BAO_TOKEN", env)
                        self.assertEqual(
                            env["GOOGLE_APPLICATION_CREDENTIALS"], str(binary)
                        )
                    (cwd / "bundle.json").write_bytes(
                        json.dumps(self.fixture()).encode()
                    )

                overrides = {
                    "GOOGLE_APPLICATION_CREDENTIALS": str(binary),
                    "BAO_ADDR": "https://127.0.0.1:8200",
                    "BAO_TOKEN": "synthetic",
                    "BAO_CACERT": str(binary),
                    "GITHUB_TOKEN": "not-forwarded",
                    "VAULT_ADDR": "other",
                    "HTTPS_PROXY": "other",
                }
                with (
                    self.subTest(name),
                    patch.dict(os.environ, overrides, clear=True),
                    patch.object(subprocess, "run", side_effect=run) as invocation,
                ):
                    raw = bundle.sign(
                        self.statement,
                        configuration,
                        pem,
                        binary=binary,
                        binary_sha256=checksum,
                    )
                    invocation.assert_called_once()
                    self.assertEqual(
                        bundle.verify(raw, configuration, pem), self.statement
                    )

    def test_refuse_binary_drift_foreign_output_and_unavailable_provider(self):
        config, pem = policy(self.key.public_key(), "gcp-kms")
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(subprocess, "run") as run,
        ):
            binary = Path(tmp) / "cosign"
            binary.write_bytes(b"reviewed")
            binary.chmod(0o500)
            checksum = hashlib.sha256(binary.read_bytes()).hexdigest()
            with self.assertRaises(ValueError):
                bundle.sign(
                    self.statement, config, pem, binary=binary, binary_sha256="0" * 64
                )
            with (
                patch.dict(
                    os.environ,
                    {"BAO_ADDR": "http://localhost:8200", "BAO_TOKEN": "example"},
                    clear=True,
                ),
                self.assertRaises(ValueError),
            ):
                bundle.sign(
                    self.statement,
                    self.policy,
                    pem,
                    binary=binary,
                    binary_sha256=checksum,
                )
            run.assert_not_called()
            run.side_effect = subprocess.TimeoutExpired("cosign", 60)
            with self.assertRaises(ValueError):
                bundle.sign(
                    self.statement, config, pem, binary=binary, binary_sha256=checksum
                )
            run.assert_called_once()
            wrong = copy.deepcopy(self.statement)
            wrong["predicate"]["fixture"] = 1

            def replace(argv, *, cwd, **kwargs):
                (cwd / "bundle.json").write_text(
                    json.dumps(self.fixture(json.dumps(wrong).encode()))
                )

            run.side_effect = replace
            with self.assertRaisesRegex(ValueError, "statement differs"):
                bundle.sign(
                    self.statement, config, pem, binary=binary, binary_sha256=checksum
                )
