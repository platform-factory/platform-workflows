"""Synthetic GitHub and registry observations, never a real enrollment."""

import base64
import hashlib
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from trusted_build import authority as auth
from trusted_build import bundle, plan, provenance


def setup(key, provider="openbao"):
    native = provider == "github-native"
    fmt = serialization.PublicFormat.SubjectPublicKeyInfo
    der = key.public_key().public_bytes(serialization.Encoding.DER, fmt)
    ref = (
        "gcpkms://projects/atlas-images/locations/us-central1/keyRings/pf/cryptoKeys/build/versions/1"
        if provider == "gcp-kms"
        else "openbao://trial"
    )
    signing = {
        "provider": provider,
        "endpoint": None if native else "https://signer.atlas.example/v1/sign",
        "keyRef": None if native else ref,
        "keySHA256": None if native else hashlib.sha256(der).hexdigest(),
    }
    base = {
        "repository": "atlas/record-api",
        "name": "record-api",
        "ownerId": "111",
        "repositoryId": "6001",
        "domain": "ledger",
        "profile": "http",
        "ownerGroup": "ledger-team",
        "project": "atlas-images",
        "number": "123123",
        "registryRevision": "d" * 40,
    }
    policy = auth.Policy(
        "a" * 40, "111", "8008", signing, {"version": 1, "registrations": [base]}
    )
    row = policy.row(base["repository"], base["repositoryId"])
    identity = policy.bound(row, "c" * 40, "9801", "2")
    _, recipe = plan.recipe(
        {
            "domain": "ledger",
            "name": "record-api",
            "runtime": "http",
            "dependencies": [],
            "build": {"language": "python", "version": "3.13"},
        },
        row,
    )
    record = {
        k: row[k]
        for k in (
            "repository",
            "repositoryId",
            "registryRevision",
            "domain",
            "profile",
            "ownerGroup",
        )
    }
    record.update(
        recipe,
        runtime="3.13.8",
        source=identity["sha"],
        builder=identity["job_workflow_ref"],
        image=plan.identity(row)["image"],
        digest=plan.digest(b"manifest"),
        scanDigest=plan.digest(b"scan"),
        inventoryDigest=plan.digest(b"sbom"),
        archiveDigest=plan.digest(b"archive"),
        architecture="amd64",
        tag="pf-candidate:" + identity["sha"] + "-9801-2",
    )
    expected = {k: v for k, v in record.items() if k in provenance.FIELDS}
    expected.update(
        candidateImage=record["image"],
        image=record["image"].replace("/pf-candidates/", "/pf-approved/"),
    )
    now = int(time.time())
    claims = {
        **identity,
        "jti": "issuer-unique-1",
        "iss": auth.ISSUER,
        "sub": "repo:atlas/record-api:ref:refs/heads/main",
        "aud": signing["endpoint"],
        "iat": now - 5,
        "nbf": now - 5,
        "exp": now + 300,
    }
    return (
        policy,
        claims,
        record,
        expected,
        key.public_key().public_bytes(serialization.Encoding.PEM, fmt),
    )


def pack(statement, key, signing):
    def b64(raw):
        return base64.b64encode(raw).decode()

    raw = provenance.canonical(statement)
    kind = bundle.PAYLOAD.encode()
    pae = b"DSSEv1 %d %s %d " % (len(kind), kind, len(raw)) + raw
    sig = key.sign(pae, ec.ECDSA(hashes.SHA256()))
    return provenance.canonical(
        {
            "mediaType": bundle.BUNDLE,
            "verificationMaterial": {
                "publicKey": {"hint": b64(bytes.fromhex(signing["keySHA256"]))}
            },
            "dsseEnvelope": {
                "payloadType": bundle.PAYLOAD,
                "payload": b64(raw),
                "signatures": [{"sig": b64(sig)}],
            },
        }
    )
