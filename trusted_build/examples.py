"""Synthetic test credentials. Never accepted by managed consumers."""

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .provenance import REQUIRED, seal


def fixture(**overrides):
    record = {
        "repositoryId": "10001",
        "repository": "example/hello-world",
        "source": "1" * 40,
        "builder": "example/platform-workflows/.github/workflows/publish.yml@"
        + "b" * 40,
        "recipe": "sha256:" + "a" * 64,
        "image": "registry.example/approved/hello-world",
        "digest": "sha256:" + "2" * 64,
        "scanDigest": "sha256:" + "7" * 64,
        "inventoryDigest": "sha256:" + "6" * 64,
        "archiveDigest": "sha256:" + "9" * 64,
        "registryRevision": "8" * 40,
        "runtime": "10.0.16",
        "bases": ["registry.example/sdk@sha256:" + "0" * 64],
    }
    record.update(overrides)
    record.setdefault(
        "candidateImage",
        "registry.example/candidates/" + record["repository"].split("/")[1],
    )
    key = Ed25519PrivateKey.generate()
    return (
        seal(record, key, test=True),
        key.public_key(),
        {k: record[k] for k in REQUIRED},
    )
