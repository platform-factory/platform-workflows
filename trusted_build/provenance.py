"""Verify a digest-bound receipt using a separately distributed verifier public key."""

import binascii
import json
from base64 import b64decode, b64encode

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .plan import DIGEST, SHA, SLUG, matches, require

REQUIRED = {
    "repositoryId",
    "repository",
    "source",
    "builder",
    "recipe",
    "image",
    "digest",
}
FIELDS = REQUIRED | {
    "scanDigest",
    "inventoryDigest",
    "archiveDigest",
    "candidateImage",
    "runtime",
    "bases",
    "registryRevision",
}
CONTEXT = b"platform-factory/build-receipt/v1\0"


def canonical(data):
    return json.dumps(
        data, separators=(",", ":"), sort_keys=True, allow_nan=False
    ).encode()


def subject(record):
    require(
        isinstance(record, dict) and set(record) == FIELDS, "Incomplete build evidence"
    )
    require(
        matches(r"[1-9][0-9]{0,18}", record["repositoryId"])
        and matches(SLUG + "/" + SLUG, record["repository"])
        and all(matches(SHA, record[k]) for k in ("source", "registryRevision")),
        "Invalid source identity",
    )
    require(
        matches(
            SLUG
            + r"/platform-workflows/\.github/workflows/publish(?:-native)?\.yml@"
            + SHA,
            record["builder"],
        ),
        "Invalid workflow identity",
    )
    require(
        all(
            matches(DIGEST, record[k])
            for k in (
                "recipe",
                "digest",
                "scanDigest",
                "inventoryDigest",
                "archiveDigest",
            )
        ),
        "Invalid evidence digests",
    )
    require(
        isinstance(record["bases"], list)
        and record["bases"]
        and all(matches(r"[^@\s]+@" + DIGEST, base) for base in record["bases"])
        and matches(r"\d+\.\d+\.\d+", record["runtime"]),
        "Missing recipe inputs",
    )
    name = record["repository"].split("/")[1]
    require(
        record["candidateImage"] != record["image"]
        and all(
            matches(r"[a-z0-9.-]+(?::[0-9]+)?(?:/[a-z0-9._-]+)+/" + name, record[key])
            for key in ("image", "candidateImage")
        ),
        "Invalid candidate or approved repository",
    )


def seal(record, private_key, *, test):
    """Used only by an independent custody service after authenticated archival."""
    subject(record)
    data = {"trust": "test" if test else "managed", "record": record}
    signature = private_key.sign(CONTEXT + canonical(data))
    return dict(data, signature=b64encode(signature).decode())


def verify(envelope, public_key, expected, *, test=False):
    """Never derive expected fields or public_key from the release under review."""
    require(isinstance(public_key, Ed25519PublicKey), "Missing signer trust")
    require(
        isinstance(envelope, dict)
        and set(envelope) == {"trust", "record", "signature"}
        and envelope["trust"] == ("test" if test else "managed"),
        "Wrong trust domain",
    )
    require(
        isinstance(expected, dict) and REQUIRED <= expected.keys() <= FIELDS,
        "Missing expected binding",
    )
    data = {k: envelope[k] for k in ("record", "trust")}
    try:
        public_key.verify(
            b64decode(envelope["signature"], validate=True), CONTEXT + canonical(data)
        )
    except (InvalidSignature, TypeError, binascii.Error, ValueError):
        raise ValueError("Invalid provenance signature") from None
    record = data["record"]
    subject(record)
    require(
        all(record[key] == value for key, value in expected.items()),
        "Unexpected source, builder or image",
    )
    return dict(record)
