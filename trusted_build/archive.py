"""Custodian-side import of a successful run. No credentials in policy consumers."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

from .plan import digest, require, unique
from .provenance import FIELDS, canonical, seal, subject

PREDICATE = "https://platform-factory.github.io/build/v1"


def read_bundle(bundle, expected):
    """Use only a protected installation of gh and a separately selected OCI reference."""
    subject(expected)
    workflow, pin = expected["builder"].split("@")
    image = expected["candidateImage"] + "@" + expected["digest"]
    verified = subprocess.check_output(
        [
            "gh",
            "attestation",
            "verify",
            "oci://" + image,
            "--bundle",
            str(bundle),
            "--repo",
            expected["repository"],
            "--source-ref",
            "refs/heads/main",
            "--source-digest",
            expected["source"],
            "--signer-workflow",
            workflow,
            "--signer-digest",
            pin,
            "--deny-self-hosted-runners",
            "--predicate-type",
            PREDICATE,
            "--format",
            "json",
        ],
        timeout=120,
    )
    results = json.loads(verified, object_pairs_hook=unique)
    require(len(results) == 1, "Expected one authenticated statement")
    return results[0]["verificationResult"]["statement"]


def match(statement, expected, scan, inventory):
    subject(expected)
    require(
        statement["predicateType"] == PREDICATE
        and statement["subject"]
        == [
            {
                "name": expected["candidateImage"],
                "digest": {"sha256": expected["digest"][7:]},
            }
        ],
        "Wrong attested manifest",
    )
    predicate = statement["predicate"]
    for key in FIELDS - {"candidateImage", "image"}:
        require(predicate[key] == expected[key], "Evidence binding mismatch: " + key)
    require(
        predicate["image"] == expected["candidateImage"],
        "Unexpected candidate location",
    )
    require(
        digest(scan) == expected["scanDigest"]
        and digest(inventory) == expected["inventoryDigest"],
        "Scan or inventory does not match authenticated evidence",
    )


def archive(folder, bundle, expected, private_key, destination, *, successful_run):
    """Materialize a receipt only for a successful run and a complete, immutable evidence set.

    The caller supplies trusted job readback and registry/recipe pins, with fresh G01 identity.
    The destination is a protected, separately retained filesystem outside the runner.
    """
    require(successful_run is True, "An incomplete run cannot authorize a candidate")
    statement = read_bundle(bundle, expected)
    scan = (folder / "findings.json").read_bytes()
    inventory = (folder / "image.spdx.json").read_bytes()
    match(statement, expected, scan, inventory)
    files = {
        "bundle.json": bundle.read_bytes(),
        "findings.json": scan,
        "image.spdx.json": inventory,
        "statement.json": canonical(statement),
    }
    receipt = seal(expected, private_key, test=False)
    files["receipt.json"] = canonical(receipt)
    root = Path(destination) / expected["digest"][7:]
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = digest(canonical(expected))[7:]
    target = root / key
    if not target.exists():
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            for name, body in files.items():
                (Path(tmp) / name).write_bytes(body)
            os.rename(tmp, target)
    require(
        all((target / name).read_bytes() == data for name, data in files.items()),
        "Archived evidence is incomplete or conflicting",
    )
    return receipt


def approved_manifest(record, repository, manifest):
    """Check bytes read back from the approved repository after a policy-authorized copy."""
    require(
        repository == record["image"] and digest(manifest) == record["digest"],
        "Promoted image name or manifest changed",
    )
