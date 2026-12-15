"""Custodian-side import of a successful run. No credentials in policy consumers."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from . import authority as auth
from . import bundle as cosign
from . import plan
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


def archive(
    folder,
    bundle,
    expected,
    private_key,
    destination,
    *,
    policy,
    run_id,
    attempt,
    public_pem,
):
    """Re-read independent provider and run evidence before making any receipt."""
    subject(expected)
    row = policy.row(expected["repository"], expected["repositoryId"])
    identity = policy.bound(row, expected["source"], run_id, attempt)
    image = plan.identity(row)["image"]
    require(
        expected["candidateImage"] == image
        and expected["image"] == image.replace("/pf-candidates/", "/pf-approved/")
        and expected["builder"] == identity["job_workflow_ref"]
        and expected["registryRevision"] == row["registryRevision"],
        "Unapproved candidate or deployment",
    )
    raw = auth.file_bytes(Path(bundle).absolute())
    if policy.signing["provider"] == auth.NATIVE:
        require(public_pem is None, "Mixed provider settings")
        # Verify and retain the very same bytes, even for a mutable download folder.
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "bundle.json"
            path.write_bytes(raw)
            statement = read_bundle(path, expected)
        require("authority" not in statement["predicate"], "Unexpected broker proof")
    else:
        statement = cosign.verify(raw, policy.signing, public_pem)
        auth.check_binding(
            statement["predicate"]["authority"], policy.signing, identity
        )
    predicate = statement["predicate"]
    require(
        predicate["tag"]
        == "pf-candidate:" + "-".join([expected["source"], run_id, attempt])
        and predicate["architecture"] == "amd64"
        and all(predicate[k] == row[k] for k in ("profile", "ownerGroup", "domain")),
        "Unexpected run, target or profile",
    )
    plan.check_recipe(predicate, row)
    auth.github_evidence(policy, identity, completed=True)
    manifest = auth.registry_evidence(row, identity, expected["digest"])
    scan = (folder / "findings.json").read_bytes()
    inventory = (folder / "image.spdx.json").read_bytes()
    match(statement, expected, scan, inventory)
    files = {
        "bundle.json": raw,
        "manifest.json": manifest,
        "run.json": canonical(
            {"identity": identity, "signing": policy.signing, "completed": True}
        ),
        "findings.json": scan,
        "image.spdx.json": inventory,
        "statement.json": canonical(statement),
    }
    if public_pem is not None:
        files["signer.pem"] = public_pem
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
        not target.is_symlink()
        and {p.name for p in target.iterdir()} == set(files)
        and all(
            not (target / name).is_symlink() and (target / name).read_bytes() == data
            for name, data in files.items()
        ),
        "Archived evidence is incomplete or conflicting",
    )
    return receipt


def approved_manifest(record, repository, manifest):
    """Check bytes read back from the approved repository after a policy-authorized copy."""
    require(
        repository == record["image"] and digest(manifest) == record["digest"],
        "Promoted image name or manifest changed",
    )


def main():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    parser = argparse.ArgumentParser(description=__doc__)
    for name in (
        "policy",
        "expected",
        "receipt-key",
        "folder",
        "bundle",
        "destination",
    ):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--public-key", type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--attempt", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        key = load_pem_private_key(
            auth.file_bytes(args.receipt_key, private=True), password=None
        )
        require(isinstance(key, Ed25519PrivateKey), "Use the independent receipt key")
        policy = auth.load(args.policy)
        expected = auth.parse(auth.file_bytes(args.expected))
        require(
            args.destination.is_absolute()
            and not args.destination.is_symlink()
            and args.destination.is_dir()
            and not args.destination.stat().st_mode & 0o077,
            "Protect archive custody",
        )
        archive(
            args.folder,
            args.bundle,
            expected,
            key,
            args.destination,
            policy=policy,
            run_id=args.run_id,
            attempt=args.attempt,
            public_pem=auth.file_bytes(args.public_key) if args.public_key else None,
        )
    except Exception:  # noqa: BLE001 - provider errors may contain private metadata
        sys.exit(
            "Custody failed. Review run, signing policy, approved inputs, manifest and reports."
        )
    print(
        "Verified and archived the successful build. Deployment requires separate promotion."
    )


if __name__ == "__main__":
    main()
