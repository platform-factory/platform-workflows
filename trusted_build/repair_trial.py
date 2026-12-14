"""Simulate a patch event using real B04 source bundles and an isolated signing key."""

import argparse
import gzip
import json
import time
from base64 import b64decode, b64encode
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .examples import fixture
from .plan import digest, require
from .provenance import FIELDS, canonical, seal, verify
from .remediate import Queue, authorization
from .repair import test_candidate

OLD = "sha256:9ff147edbb811d8943cef69d05ede5b54f1420e90e3485e2a09150b7ebc0a832"
DEPENDENCY = "pkg:nuget/System.Diagnostics.DiagnosticSource@11.0.0"


def run(root, output, architecture, scanner):
    output.mkdir(parents=True)
    jobs = Queue(output / "work.db")
    trigger = Ed25519PrivateKey.generate()
    custodian = Ed25519PrivateKey.generate()
    (output / "test-public-key.txt").write_text(
        b64encode(custodian.public_key().public_bytes_raw()).decode() + "\n"
    )
    current = json.loads((root / "B04-pairs.json").read_text())
    registrations = json.loads((root / "B04-bindings.json").read_text())
    lookup = {r["repository"]: r for r in registrations}
    fixed_bases = set()
    for binding in registrations:
        name = binding["name"]
        record = current[name]["current"]
        public = Ed25519PublicKey.from_public_bytes(b64decode(record["publicKey"]))
        checked = verify(record["envelope"], public, record["expected"], test=True)
        base = checked["bases"][-1].split("@")[-1]
        fixed_bases.add(base)
        # Synthetic prior release. The real current evidence stays untouched.
        report = canonical({"results": []})
        old, signer, expected = fixture(
            **dict(
                checked,
                bases=["mcr.microsoft.com/dotnet/aspnet:10.0.15-noble-chiseled@" + OLD],
                digest=digest(("synthetic-prior-" + name).encode()),
                runtime="10.0.15",
                scanDigest=digest(report),
            )
        )
        jobs.register("development", binding, old, signer, expected, report, test=True)
        if name == "hello-world":
            real = gzip.decompress(
                (root / "B04" / name / "current/findings.json.gz").read_bytes()
            )
            jobs.register(
                "staging",
                binding,
                record["envelope"],
                public,
                record["expected"],
                real,
                test=True,
            )
    require(len(fixed_bases) == 1, "Unexpected base split")
    unaffected, signer, expected = fixture(
        repository="example/other",
        repositoryId="999",
        image="registry.example/approved/other",
        scanDigest=digest(report),
    )
    jobs.register(
        "development",
        {
            "repositoryId": "999",
            "repository": "example/other",
            "registryRevision": "8" * 40,
            "ownerGroup": "other-team",
            "domain": "other",
            "name": "other",
            "environments": ["development"],
        },
        unaffected,
        signer,
        expected,
        report,
        test=True,
    )
    platform = {
        "finding": "DEMO-LOW-EXCEPTED",
        "kind": "platform",
        "affected": OLD,
        "replacement": fixed_bases.pop(),
    }
    work = jobs.observe(**platform)
    require(
        len(work) == 2 and jobs.observe(**platform) == work, "Expected two stable jobs"
    )
    app = {"finding": "DEMO-LATER-FIX", "kind": "dependency", "affected": DEPENDENCY}
    require(not jobs.observe(**app), "Unresolved fix must stay under monitoring")
    proposals = jobs.observe(**app, replacement="11.0.1")
    require(len(proposals) == 1, "Expected one proposal")
    for key in work + proposals:
        job = jobs.work(key)
        row = lookup[job["repository"]]
        folder = root / "B04" / row["name"] / "current"
        destination = output / (row["name"] + "-" + job["kind"])
        approved = current[row["name"]]["current"]["envelope"]["record"]
        pins = {
            field: approved[field]
            for field in (
                "image",
                "candidateImage",
                "recipe",
                "builder",
                "registryRevision",
            )
        }

        def worker(request, folder=folder, row=row, destination=destination, pins=pins):
            outcome = test_candidate(
                request,
                source_bundle=folder / "sources.bundle",
                row=row,
                workflow=pins["builder"].split("@")[1],
                output=destination,
                architecture=architecture,
                scanner=scanner,
            )
            # Simulate independent archival only after the isolated build and
            # scan have completed. The build process receives no private key.
            proof = outcome.pop("proof")
            proof.update(
                image=pins["image"],
                candidateImage=pins["candidateImage"],
                digest=outcome["artifact"],
            )
            receipt = seal({k: proof[k] for k in FIELDS}, custodian, test=True)
            (destination / "test-receipt.json").write_bytes(canonical(receipt))
            return dict(
                outcome,
                receipt=receipt,
                scan=(destination / "findings.json").read_bytes(),
                inventory=(destination / "image.spdx.json").read_bytes(),
            )

        now = int(time.time())
        permission = {
            "expires": now + 600,
            "signature": b64encode(
                trigger.sign(authorization(job, now + 600))
            ).decode(),
        }
        state = jobs.dispatch(
            key,
            permission,
            trigger.public_key(),
            now,
            worker,
            build_key=custodian.public_key(),
            expected=pins,
            test=True,
        )
        require(
            state == ("proposal" if key in proposals else "tested"),
            f"Unexpected state {state}",
        )
    print(json.dumps(list(jobs.events()), indent=2))
    jobs.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "scanner", type=Path, help="Verified OSV-Scanner with offline databases"
    )
    parser.add_argument("--architecture", choices=["amd64", "arm64"], default="amd64")
    options = parser.parse_args()
    run(
        options.evidence.resolve(),
        options.output.resolve(),
        options.architecture,
        options.scanner.resolve(),
    )
