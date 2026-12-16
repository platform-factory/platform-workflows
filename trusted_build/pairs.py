"""Offline G01 + Docker + OSV integration test. No remote registry or private key export."""

import argparse
import json
import shutil
import subprocess
import tarfile
import tempfile
import time
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .archive import approved_manifest
from .build import build, docker, smoke
from .plan import ROOT, digest, registration, require
from .plan import workflow as workflow_path
from .provenance import FIELDS, REQUIRED, seal, verify
from .scan import load, scan
from .trial import git


def manifest(archive):
    """Only the actual OCI image manifest identifies the test release."""
    with tarfile.open(archive) as tar:
        items = json.load(tar.extractfile("index.json"))["manifests"]
        require(len(items) == 1, "Require one architecture")
        item = items[0]
        body = tar.extractfile("blobs/sha256/" + item["digest"][7:]).read()
        require(
            item["digest"] == digest(body) and json.loads(body)["schemaVersion"] == 2,
            "OCI manifest mismatch",
        )
        return body


def findings(report, now, *, first_seen=None):
    """Consolidate scanner groups and preserve known detection times across rescans."""
    first_seen = first_seen or {}
    results = {}
    for source in report["results"] + report.get("nuget", {}).get("report", {}).get(
        "results", []
    ):
        for package in source["packages"]:
            identity = package["package"]
            ecosystems = {identity["ecosystem"]}
            if identity["ecosystem"].startswith("Ubuntu:"):
                ecosystems.add(identity["ecosystem"] + ":LTS")
            for group in package.get("groups", []):
                key = min(group["ids"])
                fixed = any(
                    "fixed" in event
                    for vuln in package["vulnerabilities"]
                    if vuln["id"] in group["ids"]
                    for target in vuln.get("affected", [])
                    if target["package"]["ecosystem"] in ecosystems
                    and target["package"]["name"] == identity["name"]
                    for section in target.get("ranges", [])
                    for event in section["events"]
                )
                previous = results.get(key, {})
                results[key] = {
                    "id": key,
                    "score": max(
                        float(group["max_severity"]), previous.get("score", 0)
                    ),
                    "detected": first_seen.get(key, now),
                    "fixAvailable": fixed or previous.get("fixAvailable", False),
                }
    return list(results.values())


def release(root, row, role, folder, scanner, key, arch):
    name = row["name"]
    sha = git(root, "rev-parse", "HEAD")
    tag = f"pf-candidate:{sha}-{time.time_ns()}-1"
    try:
        record = build(
            root,
            sha,
            row,
            workflow_path(row) + "@" + "b" * 40,
            folder,
            tag,
            architecture=arch,
        )
        # B04 models the historical preview trust from the paired fleet fixture.
        # No hosted workflow runs here. Marked records cannot enter publication.
        require(
            row["repository"].startswith("example-enterprise/"), "Expected B04 fixture"
        )
        record["scope"] = "synthetic-b04"
        record["builder"] = (
            "platform-factory/platform-workflows/.github/workflows/publish.yml@"
            + "b" * 40
        )
        (folder / "build.json").write_text(json.dumps(record, sort_keys=True))
        proof = scan(folder, scanner, offline=True)
        image = "registry.example/approved/" + name
        raw = manifest(folder / "image.tar")
        proof.update(
            image=image,
            digest=digest(raw),
            candidateImage="registry.example/candidates/" + name,
        )
        print(name, role, sha, proof["digest"], "OSV and SPDX accepted", flush=True)
        packet = seal({k: proof[k] for k in FIELDS}, key, test=True)
        expected = {k: proof[k] for k in REQUIRED}
        trusted = verify(packet, key.public_key(), expected, test=True)
        approved_manifest(trusted, image, raw)
        overlay = root / "k8s/dev/selection.json"
        overlay.parent.mkdir(exist_ok=True, parents=True)
        overlay.write_text(
            json.dumps({"source": sha, "image": image + "@" + digest(raw)})
        )
        git(root, "add", ".")
        git(root, "commit", "-qm", "Synthetic overlay " + role)
        now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "envelope": packet,
            "expected": expected,
            "publicKey": b64encode(key.public_key().public_bytes_raw()).decode(),
            "overlay": git(root, "rev-parse", "HEAD"),
            "scan": {
                "at": now,
                "status": "complete",
                "digest": digest(raw),
                "scanDigest": proof["scanDigest"],
                "findings": findings(load(folder / "findings.json"), now),
            },
        }
    finally:
        subprocess.run(["docker", "image", "rm", tag], check=False, capture_output=True)


def exercise(folder, records, key, arch):
    for role in ("current", "rollback"):
        swapped = records["rollback" if role == "current" else "current"]
        record = records[role]
        for wrong in (
            swapped["expected"],
            dict(record["expected"], repository="other/other"),
        ):
            try:
                verify(record["envelope"], key, wrong, test=True)
            except ValueError:
                pass
            else:
                raise ValueError("Swapped evidence accepted")
        trusted = verify(record["envelope"], key, record["expected"], test=True)
        archive = folder / role / "image.tar"
        approved_manifest(trusted, trusted["image"], manifest(archive))
        docker("load", "--input", archive)
        tag = load(folder / role / "build.json")["tag"]
        try:
            smoke(tag, "http", arch)
        finally:
            docker("image", "rm", tag)
        print(
            folder.name,
            role,
            "negative checks, load, health and clean shutdown passed",
            flush=True,
        )


def worker(binding, role, key, output, scanner, architecture):
    name = binding["name"]
    item = dict(binding, ownerId="1", project="example-platform", number="123456789")
    row = registration(
        {"version": 1, "registrations": [item]},
        binding["repository"],
        binding["repositoryId"],
        "1",
    )
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        git(root, "init", "-q", "-b", "main")
        template = ROOT.parent / (
            "hello-world" if name == "hello-world" else "template-dotnet-webapi"
        )
        shutil.copytree(template / "src", root / "src")
        workload = (template / "workload.yaml").read_text()
        (root / "workload.yaml").write_text(
            workload.replace("__WORKLOAD__", name).replace("__DOMAIN__", row["domain"])
        )
        if role == "current":
            src = root / "src/Program.cs"
            src.write_text(src.read_text().replace("Hello, World!", "Current " + name))
        git(root, "add", ".")
        git(root, "commit", "-qm", "Synthetic source " + role)
        folder = output / name / role
        result = release(root, row, role, folder, scanner, key, architecture)
        git(root, "bundle", "create", str(folder / "sources.bundle"), "--all")
        return result


def run(output, scanner, architecture):
    from registry.trial import sample

    key = Ed25519PrivateKey.generate()
    pairs = {}
    output.mkdir(parents=True)
    rows = sample()
    (output / "bindings.json").write_text(json.dumps(rows, indent=2) + "\n")
    # OSV loads the complete offline database for each format. Keep concurrency bounded.
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = {
            (row["name"], role): pool.submit(
                worker, row, role, key, output, scanner, architecture
            )
            for row in rows
            for role in ("current", "rollback")
        }
        for row in rows:
            name = row["name"]
            records = {
                role: jobs[name, role].result() for role in ("current", "rollback")
            }
            exercise(output / name, records, key.public_key(), architecture)
            pairs[name] = records
        (output / "pairs.json").write_text(json.dumps(pairs, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("scanner", type=Path)
    parser.add_argument("--architecture", choices=["amd64", "arm64"], default="amd64")
    args = parser.parse_args()
    run(args.output.resolve(), args.scanner.resolve(), args.architecture)
