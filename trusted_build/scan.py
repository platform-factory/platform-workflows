"""Validate OSV-Scanner output and bind the retained reports to the saved image."""

import json
import math
import subprocess
import sys
from pathlib import Path

from .build import checksum
from .nuget import augment
from .plan import require, unique


def load(path):
    return json.loads(path.read_text(), object_pairs_hook=unique)


def inspect(folder):
    """Always retain the pilot's stricter publication rule during comparison."""
    record = load(folder / "build.json")
    require(
        checksum(folder / "image.tar") == record["archiveDigest"], "Archive changed"
    )
    scan, inventory = folder / "findings.json", folder / "image.spdx.json"
    results, sbom = load(scan)["results"], load(inventory)
    ecosystem, extractor, package_file = {
        "dotnet": ("Ubuntu:", "chisel", "/var/lib/chisel/manifest.wall"),
        "python": ("Debian:", "dpkg", "/var/lib/dpkg/status"),
    }[record["language"]]
    require(
        sbom["spdxVersion"] == "SPDX-2.3"
        and any(
            pkg["name"] == "libc6" and extractor in pkg["sourceInfo"]
            for pkg in sbom["packages"]
        ),
        "Missing operating system inventory",
    )
    packages = [p for result in results for p in result["packages"]]
    os_packages = [
        p
        for row in results
        if row["source"]["type"] == "os" and row["source"]["path"] == package_file
        for p in row["packages"]
    ]
    require(
        any(
            p["package"].get("os_package_name", p["package"]["name"]) == "libc6"
            and p["package"]["ecosystem"].startswith(ecosystem)
            for p in os_packages
        ),
        "OSV lacks the expected runtime inventory",
    )
    count = check_packages(packages)
    if record["language"] == "dotnet":
        extra = load(scan)["nuget"]
        application = [p for r in extra["report"]["results"] for p in r["packages"]]
        reported = {p["package"]["purl"] for p in application}
        require(
            reported == {p["purl"] for p in extra["inventory"]["components"]},
            "Missing NuGet inventory",
        )
        require(
            extra["status"] == int(bool(check_packages(application))),
            "NuGet scanner status mismatch",
        )
    for report in scan, inventory:
        status = report.with_suffix(report.suffix + ".status").read_text().strip()
        require(
            status == ("1" if count else "0"),
            "Incomplete or inconsistent scanner result",
        )
    return dict(record, scanDigest=checksum(scan), inventoryDigest=checksum(inventory))


def check_packages(packages):
    count = 0
    for package in packages:
        ids = {v["id"] for v in package.get("vulnerabilities", [])}
        if not ids:
            continue
        covered = set()
        for group in package["groups"]:
            score = float(group["max_severity"])
            require(
                math.isfinite(score)
                and 0 <= score < 7
                and not isinstance(group["max_severity"], bool),
                "Publication threshold",
            )
            covered.update(group["ids"])
        require(ids <= covered, "Unscored findings")
        count += len(ids)
    return count


def scan(folder, scanner, *, offline=False):
    flags = ["--offline"] if offline else []
    for fmt, name in (("json", "findings.json"), ("spdx-2-3", "image.spdx.json")):
        status = subprocess.run(
            [
                scanner,
                "scan",
                "image",
                "--archive",
                "--all-packages",
                *flags,
                "-f",
                fmt,
                "--output-file",
                name,
                "image.tar",
            ],
            check=False,
            cwd=folder,
            timeout=600,
        ).returncode
        (folder / (name + ".status")).write_text(str(status))
        require(status in (0, 1), "Scanner failure")
    if load(folder / "build.json")["language"] == "dotnet":
        augment(folder, scanner, offline=offline)
    return inspect(folder)


if __name__ == "__main__":
    print(json.dumps(scan(Path(sys.argv[1]), sys.argv[2])))
