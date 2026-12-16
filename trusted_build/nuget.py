"""Add NuGet runtime coverage from the central .NET recipe's shipped application layer."""

import io
import json
import subprocess
import tarfile

from .plan import digest, matches, require, unique


def read_file(archive, name, limit):
    entry = archive.getmember(name)
    require(entry.isfile() and entry.size <= limit, "Invalid or oversized metadata")
    return archive.extractfile(entry).read()


def dependencies(image):
    """Read only the expected final COPY layer. Never extract tar paths onto the host."""
    with tarfile.open(image) as archive:
        manifest = json.loads(
            read_file(archive, "manifest.json", 65536), object_pairs_hook=unique
        )
        require(len(manifest) == 1, "Expected one .NET image")
        layer = manifest[0]["Layers"][-1]
        require(
            matches(r"blobs/sha256/[a-f0-9]{64}", layer), "Missing pinned OCI layer"
        )
        contents = read_file(archive, layer, 256 * 1024 * 1024)
        require(digest(contents)[7:] == layer.split("/")[-1], "Modified layer")
    with tarfile.open(fileobj=io.BytesIO(contents)) as archive:
        data = read_file(archive, "app/Api.deps.json", 4 * 1024 * 1024)
    packages = []
    for package, values in json.loads(data, object_pairs_hook=unique)[
        "libraries"
    ].items():
        if values["type"] != "package":
            continue
        name, version = package.split("/")
        require(
            matches(r"[A-Za-z0-9_.-]+", name) and matches(r"[A-Za-z0-9.+-]+", version),
            "Invalid package declaration",
        )
        packages.append(
            {
                "type": "library",
                "name": name,
                "version": version,
                "purl": f"pkg:nuget/{name}@{version}",
            }
        )
    return packages


def augment(folder, scanner, *, offline):
    """Keep original image status separate and bind shipped dependencies into the scan digest."""
    components = dependencies(folder / "image.tar")
    inventory = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": components,
    }
    result = {"results": []}
    status = 0
    if components:
        (folder / "nuget.cdx.json").write_text(json.dumps(inventory, sort_keys=True))
        flags = ["--offline"] if offline else []
        status = subprocess.run(
            [
                scanner,
                "scan",
                "source",
                "-L",
                "nuget.cdx.json",
                "--all-packages",
                *flags,
                "-f",
                "json",
                "--output-file",
                "nuget.json",
            ],
            check=False,
            cwd=folder,
            timeout=180,
        ).returncode
        require(status in (0, 1), "NuGet scanner failed")
        result = json.loads(
            (folder / "nuget.json").read_text(), object_pairs_hook=unique
        )
        for section in result["results"]:
            section["source"]["path"] = "app/Api.deps.json"
        actual = {
            p["package"]["purl"] for r in result["results"] for p in r["packages"]
        }
        require(actual == {p["purl"] for p in components}, "Missing NuGet coverage")
    target = folder / "findings.json"
    report = json.loads(target.read_text(), object_pairs_hook=unique)
    report["nuget"] = {"inventory": inventory, "status": status, "report": result}
    target.write_text(json.dumps(report, sort_keys=True))
