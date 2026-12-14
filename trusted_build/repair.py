"""Local repair worker. The only executable recipes are those in platform custody."""

import json
import re
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from .build import build
from .pairs import manifest
from .plan import SHA, WORKFLOW, digest, matches, require
from .trial import git


def patch_package(root, purl, version):
    """A single direct, versioned NuGet reference, or a pin for a known transitive dependency."""
    selected = re.fullmatch(r"pkg:nuget/([a-zA-Z0-9_.-]+)@([0-9.]+)", purl)
    require(
        selected and matches(r"[0-9]+(?:\.[0-9]+){1,3}", version),
        "Unsupported dependency",
    )
    package, previous = selected.groups()
    require(
        tuple(map(int, version.split("."))) > tuple(map(int, previous.split("."))),
        "Refuse version downgrade",
    )
    project = root / "src/Api.csproj"
    require(
        not project.parent.is_symlink()
        and not project.is_symlink()
        and project.is_file()
        and project.stat().st_size <= 1024 * 1024,
        "Unsafe project",
    )
    text = project.read_text()
    require("<!" not in text, "Complex project files require team review")
    doc = ET.fromstring(text)
    require(doc.tag == "Project", "Expected a single project")
    refs = [
        element
        for element in doc.iter("PackageReference")
        if element.get("Include", "").lower() == package.lower()
    ]
    require(len(refs) <= 1, "Ambiguous package")
    if refs:
        require(refs[0].get("Version") == previous, "Source dependency changed")
        refs[0].set("Version", version)
    else:
        ET.SubElement(
            ET.SubElement(doc, "ItemGroup"),
            "PackageReference",
            Include=package,
            Version=version,
        )
    ET.indent(doc, space="  ")
    project.write_text(
        ET.tostring(doc, encoding="unicode", short_empty_elements=True) + "\n"
    )


def test_candidate(job, *, source_bundle, row, workflow, output, architecture):
    """Prepare a private review artifact. No push, dispatch, repository write or cloud access."""
    require(
        (row["repositoryId"], row["repository"], row["ownerGroup"])
        == (job["repositoryId"], job["repository"], job["owner"])
        and matches(SHA, workflow)
        and matches(SHA, job["source"]),
        "Binding changed",
    )
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / "source"
        subprocess.run(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "clone",
                "-q",
                "--no-checkout",
                source_bundle,
                source,
            ],
            check=True,
        )
        git(source, "checkout", "-q", "--detach", job["source"])
        require(
            git(source, "rev-parse", "HEAD") == job["source"],
            "Historical source changed",
        )
        proposal = job["kind"] == "dependency"
        if proposal:
            patch_package(source, job["affected"], job["replacement"])
            git(source, "add", "--", "src/Api.csproj")
            git(source, "commit", "-qm", "Propose correction for " + job["affected"])
        head = git(source, "rev-parse", "HEAD")
        tag = f"pf-candidate:{head}-{time.time_ns()}-1"
        try:
            record = build(
                source,
                head,
                row,
                WORKFLOW + "@" + workflow,
                output,
                tag,
                architecture=architecture,
            )
            require(record["source"] == head, "Incorrect checkout")
            if proposal:
                from .nuget import dependencies

                packages = dependencies(output / "image.tar")
                require(
                    any(
                        pkg["purl"]
                        == job["affected"].split("@")[0] + "@" + job["replacement"]
                        for pkg in packages
                    ),
                    "Corrected package absent from final image",
                )
                (output / "change.patch").write_text(
                    git(source, "diff", job["source"], head, "--", "src/Api.csproj")
                    + "\n"
                )
                (output / "pull-request.json").write_text(
                    json.dumps(
                        {
                            "repository": row["repository"],
                            "base": job["source"],
                            "head": head,
                            "ownerGroup": job["owner"],
                            "review": "required",
                            "published": False,
                            "title": "Update dependency "
                            + job["affected"]
                            + " to "
                            + job["replacement"],
                        },
                        indent=2,
                    )
                    + "\n"
                )
                git(source, "update-ref", "refs/heads/correction", head)
                git(
                    source,
                    "bundle",
                    "create",
                    str(output / "correction.bundle"),
                    "refs/heads/correction",
                )
            else:
                require(
                    head == job["source"]
                    and any(
                        base.endswith("@" + job["replacement"])
                        for base in record["bases"]
                    ),
                    "Expected patch absent from platform recipe",
                )
            return {
                "source": job["source"],
                "replacement": job["replacement"],
                "tested": True,
                "artifact": digest(manifest(output / "image.tar")),
            }
        finally:
            subprocess.run(
                ["docker", "image", "rm", tag], check=False, capture_output=True
            )
