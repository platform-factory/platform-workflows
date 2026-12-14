"""Check test receipts against archived source, overlay, manifest and scan evidence."""

import argparse
import gzip
import json
import shutil
import subprocess
import tarfile
import tempfile
from base64 import b64decode
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .archive import approved_manifest
from .pairs import findings, manifest
from .plan import declaration, digest, require, unique
from .provenance import verify


def review(root, pairs, bindings):
    result = {}
    require(
        len(bindings) == 2 and len(pairs) == 2, "Expected two isolated registrations"
    )
    for binding in bindings:
        name = binding["name"]
        require(
            set(pairs[name]) == {"current", "rollback"}, "Missing release or rollback"
        )
        result[name] = {}
        for role, item in pairs[name].items():
            folder = root / name / role
            public = Ed25519PublicKey.from_public_bytes(
                b64decode(item["publicKey"], validate=True)
            )
            receipt = verify(item["envelope"], public, item["expected"], test=True)
            build = json.loads(
                (folder / "build.json").read_bytes(), object_pairs_hook=unique
            )
            require(
                all(
                    build[k] == receipt[k]
                    for k in (
                        "repository",
                        "repositoryId",
                        "registryRevision",
                        "source",
                        "builder",
                        "recipe",
                        "bases",
                        "runtime",
                        "archiveDigest",
                    )
                )
                and all(
                    build[k] == binding[k] for k in ("domain", "ownerGroup", "profile")
                )
                and build["runtime"].startswith(build["version"] + "."),
                "Archived build differs from the signed record or registration",
            )
            require(
                all(
                    receipt[k] == binding[k]
                    for k in ("repository", "repositoryId", "registryRevision")
                ),
                "G01 binding mismatch",
            )
            raw = (folder / "manifest.json").read_bytes()
            approved_manifest(receipt, item["expected"]["image"], raw)
            index = (folder / "index.json").read_bytes()
            (descriptor,) = json.loads(index)["manifests"]
            require(
                descriptor["digest"] == receipt["digest"]
                and descriptor["size"] == len(raw),
                "Archived index does not select the signed manifest",
            )
            report = gzip.decompress((folder / "findings.json.gz").read_bytes())
            sbom = gzip.decompress((folder / "image.spdx.json.gz").read_bytes())
            require(
                digest(report) == receipt["scanDigest"] == item["scan"]["scanDigest"]
                and digest(sbom) == receipt["inventoryDigest"],
                "Archived scan evidence changed",
            )
            scan = json.loads(report)
            packages = [p for row in scan["results"] for p in row["packages"]]
            require(
                findings(scan, item["scan"]["at"]) == item["scan"]["findings"],
                "Normalized findings changed",
            )
            with tempfile.TemporaryDirectory() as tmp:
                subprocess.run(
                    ["git", "clone", "-q", "--bare", folder / "sources.bundle", tmp],
                    check=True,
                )

                def show(obj):
                    return subprocess.check_output(["git", "-C", tmp, "show", obj])

                workload = declaration(show(receipt["source"] + ":workload.yaml"))
                require(
                    workload["name"] == name
                    and workload["domain"] == binding["domain"]
                    and workload["runtime"] == binding["profile"]
                    and workload["build"]
                    == {k: build[k] for k in ("language", "version")}
                    and item["overlay"] != receipt["source"],
                    "Wrong workload identity or source selection",
                )
                overlay = json.loads(show(item["overlay"] + ":k8s/dev/selection.json"))
                require(
                    overlay
                    == {
                        "source": receipt["source"],
                        "image": receipt["image"] + "@" + receipt["digest"],
                    },
                    "Overlay differs from the verified image",
                )
            result[name][role] = {
                "ecosystems": sorted({p["package"]["ecosystem"] for p in packages}),
                "imagePackages": len(packages),
                "nugetPackages": len(scan["nuget"]["inventory"]["components"]),
                "findingGroups": len(item["scan"]["findings"]),
                "signature": "verified using synthetic trust",
                "indexDigest": digest(index),
                "manifestDigest": receipt["digest"],
                "configDigest": json.loads(raw)["config"]["digest"],
            }
        require(
            pairs[name]["current"]["expected"]["digest"]
            != pairs[name]["rollback"]["expected"]["digest"],
            "Rollback must be a distinct release",
        )
    return result


def collect(source, target):
    """Retain portable public receipts and compressed reports without a signing credential."""
    pairs = json.loads((source / "pairs.json").read_text())
    bindings = json.loads((source / "bindings.json").read_text())
    for name in pairs:
        for role in ("current", "rollback"):
            folder = source / name / role
            output = target / "B04" / name / role
            output.mkdir(parents=True)
            for name_ in ("findings.json", "image.spdx.json"):
                (output / (name_ + ".gz")).write_bytes(
                    gzip.compress((folder / name_).read_bytes(), mtime=0)
                )
            (output / "manifest.json").write_bytes(manifest(folder / "image.tar"))
            with tarfile.open(folder / "image.tar") as archive:
                (output / "index.json").write_bytes(
                    archive.extractfile("index.json").read()
                )
            for filename in ("sources.bundle", "build.json"):
                shutil.copyfile(folder / filename, output / filename)
    summary = review(target / "B04", pairs, bindings)
    for suffix, obj in (
        ("pairs", pairs),
        ("bindings", bindings),
        ("coverage", summary),
    ):
        (target / f"B04-{suffix}.json").write_text(json.dumps(obj, indent=2) + "\n")


def review_runtime(root, pairs, summary):
    """Reconcile retained kind observations against signed B04 receipts."""
    events = json.loads((root / "B04-kind.json").read_text())
    require(
        len(events) == 6 and len({item["podUid"] for item in events}) == 6,
        "Expected six distinct Pod observations",
    )
    bindings = {
        r["name"]: r for r in json.loads((root / "B04-bindings.json").read_text())
    }
    observed = set()
    for item in events:
        environment, namespace, name = item["target"].split("/")
        operation = item["operation"]
        role = "rollback" if operation == "rollback" else "current"
        pair, checked = pairs[name][role], summary[name][role]
        expected = pair["expected"]
        ref = expected["image"] + "@" + expected["digest"]
        require(
            environment == "development"
            and namespace == bindings[name]["domain"]
            and item["repositoryId"] == bindings[name]["repositoryId"]
            and item["image"] == item["nodeRepoDigest"] == ref
            and ref in item["crictlRepoDigests"]
            and item["ready"] is True
            and item["http"] == "Healthy"
            and item["promotion"] == "allow"
            and [a["allowed"] for a in item["admissionPreflight"]] == [False, True],
            "Unhealthy or unauthorized observation",
        )
        require(
            item["source"] == expected["source"]
            and item["overlay"] == pair["overlay"]
            and item["scanDigest"] == pair["scan"]["scanDigest"]
            and item["digest"] == expected["digest"] == checked["manifestDigest"]
            and item["configDigest"] == checked["configDigest"]
            and item["indexDigest"] == checked["indexDigest"]
            and item["runtimeImageId"].split("@")[-1]
            in (checked["indexDigest"], checked["manifestDigest"]),
            "Observed image does not match the verified release",
        )
        observed.add((name, operation))
    require(
        observed
        == {
            (name, step)
            for name in pairs
            for step in ("current", "replacement", "rollback")
        },
        "Incomplete rollout evidence",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument(
        "--collect", type=Path, help="Collect a new trusted_build.pairs run"
    )
    args = parser.parse_args()
    base = args.evidence.resolve()
    if args.collect:
        collect(args.collect.resolve(), base)
    pairs = json.loads((base / "B04-pairs.json").read_text())
    summary = review(
        base / "B04", pairs, json.loads((base / "B04-bindings.json").read_text())
    )
    if (base / "B04-kind.json").exists():
        review_runtime(base, pairs, summary)
    print(json.dumps(summary, indent=2))
