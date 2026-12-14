"""Read-only build runner. No cloud identity, application checkout execution or deployment."""

import hashlib
import http.client
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

from .plan import SHA, WORKFLOW, inputs, installation, matches, require


def docker(*args, timeout=120):
    return subprocess.check_output(
        ["docker", *map(str, args)], timeout=timeout, text=True
    ).strip()


def checksum(path):
    with path.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def smoke(image, profile, architecture="amd64"):
    args = [
        "run",
        "--detach",
        "--platform",
        f"linux/{architecture}",
        "--read-only",
        "--cap-drop=ALL",
        "--pids-limit=100",
        "--security-opt=no-new-privileges",
        "--memory=256m",
    ]
    args += (
        ["--publish", "127.0.0.1::8080"] if profile == "http" else ["--network=none"]
    )
    cid = docker(*args, image)
    try:
        if profile == "http":
            address = docker("port", cid, "8080/tcp")
            require(
                address.startswith("127.0.0.1:"), "Expected loopback-only health check"
            )
            for _ in range(25):
                conn = http.client.HTTPConnection(address, timeout=2)
                try:
                    conn.request("GET", "/healthz")
                    if 200 <= conn.getresponse().status < 300:
                        return
                except (OSError, http.client.HTTPException):
                    pass
                finally:
                    conn.close()
                time.sleep(1)
            raise ValueError("HTTP health probe failed")
        if profile == "worker":
            time.sleep(5)
            require(
                docker("inspect", "-f", "{{.State.Running}}", cid) == "true",
                "Worker exited during startup",
            )
        else:
            require(
                profile in ("job", "cronjob")
                and docker("wait", cid, timeout=300) == "0",
                "Batch execution failed",
            )
    finally:
        docker("rm", "-f", cid)


def build(root, revision, row, builder, folder, tag, *, architecture="amd64"):
    require(architecture in ("amd64", "arm64"), "Unsupported architecture")
    require(
        matches(r"pf-candidate:[a-f0-9]{40}-[0-9]+-[0-9]+", tag)
        and tag.startswith(f"pf-candidate:{revision}-"),
        "Invalid candidate tag",
    )
    folder.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory() as tmp:
        recipe, record = inputs(root, revision, row, builder, Path(tmp))
        docker(
            "build",
            "--quiet",
            f"--platform=linux/{architecture}",
            "--provenance=false",
            "--load",
            "--pull",
            "--file",
            recipe,
            "--tag",
            tag,
            tmp,
            timeout=900,
        )
    meta = json.loads(docker("image", "inspect", tag))[0]
    config = meta["Config"]
    require(
        meta["Architecture"] == architecture
        and matches(r"[1-9][0-9]*(:[1-9][0-9]*)?", config["User"]),
        "Wrong architecture or user",
    )
    key = "ASPNET_VERSION" if record["language"] == "dotnet" else "PYTHON_VERSION"
    runtime = dict(pair.split("=", 1) for pair in config["Env"])[key]
    require(runtime.startswith(record["version"] + "."), "Wrong runtime")
    smoke(tag, row["profile"], architecture)
    archive = folder / "image.tar"
    docker("save", "-o", archive, tag)
    record.update(
        architecture=architecture,
        tag=tag,
        runtime=runtime,
        archiveDigest=checksum(archive),
    )
    (folder / "build.json").write_text(json.dumps(record, sort_keys=True))
    return record


if __name__ == "__main__":
    env = os.environ
    row = installation(
        env["GITHUB_REPOSITORY"],
        env["GITHUB_REPOSITORY_ID"],
        env["GITHUB_REPOSITORY_OWNER_ID"],
    )
    sha = env["GITHUB_SHA"]
    require(matches(SHA, sha), "Missing Git pin")
    tag = f"pf-candidate:{sha}-{env['GITHUB_RUN_ID']}-{env['GITHUB_RUN_ATTEMPT']}"
    build(
        Path(env["GITHUB_WORKSPACE"]) / "application",
        sha,
        row,
        f"{WORKFLOW}@{env['CONTROL_SHA']}",
        Path(env["RUNNER_TEMP"]) / "candidate",
        tag,
    )
