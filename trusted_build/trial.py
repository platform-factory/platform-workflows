"""Disposable synthetic source history for exercising central recipes with Docker."""

import argparse
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from .build import build
from .plan import ROOT, registration
from .plan import workflow as workflow_path


def git(root, *args):
    return subprocess.check_output(
        [
            "git",
            "-C",
            root,
            "-c",
            "user.name=Synthetic",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            *args,
        ],
        text=True,
    ).strip()


def example(index):
    config = json.loads((ROOT / "examples/registrations.json").read_text())
    row = config["registrations"][index]
    return registration(config, row["repository"], row["repositoryId"], row["ownerId"])


def source(root, index):
    row = example(index)
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    if index == 0:
        shutil.copytree(ROOT.parent / "hello-world/src", root / "src")
        shutil.copyfile(
            ROOT.parent / "hello-world/workload.yaml", root / "workload.yaml"
        )
    else:
        shutil.copyfile(
            ROOT.parent / "platform-domains/examples/python-http/server.py",
            root / "server.py",
        )
        (root / "workload.yaml").write_text(
            "name: returns-api\ndomain: returns\nruntime: http\n"
            'build: {language: python, version: "3.13"}\ndependencies: []\n'
        )
    git(root, "add", ".")
    git(root, "commit", "-qm", "Synthetic rollback source")
    return row


def advance(root, index):
    app = root / ("src/Program.cs" if index == 0 else "server.py")
    app.write_text(app.read_text().replace("Hello, World!", "Second release"))
    git(root, "commit", "-qam", "Synthetic current source")


def run(output, pairs=False, architecture="amd64"):
    output.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as tmp:
        for index in range(2):
            root = Path(tmp) / str(index)
            row = source(root, index)
            for role in ["rollback", "current"] if pairs else ["current"]:
                if role == "current":
                    advance(root, index)
                sha = git(root, "rev-parse", "HEAD")
                tag = f"pf-candidate:{sha}-{time.time_ns()}-1"
                folder = output / row["name"] / role
                try:
                    record = build(
                        root,
                        sha,
                        row,
                        workflow_path(row) + "@" + "b" * 40,
                        folder,
                        tag,
                        architecture=architecture,
                    )
                    print(json.dumps(record), flush=True)
                finally:
                    subprocess.run(
                        ["docker", "image", "rm", tag], check=False, capture_output=True
                    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--pairs", action="store_true")
    parser.add_argument("--architecture", choices=["amd64", "arm64"], default="amd64")
    args = parser.parse_args()
    run(args.output, args.pairs, args.architecture)
