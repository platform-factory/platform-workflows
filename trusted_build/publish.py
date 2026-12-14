"""Isolated publisher. Do not check out source, start containers or run application code."""

import json
import os
import sys
from pathlib import Path

from .build import docker
from .plan import (
    DIGEST,
    SHA,
    WORKFLOW,
    check_recipe,
    identity,
    installation,
    matches,
    require,
)
from .scan import inspect


def verify(folder, row, env):
    record = inspect(folder)
    sha = env["GITHUB_SHA"]
    require(
        record["architecture"] == "amd64"
        and matches(SHA, sha)
        and record["source"] == sha
        and record["tag"]
        == f"pf-candidate:{sha}-{env['GITHUB_RUN_ID']}-{env['GITHUB_RUN_ATTEMPT']}"
        and record["builder"] == WORKFLOW + "@" + env["CONTROL_SHA"]
        and matches(SHA, env["CONTROL_SHA"]),
        "Unexpected build inputs",
    )
    for k in (
        "repository",
        "repositoryId",
        "registryRevision",
        "domain",
        "ownerGroup",
        "profile",
    ):
        require(record[k] == row[k], "Unexpected build identity")
    check_recipe(record, row)
    return record


def main(mode, env):
    row = installation(
        env["GITHUB_REPOSITORY"],
        env["GITHUB_REPOSITORY_ID"],
        env["GITHUB_REPOSITORY_OWNER_ID"],
    )
    folder = Path(env["RUNNER_TEMP"]) / "candidate"
    record = verify(folder, row, env)
    destination = identity(row)
    if mode == "prepare":
        docker("load", "--input", folder / "image.tar")
        tag = destination["image"] + ":" + record["tag"].split(":")[1]
        docker("tag", record["tag"], tag)
        with Path(env["GITHUB_OUTPUT"]).open("a") as output:
            for key, value in dict(destination, tag=tag).items():
                print(f"{key}={value}", file=output)
    else:
        require(
            mode == "predicate" and matches(DIGEST, env["DIGEST"]),
            "Missing registry receipt",
        )
        record.update(image=destination["image"], digest=env["DIGEST"])
        (folder / "predicate.json").write_text(json.dumps(record, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1], os.environ)
