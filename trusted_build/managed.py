"""Build a review candidate from independently resolved private registrations.

The output alone has no publication authority. The trusted registrar must
review and sign the exact bytes before an administrator pins the checkout.
"""

import argparse
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import bundle, plan
from .enroll import BINDING, enroll

PURPOSE = "platform-factory-managed-enrollment-v2"
ID = r"[1-9][0-9]{0,18}"


def enrollment(bindings, *, workflow_id, valid_from, expires, signing, **settings):
    plan.require(
        isinstance(bindings, list)
        and all(
            isinstance(row, dict)
            and set(row)
            == BINDING | {"reviewTeam", "environments", "registrationRevision"}
            and row["registrationRevision"] != "0" * 40
            and plan.matches(plan.SLUG, row["reviewTeam"])
            and isinstance(row["environments"], list)
            and row["environments"]
            and all(
                env in ("development", "staging", "production")
                for env in row["environments"]
            )
            for row in bindings
        ),
        "Expected complete resolver output, never a local registration index",
    )
    rows = enroll(bindings, **settings)["registrations"]
    body = {
        "scope": PURPOSE,
        "workflowRepositoryId": workflow_id,
        "validFrom": valid_from,
        "expires": expires,
        "registrations": rows,
        "version": 3,
        "signing": signing,
    }
    validate(body)
    return body


def validate(body, now=None):
    plan.require(
        isinstance(body, dict)
        and set(body)
        == {
            "scope",
            "version",
            "workflowRepositoryId",
            "validFrom",
            "expires",
            "registrations",
            "signing",
        }
        and body["scope"] == PURPOSE
        and type(body["version"]) is int
        and body["version"] == 3
        and plan.matches(ID, body["workflowRepositoryId"])
        and isinstance(body["registrations"], list)
        and body["registrations"],
        "Unknown registration format or scope",
    )
    for field in ("validFrom", "expires"):
        plan.require(
            plan.matches(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", body[field]),
            "Use UTC expiry",
        )
    start, end = (datetime.fromisoformat(body[k]) for k in ("validFrom", "expires"))
    plan.require(
        start < end and (now is None or start <= now < end), "Inactive enrollment"
    )
    index = {"version": 1, "registrations": body["registrations"]}
    identities, owners = set(), {}
    plan.require(
        all(
            isinstance(row, dict)
            and set(row) == BINDING | {"ownerId", "number", "project"}
            for row in index["registrations"]
        ),
        "Unexpected enrollment fields",
    )
    for row in index["registrations"]:
        plan.registration(index, row["repository"], row["repositoryId"], row["ownerId"])
        plan.require(
            row["repositoryId"] != body["workflowRepositoryId"]
            and row["name"] != "platform-workflows"
            and row["profile"] in ("http", "worker", "job", "cronjob")
            and row["registryRevision"] != "0" * 40
            and owners.setdefault(row["domain"], row["ownerGroup"])
            == row["ownerGroup"],
            "Conflicting enrollment",
        )
        identities.add(
            (
                row["repository"].split("/")[0],
                row["ownerId"],
                row["registryRevision"],
                row["project"],
                row["number"],
            )
        )
    plan.require(len(identities) == 1, "Mixed installations")
    bundle.validate_signing(body["signing"], index["registrations"][0]["project"])
    return index


def verify_index(root, sha, now, *, allow_empty=False):
    require = plan.require
    names = (
        "registrations.json",
        "registrations.json.sig",
        "registrar.allowed_signers",
    )
    if allow_empty:
        empty = json.loads(
            plan.git(root, "show", f"{sha}:registrations.json"),
            object_pairs_hook=plan.unique,
        )
        if (
            (root / names[0]).is_file()
            and not (root / names[0]).is_symlink()
            and (root / names[0]).read_bytes()
            == plan.git(root, "show", f"{sha}:registrations.json")
            and empty == {"version": 1, "registrations": []}
            and type(empty["version"]) is int
            and all(not (root / name).exists() for name in names[1:])
        ):
            return None
    for name in names:
        path = root / name
        require(
            path.is_file()
            and not path.is_symlink()
            and path.read_bytes() == plan.git(root, "show", f"{sha}:{name}"),
            "Missing or edited enrollment proof",
        )
    raw = (root / names[0]).read_bytes()
    result = subprocess.run(
        [
            "ssh-keygen",
            "-Y",
            "verify",
            "-f",
            str(root / names[2]),
            "-I",
            "pf-registrar",
            "-n",
            PURPOSE,
            "-s",
            str(root / names[1]),
        ],
        input=raw,
        capture_output=True,
        timeout=10,
        check=False,
    )
    require(result.returncode == 0, "Unapproved enrollment signature")
    body = json.loads(raw, object_pairs_hook=plan.unique)
    return body, validate(body, now)


def reviewed(root, env, now):
    require = plan.require
    sha = env.get("CONTROL_SHA")
    require(
        plan.matches(plan.SHA, sha)
        and sha != "0" * 40
        and sha == env.get("APPROVED_WORKFLOW_SHA")
        and env.get("GITHUB_EVENT_NAME") == "push"
        and env.get("GITHUB_REF") == "refs/heads/main"
        and plan.git(root, "rev-parse", "HEAD").decode().strip() == sha,
        "Unexpected managed workflow or control checkout",
    )
    body, index = verify_index(root, sha, now)
    row = plan.registration(
        index,
        env["GITHUB_REPOSITORY"],
        env["GITHUB_REPOSITORY_ID"],
        env["GITHUB_REPOSITORY_OWNER_ID"],
    )
    require(
        body["workflowRepositoryId"] == env["CONTROL_ID"]
        and env["GITHUB_REPOSITORY_OWNER"] + "/" + row["name"] == row["repository"],
        "Control repository or organization changed",
    )
    record = dict(row, signing=body["signing"])
    require(
        env.get("PF_CONTROL_WORKFLOW") == plan.workflow(record).split("/")[-1],
        "This workflow is not authorized by the signed provider selection",
    )
    return record


def installed(env):
    return reviewed(plan.ROOT, env, datetime.now(UTC))


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        commit = plan.git(plan.ROOT, "rev-parse", "HEAD").decode().strip()
        verify_index(plan.ROOT, commit, datetime.now(UTC), allow_empty=True)
        sys.exit(0)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bindings", type=Path)
    parser.add_argument("--organization", required=True)
    parser.add_argument("--owner-id", type=int, required=True)
    parser.add_argument("--workflow-id", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--number", required=True)
    parser.add_argument("--registry-revision", required=True)
    parser.add_argument("--valid-from", required=True)
    parser.add_argument("--expires", required=True)
    parser.add_argument(
        "--signing",
        type=Path,
        required=True,
        help="Reviewed signing object from the installation profile",
    )
    args = vars(parser.parse_args())
    args["signing"] = json.loads(
        args["signing"].read_bytes(), object_pairs_hook=plan.unique
    )
    data = json.loads(args.pop("bindings").read_bytes(), object_pairs_hook=plan.unique)
    print(json.dumps(enrollment(data, **args), indent=2, sort_keys=True))
