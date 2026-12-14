"""Prepare an offline build installation from trusted registry resolver output."""

import argparse
import json
from pathlib import Path

from . import plan

BINDING = {
    "domain",
    "name",
    "profile",
    "repository",
    "repositoryId",
    "ownerGroup",
    "registryRevision",
}


def enroll(bindings, *, organization, owner_id, project, number, registry_revision):
    """Consume registry.ownership.resolve results and separate installation metadata."""
    plan.require(
        isinstance(bindings, list)
        and bindings
        and plan.matches(plan.SLUG, organization)
        and type(owner_id) is int
        and owner_id > 0
        and plan.matches(plan.SHA, registry_revision),
        "Expected resolved workloads, organization, numeric owner and registry pin",
    )
    profiles = {
        profile
        for versions in json.loads(
            (plan.RECIPES / "build-v1.json").read_text()
        ).values()
        for supported in versions.values()
        for profile in supported
    }
    rows = []
    owners = {}
    for binding in bindings:
        plan.require(
            isinstance(binding, dict)
            and BINDING <= binding.keys()
            and binding["registryRevision"] == registry_revision
            and plan.matches(plan.SHA, binding.get("registrationRevision"))
            and plan.matches(plan.SLUG, binding["name"])
            and plan.matches(plan.SLUG, binding["domain"])
            and binding["repository"] == f"{organization}/{binding['name']}"
            and isinstance(binding["profile"], str)
            and binding["profile"] in profiles
            and owners.setdefault(binding["domain"], binding["ownerGroup"])
            == binding["ownerGroup"],
            "Binding conflicts with registry, domain owner or installation",
        )
        row = {key: binding[key] for key in sorted(BINDING)}
        rows.append(dict(row, ownerId=str(owner_id), project=project, number=number))
    index = {
        "version": 1,
        "scope": "local-only",
        "registrations": sorted(rows, key=lambda r: r["repository"]),
    }
    for row in rows:
        plan.registration(
            index, row["repository"], row["repositoryId"], str(owner_id), local=True
        )
    return index


def resolve_local(
    index_path, binding, *, owner_id, source, revision, workflow_revision, context
):
    """Check a current trusted binding against the installation and prepare Git inputs."""
    index = json.loads(Path(index_path).read_text(), object_pairs_hook=plan.unique)
    plan.require(
        isinstance(binding, dict)
        and BINDING <= binding.keys()
        and type(owner_id) is int
        and owner_id > 0
        and plan.matches(plan.SHA, workflow_revision),
        "Invalid binding, owner or workflow revision",
    )
    row = plan.registration(
        index, binding["repository"], binding["repositoryId"], str(owner_id), local=True
    )
    plan.require(
        all(row.get(k) == binding[k] for k in BINDING),
        "Installed workload differs from the current registry binding",
    )
    owner = row["repository"].split("/")[0]
    builder = f"{owner}/{plan.WORKFLOW_PATH}@{workflow_revision}"
    context = Path(context)
    context.mkdir(parents=True, exist_ok=False)
    return plan.inputs(Path(source), revision, row, builder, context, local=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bindings", type=Path)
    parser.add_argument("--organization", required=True)
    parser.add_argument("--owner-id", type=int, required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--number", required=True)
    parser.add_argument("--registry-revision", required=True)
    arguments = vars(parser.parse_args())
    contents = arguments.pop("bindings").read_text()
    snapshot = enroll(json.loads(contents, object_pairs_hook=plan.unique), **arguments)
    print(json.dumps(snapshot, indent=2, sort_keys=True))
