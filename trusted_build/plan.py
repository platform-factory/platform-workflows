"""Select a trusted build from reviewed registrations and immutable Git blobs only."""

import hashlib
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RECIPES = ROOT / "recipes"
WORKFLOW_PATH = "platform-workflows/.github/workflows/publish.yml"
SHA = r"[a-f0-9]{40}"
DIGEST = r"sha256:[a-f0-9]{64}"
SLUG = r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def digest(value):
    return "sha256:" + hashlib.sha256(value).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(isinstance(key, str) and key not in result, "Ambiguous mapping")
        result[key] = value
    return result


def declaration(data):
    import yaml

    class Declaration(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            return unique(self.construct_pairs(node, deep=deep))

        def compose_node(self, parent, index):
            require(not self.check_event(yaml.AliasEvent), "Aliases are unsupported")
            return super().compose_node(parent, index)

    return yaml.load(data, Loader=Declaration)


def registration(index, repository, repository_id, owner_id, *, local=False):
    """A trial snapshot cannot be substituted for an installed publisher index."""
    fields = {"version", "registrations"}
    if local:
        fields.add("scope")
    require(
        isinstance(index, dict)
        and set(index) == fields
        and type(index["version"]) is int
        and index["version"] == 1
        and isinstance(index["registrations"], list)
        and (not local or index["scope"] == "local-only"),
        "Unknown registration format or scope",
    )
    rows = [
        r
        for r in index["registrations"]
        if r["repositoryId"] == repository_id or r["repository"] == repository
    ]
    require(len(rows) == 1, "Unknown or conflicting repository")
    row = rows[0]
    require(
        (row["repository"], row["repositoryId"], row["ownerId"])
        == (repository, repository_id, owner_id),
        "Repository identity changed",
    )
    require(
        matches(SLUG + "/" + SLUG, repository)
        and repository.split("/")[1] == row["name"]
        and matches(SLUG, row["domain"])
        and matches(SLUG, row["ownerGroup"])
        and all(
            matches(r"[1-9][0-9]{0,18}", row[k])
            for k in ("repositoryId", "ownerId", "number")
        )
        and matches(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", row["project"])
        and matches(SHA, row["registryRevision"]),
        "Invalid registration",
    )
    return row


def identity(row):
    number, project, repo = row["number"], row["project"], row["repositoryId"]
    return {
        "project": project,
        "publisher": f"pf-candidate@{project}.iam.gserviceaccount.com",
        "provider": (
            f"projects/{number}/locations/global/workloadIdentityPools/"
            f"pf-candidate-{repo}/providers/publish"
        ),
        "image": f"us-central1-docker.pkg.dev/{project}/pf-candidates/{row['name']}",
    }


def recipe(workload, row):
    require(
        isinstance(workload, dict)
        and set(workload) == {"name", "domain", "runtime", "dependencies", "build"}
        and isinstance(workload["dependencies"], list),
        "Invalid workload record",
    )
    require(
        (workload["name"], workload["domain"], workload["runtime"])
        == (row["name"], row["domain"], row["profile"]),
        "Registration mismatch",
    )
    build = workload["build"]
    require(
        isinstance(build, dict) and set(build) == {"language", "version"},
        "Only language and quoted version may select a recipe",
    )
    language, version = build["language"], build["version"]
    matrix = json.loads((RECIPES / "build-v1.json").read_text())
    require(
        isinstance(language, str)
        and isinstance(version, str)
        and row["profile"] in matrix.get(language, {}).get(version, ()),
        "Unsupported recipe or profile",
    )
    variant = "http" if row["profile"] == "http" else "task"
    path = RECIPES / f"{language}-{version}-{variant}.Dockerfile"
    bases = [
        line.split(" AS ")[0].split()[-1]
        for line in path.read_text().splitlines()
        if line.startswith("FROM ")
    ]
    require(
        bases and all(matches(r"[^@]+@" + DIGEST, base) for base in bases),
        "Unpinned platform recipe",
    )
    return path, {"recipe": digest(path.read_bytes()), "bases": bases, **build}


def check_recipe(record, row):
    """Independently re-read the pinned recipe before privileged publication."""
    _, approved = recipe(
        {
            "name": row["name"],
            "domain": row["domain"],
            "runtime": row["profile"],
            "dependencies": [],
            "build": {k: record[k] for k in ("language", "version")},
        },
        row,
    )
    require(
        all(record[k] == value for k, value in approved.items())
        and matches(r"[0-9]+\.[0-9]+\.[0-9]+", record["runtime"])
        and record["runtime"].startswith(approved["version"] + "."),
        "Unexpected recipe, base or runtime",
    )


def git(root, *args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(root), *args]
    )


def workflow(row):
    owner = row["repository"].split("/")[0]
    require(matches(SLUG, owner), "Invalid workflow owner")
    if "signing" in row:
        from .bundle import validate_signing

        validate_signing(row["signing"], row["project"])
        if row["signing"]["provider"] == "github-native":
            return f"{owner}/platform-workflows/.github/workflows/publish-native.yml"
    return f"{owner}/{WORKFLOW_PATH}"


def inputs(root, revision, row, builder, context):
    """Exclude caller Dockerfiles, ignore rules, links, hooks and checkout modifications."""
    require(
        matches(SHA, revision)
        and git(root, "rev-parse", "HEAD").decode().strip() == revision,
        "Source revision changed",
    )
    require(
        matches(re.escape(workflow(row)) + "@" + SHA, builder)
        and not builder.endswith("@" + "0" * 40),
        "Unknown workflow",
    )
    entries = {}
    for entry in git(
        root,
        "ls-tree",
        "-rz",
        revision,
        "--",
        "workload.yaml",
        "src",
        "server.py",
        "main.py",
    ).split(b"\0"):
        if not entry:
            continue
        meta, name = entry.decode().split("\t", 1)
        mode, kind, blob = meta.split()
        require(
            mode in ("100644", "100755")
            and kind == "blob"
            and all(part not in ("", ".", "..") for part in name.split("/")),
            "Only regular source files are allowed",
        )
        entries[name] = blob
    require("workload.yaml" in entries, "Missing workload declaration")
    blob = entries.pop("workload.yaml")
    require(
        int(git(root, "cat-file", "-s", blob)) <= 16384,
        "Oversized workload declaration",
    )
    doc = declaration(git(root, "cat-file", "blob", blob))
    path, info = recipe(doc, row)
    required = (
        "src/Api.csproj"
        if info["language"] == "dotnet"
        else ("server.py" if row["profile"] == "http" else "main.py")
    )
    require(required in entries, f"Missing entry point {required}")
    for name, oid in entries.items():
        if name == required or (
            info["language"] == "dotnet" and name.startswith("src/")
        ):
            dest = context / name
            dest.parent.mkdir(exist_ok=True, parents=True)
            dest.write_bytes(git(root, "cat-file", "blob", oid))
            # Non-root application users need read access to files copied into
            # the image even when the operator uses a restrictive local umask.
            dest.chmod(0o644)
    binding = {
        k: row[k]
        for k in (
            "repositoryId",
            "repository",
            "registryRevision",
            "domain",
            "ownerGroup",
            "profile",
        )
    }
    return path, dict(info, **binding, source=revision, builder=builder)
