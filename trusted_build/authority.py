"""Independent installation, run and registry evidence for private publication."""

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

from . import managed, plan
from .plan import matches, require, unique

ISSUER = "https://token.actions.githubusercontent.com"
ID = managed.ID
PREDICATE = "https://platform-factory.github.io/build/v1"
NATIVE = "github-native"
REGISTRY = "us-central1-docker.pkg.dev"
MAX_JSON = 2**20


def parse(raw):
    require(0 < len(raw) <= MAX_JSON, "Invalid message size")

    def bad(_):
        raise ValueError("Invalid JSON")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=bad)


def file_bytes(path, *, private=False):
    p = Path(path)
    require(
        p.is_absolute()
        and p.is_file()
        and not p.is_symlink()
        and p.stat().st_size <= MAX_JSON,
        "Expected a bounded regular file",
    )
    if private:
        stat = p.stat()
        require(
            stat.st_uid == os.geteuid()
            and not stat.st_mode & 0o077
            and stat.st_nlink == 1,
            "Protect service credentials",
        )
    return p.read_bytes()


@dataclass(frozen=True)
class Policy:
    sha: str
    owner_id: str
    control_id: str
    signing: dict
    index: dict

    def row(self, repository, repository_id):
        row = plan.registration(self.index, repository, repository_id, self.owner_id)
        return dict(row, signing=self.signing)

    def bound(self, row, source, run_id, attempt):
        require(
            matches(plan.SHA, source)
            and int(source, 16)
            and matches(ID, run_id)
            and matches(ID, attempt),
            "Invalid run coordinates",
        )
        return {
            "repository": row["repository"],
            "repository_id": row["repositoryId"],
            "repository_owner_id": self.owner_id,
            "repository_owner": row["repository"].split("/")[0],
            "repository_visibility": "private",
            "sha": source,
            "ref": "refs/heads/main",
            "event_name": "push",
            "run_id": run_id,
            "run_attempt": attempt,
            "job_workflow_ref": plan.workflow(row) + "@" + self.sha,
            "job_workflow_sha": self.sha,
            "runner_environment": "github-hosted",
        }


def load(path):
    """The operator pins the entire signed control commit and independent registrar."""
    settings = parse(file_bytes(path))
    require(
        set(settings)
        == {
            "workflowSHA",
            "ownerId",
            "workflowRepositoryId",
            "registrarSHA256",
            "project",
            "projectNumber",
            "signing",
        },
        "Unknown trust configuration",
    )
    sha = settings["workflowSHA"]
    root = plan.ROOT
    require(
        matches(plan.SHA, sha)
        and int(sha, 16)
        and plan.git(root, "rev-parse", "HEAD").decode().strip() == sha
        and not plan.git(root, "status", "--porcelain", "--untracked-files=all"),
        "Wrong control revision or dirty signer",
    )
    require(
        hashlib.sha256(file_bytes(root / "registrar.allowed_signers")).hexdigest()
        == settings["registrarSHA256"],
        "Unexpected registrar",
    )
    body, index = managed.verify_index(root, sha, datetime.now(UTC))
    row = index["registrations"][0]
    require(
        settings["signing"] == body["signing"]
        and settings["workflowRepositoryId"] == body["workflowRepositoryId"]
        and row["ownerId"] == settings["ownerId"]
        and row["project"] == settings["project"]
        and row["number"] == settings["projectNumber"],
        "Unapproved installation",
    )
    return Policy(
        sha,
        settings["ownerId"],
        settings["workflowRepositoryId"],
        body["signing"],
        index,
    )


def attempt_data(run, identity, *, completed):
    """Verify the attempt, not just the latest run or a user-provided success flag."""
    repo = run["repository"]
    require(
        run["event"] == "push"
        and run["head_branch"] == "main"
        and run["head_sha"] == identity["sha"]
        and str(run["id"]) == identity["run_id"]
        and str(run["run_attempt"]) == identity["run_attempt"]
        and repo["private"] is True
        and repo["full_name"] == identity["repository"]
        and str(repo["id"]) == identity["repository_id"]
        and str(repo["owner"]["id"]) == identity["repository_owner_id"]
        and repo["owner"]["login"] == identity["repository_owner"],
        "Unexpected GitHub run",
    )
    if completed:
        require(
            run["status"] == "completed" and run["conclusion"] == "success",
            "An incomplete run cannot authorize a candidate",
        )
    else:
        require(
            run["status"] == "in_progress" and run["conclusion"] is None,
            "Publisher run is no longer active",
        )
    refs = [
        w
        for w in run["referenced_workflows"]
        if "/platform-workflows/.github/workflows/publish" in w["path"]
    ]
    require(
        len(refs) == 1
        and refs[0]["path"] == identity["job_workflow_ref"]
        and refs[0]["sha"] == identity["job_workflow_sha"],
        "Unapproved reusable workflow",
    )


def github(path):
    import requests

    token = (
        file_bytes(os.environ["PF_RUN_TOKEN_FILE"], private=True)
        .decode("ascii")
        .strip()
    )
    require(token and "\n" not in token, "Missing Actions reader")
    with requests.Session() as s:
        s.trust_env = False
        with s.get(
            "https://api.github.com/repos/" + path,
            headers={
                "Authorization": "Bearer " + token,
                "Accept": "application/vnd.github+json",
            },
            allow_redirects=False,
            timeout=12,
            stream=True,
        ) as response:
            require(response.status_code == 200, "GitHub readback unavailable")
            return parse(response.raw.read(MAX_JSON + 1, decode_content=True))


def protection(data, check):
    reviews = data["required_pull_request_reviews"]
    checks = data["required_status_checks"]
    count = reviews["required_approving_review_count"]
    bypass = reviews.get("bypass_pull_request_allowances", {})
    require(
        data["enforce_admins"]["enabled"] is True
        and data["allow_force_pushes"]["enabled"] is False
        and data["allow_deletions"]["enabled"] is False
        and reviews["dismiss_stale_reviews"] is True
        and reviews["require_code_owner_reviews"] is True
        and reviews["require_last_push_approval"] is True
        and type(count) is int
        and count >= 1
        and isinstance(bypass, dict)
        and all(v == [] for v in bypass.values())
        and checks["strict"] is True
        and [r["app_id"] for r in checks["checks"] if r["context"] == check] == [15368],
        "Missing effective branch controls",
    )


def required_check(name, sha, context):
    evidence = github(
        f"{name}/commits/{sha}/check-runs?check_name={quote(context)}&filter=latest&per_page=2"
    )
    require(
        evidence["total_count"] == 1 and len(evidence["check_runs"]) == 1,
        "Ambiguous check",
    )
    item = evidence["check_runs"][0]
    require(
        item["name"] == context
        and item["head_sha"] == sha
        and item["app"]["id"] == 15368
        and item["status"] == "completed"
        and item["conclusion"] == "success",
        "Unsuccessful required check",
    )


def github_evidence(policy, identity, *, completed):
    control = identity["repository_owner"] + "/platform-workflows"
    for name, number in (
        (identity["repository"], identity["repository_id"]),
        (control, policy.control_id),
    ):
        repo = github(name)
        require(
            repo["full_name"] == name
            and str(repo["id"]) == number
            and str(repo["owner"]["id"]) == policy.owner_id
            and repo["owner"]["login"] == identity["repository_owner"]
            and repo["private"] is True
            and repo["fork"] is False
            and repo["archived"] is False
            and repo["disabled"] is False
            and repo["default_branch"] == "main",
            "Repository or owner changed",
        )
        main = github(name + "/branches/main")
        require(
            main["protected"] is True
            and (name != control or main["commit"]["sha"] == policy.sha),
            "Unprotected or changed control branch",
        )
        context = "verify registered builds" if name == control else "verify"
        protection(github(name + "/branches/main/protection"), context)
        if name == control or completed:
            required_check(
                name, policy.sha if name == control else identity["sha"], context
            )
    run = github(
        identity["repository"]
        + "/actions/runs/"
        + identity["run_id"]
        + "/attempts/"
        + identity["run_attempt"]
    )
    attempt_data(run, identity, completed=completed)


def registry_evidence(row, identity, digest):
    """Fetch raw manifest bytes by both immutable run tag and subject digest."""
    import google.auth
    from google.auth.transport.requests import AuthorizedSession

    require(matches(plan.DIGEST, digest), "Invalid image digest")
    tag = "-".join(identity[k] for k in ("sha", "run_id", "run_attempt"))
    image = plan.identity(row)["image"]
    require(image.startswith(REGISTRY + "/"), "Unexpected registry")
    url = "https://" + REGISTRY + "/v2/" + image.split("/", 1)[1] + "/manifests/"
    media = [
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
    credentials, _ = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )
    with AuthorizedSession(credentials) as s:
        s.trust_env = False
        for ref in (tag, digest):
            with s.get(
                url + ref,
                headers={"Accept": ", ".join(media), "Accept-Encoding": "identity"},
                stream=True,
                allow_redirects=False,
                timeout=15,
            ) as response:
                require(
                    response.status_code == 200
                    and response.headers.get("Content-Type", "").split(";")[0] in media,
                    "Expected a single image manifest",
                )
                raw = response.raw.read(MAX_JSON + 1)
                require(
                    plan.digest(raw) == digest and parse(raw)["schemaVersion"] == 2,
                    "Registry manifest mismatch",
                )
    return raw


def check_binding(binding, signing, identity):
    require(
        isinstance(binding, dict)
        and set(binding) == {"claims", "iss", "signing", "jtiSHA256"}
        and binding["iss"] == ISSUER
        and binding["claims"] == identity
        and binding["signing"] == signing
        and matches(r"[0-9a-f]{64}", binding["jtiSHA256"]),
        "Untrusted signing identity or run",
    )
