"""OIDC-authorized signing service. Run only on a platform-controlled host behind TLS."""

import argparse
import hashlib
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path

import jwt

from . import authority as auth
from . import bundle, plan
from .plan import matches, require
from .provenance import FIELDS, canonical, subject

CLAIMS = {
    "iss",
    "sub",
    "aud",
    "iat",
    "nbf",
    "exp",
    "jti",
    "repository",
    "repository_id",
    "repository_owner_id",
    "repository_owner",
    "repository_visibility",
    "sha",
    "ref",
    "event_name",
    "run_id",
    "run_attempt",
    "job_workflow_ref",
    "job_workflow_sha",
    "runner_environment",
}


def jwk(token):
    import requests

    header = jwt.get_unverified_header(token)
    require(
        header.get("alg") == "RS256"
        and matches(r"[A-Za-z0-9_.-]{1,200}", header.get("kid")),
        "Untrusted signing header",
    )
    with requests.Session() as session:
        session.trust_env = False
        response = session.get(
            auth.ISSUER + "/.well-known/jwks", timeout=10, allow_redirects=False
        )
        require(response.status_code == 200, "GitHub issuer unavailable")
        keys = auth.parse(response.content)["keys"]
    (value,) = [
        key
        for key in keys
        if key.get("kid") == header["kid"]
        and key.get("kty") == "RSA"
        and key.get("use", "sig") == "sig"
        and key.get("alg", "RS256") == "RS256"
    ]
    return jwt.PyJWK.from_dict(value, algorithm="RS256").key


def authenticate(token, policy):
    require(
        policy.signing["provider"] != auth.NATIVE
        and isinstance(token, str)
        and matches(r"[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+", token)
        and len(token) <= 32768,
        "Expected a signed workflow identity",
    )
    # Reject duplicates before library parsing, including ambiguous claim names.
    for part in token.split(".")[:2]:
        auth.parse(jwt.utils.base64url_decode(part.encode()))
    claims = jwt.decode(
        token,
        jwk(token),
        algorithms=["RS256"],
        issuer=auth.ISSUER,
        audience=policy.signing["endpoint"],
        options={"require": sorted(CLAIMS), "strict_aud": True},
    )
    require(
        all(type(claims[k]) is int for k in ("iat", "nbf", "exp"))
        and 0 < claims["exp"] - claims["iat"] <= 900
        and matches(r"[A-Za-z0-9_.-]{8,200}", claims["jti"]),
        "Unusable token interval or ID",
    )
    row = policy.row(claims["repository"], claims["repository_id"])
    identity = policy.bound(row, claims["sha"], claims["run_id"], claims["run_attempt"])
    require(
        all(claims[k] == v for k, v in identity.items()), "Untrusted workflow identity"
    )
    return row, identity, claims


def statement(row, identity, record, jti_hash):
    """Never sign a caller-provided subject, workflow identity or custom statement."""
    image = plan.identity(row)["image"]
    fields = FIELDS - {"candidateImage"} | {
        "language",
        "version",
        "tag",
        "profile",
        "ownerGroup",
        "domain",
        "architecture",
    }
    require(
        isinstance(record, dict) and set(record) == fields, "Unknown evidence fields"
    )
    for key in (
        "repository",
        "repositoryId",
        "registryRevision",
        "profile",
        "ownerGroup",
        "domain",
    ):
        require(row[key] == record[key], "Wrong protected registration")
    tag = "pf-candidate:" + "-".join(
        identity[k] for k in ("sha", "run_id", "run_attempt")
    )
    require(
        record["tag"] == tag
        and record["source"] == identity["sha"]
        and record["builder"] == identity["job_workflow_ref"]
        and record["image"] == image
        and record["architecture"] == "amd64",
        "Unapproved statement coordinates",
    )
    plan.check_recipe(record, row)
    subject(
        {
            **{k: record[k] for k in FIELDS - {"candidateImage", "image"}},
            "candidateImage": image,
            "image": image.replace("/pf-candidates/", "/pf-approved/"),
        }
    )
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": auth.PREDICATE,
        "subject": [{"name": image, "digest": {"sha256": record["digest"][7:]}}],
        "predicate": {
            **record,
            "authority": {
                "claims": identity,
                "jtiSHA256": jti_hash,
                "iss": auth.ISSUER,
                "signing": row["signing"],
            },
        },
    }


def ledger(path, *, initialize=False):
    path = Path(path)
    require(
        path.is_absolute()
        and not path.is_symlink()
        and path.parent.is_dir()
        and path.parent.stat().st_uid == os.geteuid()
        and not path.parent.stat().st_mode & 0o077,
        "Use a persistent private ledger directory",
    )
    if initialize:
        path.touch(mode=0o600, exist_ok=False)
    st = path.stat()
    require(
        st.st_uid == os.geteuid()
        and not st.st_mode & 0o077
        and st.st_nlink == 1
        and path.is_file(),
        "Protect the signer ledger",
    )
    db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=8)
    db.execute("PRAGMA trusted_schema=OFF")
    if initialize:
        db.execute(
            "CREATE TABLE requests (nonce TEXT PRIMARY KEY, attempt TEXT UNIQUE NOT NULL, statement TEXT NOT NULL, created INTEGER NOT NULL, bundle TEXT)"
        )
        db.execute(
            "CREATE TABLE probes (policy TEXT PRIMARY KEY, checked INTEGER NOT NULL)"
        )
        db.commit()
    db.execute("SELECT nonce,attempt,statement,created,bundle FROM requests LIMIT 0")
    return db


def sign(data, policy):
    return bundle.sign(
        data,
        policy.signing,
        auth.file_bytes(os.environ["PF_SIGNING_PUBLIC_KEY_FILE"]),
        binary=os.environ["PF_COSIGN"],
        binary_sha256=os.environ["PF_COSIGN_SHA256"],
    )


def issue(policy, token, record, db_path):
    row, identity, claims = authenticate(token, policy)
    jti_hash = hashlib.sha256(claims["jti"].encode()).hexdigest()
    data = statement(row, identity, record, jti_hash)
    attempt = "/".join(identity[k] for k in ("repository_id", "run_id", "run_attempt"))
    with closing(ledger(db_path)) as db:
        # Reserve once even after timeouts. Recover by reviewing a new run attempt.
        with db:
            db.execute(
                "INSERT INTO requests VALUES (?,?,?,?,NULL)",
                (jti_hash, attempt, plan.digest(canonical(data)), int(time.time())),
            )
        auth.github_evidence(policy, identity, completed=False)
        auth.registry_evidence(row, identity, record["digest"])
        require(int(time.time()) < claims["exp"], "Expired signing proof")
        result = sign(data, policy)
        with db:
            db.execute(
                "UPDATE requests SET bundle=? WHERE nonce=?",
                (plan.digest(result), jti_hash),
            )
        return result


def preflight(policy, db_path, *, probe=True):
    require(policy.signing["provider"] != auth.NATIVE, "Select an external signer")
    require(
        auth.file_bytes(os.environ["PF_RUN_TOKEN_FILE"], private=True).strip(),
        "Missing reader",
    )
    public = auth.file_bytes(os.environ["PF_SIGNING_PUBLIC_KEY_FILE"])
    bundle.check_key(policy.signing, public)
    fingerprint = plan.digest(
        canonical([policy.sha, policy.signing, policy.control_id, policy.owner_id])
    )
    with closing(ledger(db_path)) as db:
        if not probe:
            status = db.execute(
                "SELECT checked FROM probes WHERE policy=?", (fingerprint,)
            ).fetchone()
            require(
                status and 0 <= int(time.time()) - status[0] < 900,
                "Signer needs a recent operator check",
            )
            return
        with db:
            db.execute("DELETE FROM probes WHERE policy=?", (fingerprint,))
    # A service startup probe cannot satisfy the release evidence contract.
    sign(
        {
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": auth.PREDICATE,
            "subject": [
                {
                    "name": "health.invalid/probe",
                    "digest": {"sha256": hashlib.sha256(os.urandom(32)).hexdigest()},
                }
            ],
            "predicate": {"healthOnly": True},
        },
        policy,
    )
    with closing(ledger(db_path)) as db, db:
        db.execute(
            "INSERT OR REPLACE INTO probes VALUES(?,?)", (fingerprint, int(time.time()))
        )


def application():
    """WSGI factory. Validate trust on every request and prove provider access at startup."""
    settings = os.environ["PF_SIGNING_POLICY"]
    db = os.environ["PF_SIGNING_LEDGER"]
    baseline = auth.load(settings)
    preflight(baseline, db)

    def handle(env, start_response):
        status = "200 OK"
        try:
            policy = auth.load(settings)
            require(policy == baseline, "Restart after trust rotation")
            if (env["REQUEST_METHOD"], env["PATH_INFO"]) == ("GET", "/v1/health"):
                preflight(policy, db, probe=False)
                result = canonical(
                    {
                        "version": 1,
                        "ready": True,
                        "provider": policy.signing["provider"],
                        "workflowSHA": policy.sha,
                        "keySHA256": policy.signing["keySHA256"],
                        "keyRef": policy.signing["keyRef"],
                        "ownerId": policy.owner_id,
                        "workflowRepositoryId": policy.control_id,
                    }
                )
            else:
                require(
                    (env["REQUEST_METHOD"], env["PATH_INFO"]) == ("POST", "/v1/sign")
                    and env.get("CONTENT_TYPE") == "application/json"
                    and not env.get("QUERY_STRING"),
                    "Unknown operation",
                )
                length = int(env["CONTENT_LENGTH"])
                require(
                    0 < length <= 65536
                    and env["HTTP_AUTHORIZATION"].startswith("Bearer "),
                    "Invalid signing request",
                )
                raw = env["wsgi.input"].read(length)
                require(len(raw) == length, "Truncated body")
                result = issue(
                    policy, env["HTTP_AUTHORIZATION"][7:], auth.parse(raw), db
                )
        except Exception:  # noqa: BLE001 - never log claims, registry tokens or provider exceptions
            status = "403 Forbidden"
            result = b'{"error":"Identity, policy or evidence unavailable or refused"}'
        start_response(
            status,
            [
                ("Content-Type", "application/json"),
                ("Cache-Control", "no-store"),
                ("Content-Length", str(len(result))),
            ],
        )
        return [result]

    return handle


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("init-ledger", "check", "serve"))
    args = parser.parse_args()
    if args.operation == "init-ledger":
        with closing(ledger(os.environ["PF_SIGNING_LEDGER"], initialize=True)):
            return
    app = application()
    if args.operation == "serve":
        from wsgiref.simple_server import make_server

        with make_server("127.0.0.1", 8094, app) as server:
            server.serve_forever()


if __name__ == "__main__":
    main()
