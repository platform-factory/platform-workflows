"""Run in the pinned publisher. The signer receives a short-lived audience-bound JWT."""

import http.client
import os
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

from . import authority, bundle, managed, plan
from .plan import require


def exchange(url, token, data=None):
    parts = urlsplit(url)
    require(
        parts.scheme == "https"
        and parts.hostname
        and not parts.fragment
        and parts.netloc == parts.hostname
        and token,
        "Expected a dedicated HTTPS endpoint",
    )
    conn = http.client.HTTPSConnection(parts.hostname, timeout=100)
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    try:
        conn.request(
            "GET" if data is None else "POST",
            parts.path + ("?" + parts.query if parts.query else ""),
            headers=headers,
            body=data,
        )
        response = conn.getresponse()
        require(response.status == 200, "Issuer or signing request refused")
        raw = response.read(authority.MAX_JSON + 1)
        require(0 < len(raw) <= authority.MAX_JSON, "Invalid response length")
        return raw
    finally:
        conn.close()


def request(env):
    row = managed.installed(env)
    signing = row["signing"]
    public = env["PF_SIGNING_PUBLIC_KEY"].encode("ascii")
    bundle.check_key(signing, public)
    folder = Path(env["RUNNER_TEMP"]) / "candidate"
    body = (folder / "predicate.json").read_bytes()
    record = authority.parse(body)
    parts = urlsplit(env["ACTIONS_ID_TOKEN_REQUEST_URL"])
    require(
        parts.hostname
        and parts.hostname.endswith(".actions.githubusercontent.com")
        and parts.path.startswith("/")
        and not any(k.lower() == "audience" for k, _ in parse_qsl(parts.query)),
        "Invalid Actions issuer endpoint",
    )
    url = parts._replace(
        query=parts.query
        + ("&" if parts.query else "")
        + urlencode({"audience": signing["endpoint"]})
    ).geturl()
    token = authority.parse(exchange(url, env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]))[
        "value"
    ]
    raw = exchange(signing["endpoint"], token, body)
    statement = bundle.verify(raw, signing, public)
    identity = authority.Policy(
        env["CONTROL_SHA"], row["ownerId"], env["CONTROL_ID"], signing, {}
    ).bound(row, env["GITHUB_SHA"], env["GITHUB_RUN_ID"], env["GITHUB_RUN_ATTEMPT"])
    predicate = statement["predicate"]
    binding = predicate["authority"]
    authority.check_binding(binding, signing, identity)
    require(
        {**record, "authority": binding} == predicate
        and statement["subject"]
        == [
            {
                "name": plan.identity(row)["image"],
                "digest": {"sha256": record["digest"][7:]},
            }
        ],
        "Wrong signed candidate",
    )
    result = folder / "bundle.json"
    with result.open("xb") as stream:
        stream.write(raw)
    return result


if __name__ == "__main__":
    try:
        request(os.environ)
    except Exception:  # noqa: BLE001 - never print token responses
        sys.exit("Private build proof was refused. No automatic fallback.")
