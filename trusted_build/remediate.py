"""Advisory-driven repair queue. Signed artifact intake and rebuild authority are distinct."""

import binascii
import json
import sqlite3
from base64 import b64decode

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .plan import DIGEST, SHA, SLUG, digest, matches, require, unique
from .provenance import canonical, verify

DISPATCH = b"platform-factory/historical-source-job/v1\0"


def authorization(job, expires):
    return DISPATCH + canonical({"job": job, "expires": expires})


def check_permission(job, permission, authority, now):
    require(isinstance(authority, Ed25519PublicKey), "Missing historical job authority")
    expires = permission.get("expires")
    require(
        type(expires) is int and now < expires <= now + 3600,
        "Invalid authorization window",
    )
    try:
        authority.verify(
            b64decode(permission.get("signature"), validate=True),
            authorization(job, expires),
        )
    except (InvalidSignature, TypeError, binascii.Error, ValueError):
        raise ValueError("Historical job not authorized") from None


def verified_outcome(job, outcome, build_key, expected, *, test):
    """Join the job to the custodian's receipt and exact retained report bytes."""
    source = outcome["testedSource"]
    require(
        outcome["tested"] is True
        and outcome["source"] == job["source"]
        and outcome["replacement"] == job["replacement"]
        and matches(SHA, source)
        and (source != job["source"]) == (job["kind"] == "dependency"),
        "Worker validation failed",
    )
    selected = {
        "source": source,
        "digest": outcome["artifact"],
        "repository": job["repository"],
        "repositoryId": job["repositoryId"],
    }
    require(
        {"builder", "recipe", "image", "candidateImage", "registryRevision"}
        <= expected.keys()
        and all(expected.get(k, v) == v for k, v in selected.items()),
        "Missing or conflicting repair pins",
    )
    receipt = verify(outcome["receipt"], build_key, expected | selected, test=test)
    require(
        outcome["scan"]
        and outcome["inventory"]
        and digest(outcome["scan"]) == receipt["scanDigest"]
        and digest(outcome["inventory"]) == receipt["inventoryDigest"],
        "Missing or swapped repair evidence",
    )
    if job["kind"] == "platform":
        bases = {base.split("@")[1] for base in receipt["bases"]}
        require(
            job["replacement"] in bases
            and job["affected"] not in bases | {"runtime:" + receipt["runtime"]},
            "Uncorrected base or runtime",
        )
    else:
        scan = json.loads(outcome["scan"], object_pairs_hook=unique)
        package = job["affected"].split("@")[0]
        versions = {
            p["package"]["purl"]
            for r in scan["nuget"]["report"]["results"]
            for p in r["packages"]
            if p["package"]["purl"].split("@")[0] == package
        }
        require(
            versions == {package + "@" + job["replacement"]},
            "Missing or conflicting package in authenticated scan",
        )
    return {
        "artifact": receipt["digest"],
        "testedSource": receipt["source"],
        "receiptDigest": digest(canonical(outcome["receipt"])),
        "scanDigest": receipt["scanDigest"],
        "inventoryDigest": receipt["inventoryDigest"],
    }


class Queue:
    """A single protected install owns the SQLite file and the trusted input adapters."""

    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=10)
        self.db.executescript("""
            PRAGMA foreign_keys=ON;
            PRAGMA trusted_schema=OFF;
            CREATE TABLE IF NOT EXISTS running (
                target TEXT PRIMARY KEY, inputs BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS components (
                target TEXT REFERENCES running(target) ON DELETE CASCADE,
                kind TEXT, component TEXT, digest TEXT, repository TEXT, source TEXT,
                PRIMARY KEY (target,kind,component)
            );
            CREATE INDEX IF NOT EXISTS affected_component ON components(kind,component);
            CREATE INDEX IF NOT EXISTS release_input ON components(digest,repository,source);
            CREATE TABLE IF NOT EXISTS advisories (
                finding TEXT, kind TEXT, component TEXT, replacement TEXT, major INTEGER,
                PRIMARY KEY (finding,kind,component)
            );
            CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY, request BLOB NOT NULL, status TEXT NOT NULL,
                outcome BLOB, lease_until INTEGER, attempts INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS affected (
                job TEXT REFERENCES jobs(id), target TEXT, prior TEXT, finding TEXT,
                PRIMARY KEY (job,target,prior,finding)
            );
            CREATE TABLE IF NOT EXISTS events (
                job TEXT, attempt INTEGER, payload BLOB, PRIMARY KEY (job,attempt)
            );
        """)

    def close(self):
        self.db.close()

    def register(
        self,
        environment,
        binding,
        envelope,
        signer,
        expected,
        scan_bytes,
        *,
        test=False,
    ):
        receipt = verify(envelope, signer, expected, test=test)
        require(
            all(
                receipt[k] == binding[k]
                for k in ("repository", "repositoryId", "registryRevision")
            )
            and matches(SLUG, binding["ownerGroup"])
            and matches(SLUG, binding["domain"])
            and binding["name"] == receipt["repository"].split("/")[1]
            and isinstance(binding["environments"], list)
            and matches(SLUG, environment)
            and environment in binding["environments"],
            "Unregistered active release",
        )
        require(
            digest(scan_bytes) == receipt["scanDigest"],
            "Untrusted dependency inventory",
        )
        report = json.loads(scan_bytes, object_pairs_hook=unique)
        sources = report["results"] + report.get("nuget", {}).get("report", {}).get(
            "results", []
        )
        purls = {
            p["package"]["purl"]
            for r in sources
            for p in r["packages"]
            if p["package"].get("purl")
        }
        inputs = {
            "repository": receipt["repository"],
            "repositoryId": receipt["repositoryId"],
            "source": receipt["source"],
            "priorDigest": receipt["digest"],
            "owner": binding["ownerGroup"],
            "components": {
                "platform": sorted(
                    [base.split("@")[1] for base in receipt["bases"]]
                    + ["runtime:" + receipt["runtime"]]
                ),
                "dependency": sorted(purls),
            },
        }
        target = "/".join([environment, binding["domain"], binding["name"]])
        queued = set()
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO running VALUES (?,?)",
                (target, canonical(inputs)),
            )
            for kind, components in inputs["components"].items():
                for component in components:
                    self.db.execute(
                        "INSERT INTO components VALUES (?,?,?,?,?,?)",
                        (
                            target,
                            kind,
                            component,
                            receipt["digest"],
                            receipt["repositoryId"],
                            receipt["source"],
                        ),
                    )
                    for finding, replacement, major in self.db.execute(
                        """
                        SELECT finding,replacement,major FROM advisories
                        WHERE kind=? AND component=? AND replacement IS NOT NULL
                    """,
                        (kind, component),
                    ):
                        queued.add(
                            self._schedule(
                                target,
                                inputs,
                                finding,
                                kind,
                                component,
                                replacement,
                                bool(major),
                            )
                        )
        return sorted(queued)

    def retire(self, target):
        with self.db:
            self.db.execute("DELETE FROM running WHERE target=?", (target,))

    def observe(self, *, finding, kind, affected, replacement=None, major=False):
        """Feed each fresh advisory and each availability change. Severity and exceptions are irrelevant."""
        require(
            kind in ("platform", "dependency")
            and matches(r"[a-zA-Z0-9_.-]{1,128}", finding)
            and type(major) is bool,
            "Malformed advisory",
        )
        require(
            isinstance(affected, str) and 0 < len(affected) <= 2048,
            "Expected an affected input",
        )
        require(
            replacement is None
            or replacement != affected
            and (
                (kind == "platform" and matches(DIGEST, replacement))
                or (
                    kind == "dependency"
                    and matches(r"[0-9]+(?:\.[0-9]+){1,3}", replacement)
                )
            ),
            "Missing supported fix",
        )
        queued = set()
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute(
                "INSERT OR REPLACE INTO advisories VALUES (?,?,?,?,?)",
                (finding, kind, affected, replacement, int(major)),
            )
            if replacement:
                for target, body in self.db.execute(
                    """
                    SELECT running.target, inputs FROM components
                    JOIN running ON running.target=components.target
                    WHERE kind=? AND component=? ORDER BY running.target
                """,
                    (kind, affected),
                ):
                    queued.add(
                        self._schedule(
                            target,
                            json.loads(body),
                            finding,
                            kind,
                            affected,
                            replacement,
                            major,
                        )
                    )
        return sorted(queued)

    def _schedule(self, target, inputs, finding, kind, affected, replacement, major):
        request = {
            key: inputs[key]
            for key in ("repository", "repositoryId", "owner", "source")
        }
        request.update(
            kind=kind,
            affected=affected,
            replacement=replacement,
            requiresReview=major or kind == "dependency",
        )
        key = digest(canonical(request))
        self.db.execute(
            "INSERT OR IGNORE INTO jobs(id, request, status) VALUES (?,?,'queued')",
            (key, canonical(request)),
        )
        self.db.execute(
            "INSERT OR IGNORE INTO affected VALUES (?,?,?,?)",
            (key, target, inputs["priorDigest"], finding),
        )
        return key

    def work(self, key):
        row = self.db.execute("SELECT request FROM jobs WHERE id=?", (key,)).fetchone()
        require(
            row is not None and digest(row[0]) == key, "Unknown job or corrupt record"
        )
        return dict(json.loads(row[0]), id=key)

    def _live(self, job):
        live = self.db.execute(
            """
            SELECT running.inputs,affected.prior FROM affected
            JOIN running ON affected.target=running.target
            JOIN advisories ON affected.finding=advisories.finding
            WHERE affected.job=? AND advisories.kind=? AND advisories.component=?
                AND advisories.replacement=? AND (advisories.major=0 OR ?=1)
        """,
            (
                job["id"],
                job["kind"],
                job["affected"],
                job["replacement"],
                job["requiresReview"],
            ),
        ).fetchall()

        def matches_current(body, prior):
            row = json.loads(body)
            return row["priorDigest"] == prior and all(
                row[k] == job[k]
                for k in ("owner", "source", "repositoryId", "repository")
            )

        return any(matches_current(*pair) for pair in live)

    def dispatch(
        self,
        key,
        permission,
        authority,
        now,
        worker,
        *,
        build_key,
        expected,
        test=False,
    ):
        """Workers receive only the pinned source and reviewed replacement. Never a deployment token."""
        job = self.work(key)
        check_permission(job, permission, authority, now)
        require(
            isinstance(build_key, Ed25519PublicKey)
            and build_key.public_bytes_raw() != authority.public_bytes_raw(),
            "Build custody must be independent of historical job authority",
        )
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            require(self._live(job), "Stale historical release")
            claim = self.db.execute(
                """
                UPDATE jobs SET status='running',lease_until=?,attempts=attempts+1
                WHERE id=? AND (status='queued' OR (status='running' AND lease_until<=?))
            """,
                (now + 3600, key, now),
            )
            if claim.rowcount == 0:
                return self.status(key)
            attempt = self.db.execute(
                "SELECT attempts FROM jobs WHERE id=?", (key,)
            ).fetchone()[0]

        try:
            result = verified_outcome(
                job, worker(dict(job)), build_key, expected, test=test
            )
            status = "proposal" if job["requiresReview"] else "tested"
        except Exception as exc:  # noqa: BLE001 - Untrusted worker errors must close the lease.
            # No command output, stack or source material goes into the notification.
            status, result = "failed", {"reason": type(exc).__name__}
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if status != "failed" and not self._live(job):
                status, result = "failed", {"reason": "HistoricalReleaseChanged"}
            accepted = self.db.execute(
                """
                UPDATE jobs SET status=?,outcome=?,lease_until=NULL
                WHERE id=? AND status='running' AND attempts=?
            """,
                (status, canonical(result), key, attempt),
            )
            if accepted.rowcount:
                payload = dict(job, status=status, **result)
                self.db.execute(
                    "INSERT INTO events VALUES (?,?,?)",
                    (key, attempt, canonical(payload)),
                )
        return self.status(key)

    def status(self, key):
        row = self.db.execute("SELECT status FROM jobs WHERE id=?", (key,)).fetchone()
        require(row, "Unknown job")
        return row[0]

    def events(self):
        for key, attempt, body in self.db.execute(
            "SELECT * FROM events ORDER BY rowid"
        ):
            affected = [
                {"target": target, "priorDigest": prior, "finding": finding}
                for target, prior, finding in self.db.execute(
                    "SELECT target,prior,finding FROM affected WHERE job=? ORDER BY target,prior,finding",
                    (key,),
                )
            ]
            yield dict(json.loads(body), attempt=attempt, deployments=affected)
