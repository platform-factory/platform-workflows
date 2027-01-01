"""Run publish-service.yml's actual shell gates without Docker, GitHub or Google Cloud."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
TEXT = (ROOT / ".github/workflows/publish-service.yml").read_text()
JOBS = yaml.load(TEXT, Loader=yaml.BaseLoader)["jobs"]
LISTS = sorted((ROOT / "scan-exceptions").glob("*.json"))
SYSTEM = {"package": {"name": "musl", "version": "1.2.5", "ecosystem": "Alpine:v3.24"}}
PROGRAM = {"package": {"name": "stdlib", "version": "1.26.10", "ecosystem": "Go"}}


def day(offset):
    return (datetime.now(timezone.utc) + timedelta(days=offset)).strftime("%Y-%m-%d")


def found(name, version, *groups):
    """A package with problems. Each group is one problem: its IDs and its score."""
    return {"package": {"name": name, "version": version, "ecosystem": "Go"},
            "vulnerabilities": [{"id": i} for ids, _ in groups for i in ids],
            "groups": [{"ids": list(ids), "max_severity": score} for ids, score in groups]}


def gate(packages, exceptions=(), base="", status=1, sbom=2):
    """Does the scan gate let this image through?"""
    step = next(item for item in JOBS["build"]["steps"] if item.get("id") == "policy")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp) / "evidence"
        folder.mkdir()
        (folder / "findings.json").write_text(json.dumps({"results": [{"packages": packages}]}))
        (folder / "image.spdx.json").write_text(json.dumps({"spdxVersion": "SPDX-2.3", "packages": [{}] * sbom}))
        for name in ("findings.json.status", "image.spdx.json.status"):
            (folder / name).write_text(str(status))
        (folder / "base.txt").write_text(base)
        (folder / "scan-exceptions.json").write_text(exceptions if isinstance(exceptions, str) else json.dumps(list(exceptions)))
        return subprocess.run(["bash", "-c", step["run"]], env={"PATH": os.environ["PATH"], "RUNNER_TEMP": tmp},
                              capture_output=True).returncode == 0


class PublishServiceTest(unittest.TestCase):
    def test_only_publisher_can_sign_in_to_google(self):
        self.assertEqual({name: job["permissions"].get("id-token") for name, job in JOBS.items()},
                         {"build": None, "test": None, "publish": "write"})
        for name in ("build", "test"):
            self.assertEqual(JOBS[name]["permissions"], {"contents": "read"})
        for job in JOBS.values():
            self.assertEqual(job["if"], "github.repository_owner == 'platform-factory' && "
                                        "github.event_name == 'push' && github.ref == 'refs/heads/main'")
            for step in job["steps"]:
                if "uses" in step:
                    self.assertRegex(step["uses"], r"@[a-f0-9]{40}$")

    def test_service_code_runs_only_in_its_own_job(self):
        runs = {name: "\n".join(step.get("run", "") for step in job["steps"]) for name, job in JOBS.items()}
        self.assertIn("bash tests/image.sh", runs["test"])
        for name in ("build", "publish"):
            self.assertNotIn("tests/", runs[name])
        self.assertFalse(any("checkout" in step.get("uses", "") for step in JOBS["publish"]["steps"]))
        # A failed test stops the release, and nothing in that job reaches the next one.
        self.assertEqual(JOBS["publish"]["needs"], ["build", "test"])
        self.assertNotIn("outputs", JOBS["test"])
        self.assertNotIn("needs.test", TEXT)

    def test_image_is_named_after_the_calling_repository(self):
        push = next(step for step in JOBS["publish"]["steps"] if step.get("id") == "push")
        self.assertIn('repo="$HOST/$PROJECT/workloads/${GITHUB_REPOSITORY#*/}"', push["run"])
        self.assertIn("workloads/${{ github.event.repository.name }}", TEXT)
        inputs = yaml.load(TEXT, Loader=yaml.BaseLoader)["on"]["workflow_call"]["inputs"]
        self.assertEqual(set(inputs), {"project", "provider", "publisher"})

    def test_signed_record_goes_in_the_registry(self):
        push, sign_in, sign, sign_out, save = JOBS["publish"]["steps"][-5:]
        self.assertEqual(push["id"], "push")
        self.assertTrue(sign["uses"].startswith("actions/attest@"))
        self.assertEqual(sign["with"]["subject-digest"], "${{ steps.push.outputs.digest }}")
        self.assertEqual(sign["with"]["push-to-registry"], "true")
        # The sign-in for that never outlives the signing step.
        self.assertEqual(sign_in["env"], {"ACCESS_TOKEN": "${{ steps.auth.outputs.access_token }}"})
        self.assertIn('docker login -u oauth2accesstoken --password-stdin "$HOST"', sign_in["run"])
        self.assertEqual((sign_out["if"], sign_out["run"]), ("always()", 'docker logout "$HOST"'))
        self.assertEqual(save["with"]["path"], "${{ steps.provenance.outputs.bundle-path }}")

    def test_scanner_ignores_settings_from_the_service(self):
        scan = "\n".join(step.get("run", "") for step in JOBS["build"]["steps"])
        self.assertIn(": > no-settings.toml", scan)
        self.assertEqual(scan.count("osv-scanner scan image"), scan.count("osv-scanner scan image --config no-settings.toml "))

    def test_a_published_run_is_not_published_again(self):
        def job(name, conclusion, attempt=1):
            return {"name": f"publish / {name}", "conclusion": conclusion, "run_attempt": attempt}

        again = [job("build", None, 2), job("publish", None, 2)]
        built, stopped = job("build", "success"), job("build", "failure")
        for name, attempt, answer, allowed in (
            ("first attempt, without asking", "1", None, True),
            ("the scan stopped it", "2", [stopped, job("publish", "skipped"), *again], True),
            ("publishing failed", "2", [built, job("publish", "failure"), *again], True),
            ("already published", "2", [built, job("publish", "success"), *again], False),
            ("published two attempts ago", "3", [built, job("publish", "success"), stopped, *again], False),
            ("GitHub did not answer", "2", None, False),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                gh = Path(tmp) / "gh"
                gh.write_text("#!/bin/sh\n" + ("exit 1\n" if answer is None else f"cat '{tmp}/jobs.json'\n"))
                gh.chmod(0o755)
                (Path(tmp) / "jobs.json").write_text(json.dumps({"jobs": answer}))
                step = JOBS["build"]["steps"][0]
                self.assertEqual(step["id"], "rerun")
                done = subprocess.run(["bash", "-c", step["run"]], capture_output=True, env={
                    "PATH": f"{tmp}:{os.environ['PATH']}", "GITHUB_RUN_ATTEMPT": attempt,
                    "GITHUB_RUN_ID": "1", "GITHUB_REPOSITORY": "o/r"})
                self.assertEqual(done.returncode == 0, allowed, done.stderr)

    def base_of(self, dockerfile, confirmed=True):
        """What the build step takes for the program's image. The registry is made up."""
        step = next(item for item in JOBS["build"]["steps"] if item.get("id") == "build")["run"]
        part = step[step.index("base=\n"):step.index('cd "$RUNNER_TEMP"')]
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "Dockerfile").write_text(dockerfile)
            answer = "sha256:" + ("a" if confirmed else "b") * 64
            done = subprocess.run(["bash", "-c", f'set -euo pipefail\ndocker() {{ echo {answer}; }}\n{part}\nprintf %s "$base"'],
                                  cwd=tmp, capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            return done.stdout

    def test_the_image_a_program_comes_from(self):
        ours = "FROM docker.io/x/tool:9.1.0@sha256:" + "a" * 64
        self.assertEqual(self.base_of(f"# note\n{ours}\nUSER 1\n"), "docker.io/x/tool:9.1.0")
        for name, text in {"no version": "FROM x\n", "a second image": f"{ours}\nFROM y:9.2.0 AS last\n",
                           "a second image, small letters": f"{ours}\n  from y\n", "a name for the step": f"{ours} AS last\n",
                           "two": f"{ours}\n{ours}\n"}.items():
            with self.subTest(name):
                self.assertEqual(self.base_of(text), "")
        self.assertEqual(self.base_of(ours + "\n", confirmed=False), "")

    def test_inventory(self):
        self.assertTrue(gate([SYSTEM, PROGRAM], status=0))
        self.assertFalse(gate([SYSTEM, PROGRAM], status=1))
        for name, packages in {"nothing": [], "only the system": [SYSTEM], "only the program": [PROGRAM]}.items():
            with self.subTest(name):
                self.assertFalse(gate(packages, status=0))
        self.assertFalse(gate([SYSTEM, PROGRAM], status=0, sbom=1))

    def test_scores(self):
        for score, allowed in [("6.9", True), ("7.0", False), (None, False), ("", False), ("?", False)]:
            with self.subTest(score):
                self.assertEqual(gate([SYSTEM, found("stdlib", "1", (["A"], score))]), allowed)

    def test_exception_for_now(self):
        ours = {"id": "A", "package": "stdlib", "reason": "No fix yet", "expires": day(5)}
        bad = found("stdlib", "1", (["A"], "7.5"))
        self.assertTrue(gate([SYSTEM, bad], [ours]))
        self.assertTrue(gate([SYSTEM, bad], [{**ours, "expires": day(29)}]))
        refused = {
            "none": [], "broken": "not json", "today": [{**ours, "expires": day(0)}], "too long": [{**ours, "expires": day(32)}],
            "no date": [{k: v for k, v in ours.items() if k != "expires"}], "no reason": [{**ours, "reason": ""}],
            "other package": [{**ours, "package": "net"}], "part of the ID": [{**ours, "id": ""}],
        }
        for name, exceptions in refused.items():
            with self.subTest(name):
                self.assertFalse(gate([SYSTEM, bad], exceptions))
        self.assertFalse(gate([SYSTEM, found("stdlib", "1", (["A"], "7.5"), (["B"], "7.5"))], [ours]))
        self.assertFalse(gate([SYSTEM, found("stdlib", "1", (["A", "B"], "7.5"))], [ours]))

    def test_exception_already_fixed(self):
        ours = {"id": "A", "package": "tool", "reason": "Unknown version", "fixed": "docker.io/x/tool:9.2.4"}
        bad = found("tool", "(devel)", (["A"], "7.5"))
        for base in ("docker.io/x/tool:9.2.4", "docker.io/x/tool:v9.10.0", "docker.io/x/tool:13.4.1"):
            with self.subTest(base):
                self.assertTrue(gate([SYSTEM, bad], [ours], base))
        # An older version, one that the registry did not confirm, or another image.
        for base in ("docker.io/x/tool:9.2.3", "docker.io/x/tool:8.9.9", "", "docker.io/x/tool:latest", "13.4.1",
                     "docker.io/x/node:24.1.0", "docker.io/other/tool:13.4.1", "x/docker.io/x/tool:13.4.1"):
            with self.subTest(base):
                self.assertFalse(gate([SYSTEM, bad], [ours], base))
        for name, item in {"no reason": {**ours, "reason": ""}, "not a version": {**ours, "fixed": "docker.io/x/tool:soon"},
                           "no image": {**ours, "fixed": "9.2.4"}, "part of a version": {**ours, "fixed": "docker.io/x/tool:9.2"}}.items():
            with self.subTest(name):
                self.assertFalse(gate([SYSTEM, bad], [item], "docker.io/x/tool:13.4.1"))
        # Where the scanner does know the version, its word counts.
        self.assertFalse(gate([SYSTEM, found("tool", "9.0.0", (["A"], "7.5"))], [ours], "docker.io/x/tool:13.4.1"))

    def test_lists_are_complete(self):
        self.assertTrue(LISTS)
        for path in LISTS:
            items = json.loads(path.read_text())
            self.assertEqual(len({(i["id"], i["package"]) for i in items}), len(items), path.name)
            for item in items:
                with self.subTest(path.name, id=item.get("id")):
                    self.assertTrue(all(isinstance(v, str) and v.strip() for v in item.values()))
                    if "fixed" in item:
                        self.assertEqual(set(item), {"id", "package", "reason", "fixed"})
                        self.assertRegex(item["fixed"], r"^docker\.io/[a-z0-9/-]+:[0-9]+\.[0-9]+\.[0-9]+$")
                    else:
                        self.assertEqual(set(item), {"id", "package", "reason", "expires"})
                        # The gate ignores a longer exception, so refuse it in review.
                        datetime.strptime(item["expires"], "%Y-%m-%d")
                        self.assertLessEqual(item["expires"], day(30))
