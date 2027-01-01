"""Run the workflow's actual shell gates without Docker, GitHub or Google Cloud."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/publish-hello-world.yml"
EXCEPTIONS = Path(__file__).resolve().parents[1] / "scan-exceptions.json"
JOBS = yaml.load(WORKFLOW.read_text(), Loader=yaml.BaseLoader)["jobs"]


def gate(job, step_id, **env):
    step = next(item for item in JOBS[job]["steps"] if item.get("id") == step_id)
    result = subprocess.run(
        ["bash", "-c", step["run"]],
        env={"PATH": os.environ["PATH"], **env},
        capture_output=True,
    )
    return result.returncode == 0


class WorkflowTest(unittest.TestCase):
    def test_only_publisher_can_request_oidc(self):
        self.assertEqual(JOBS["build"]["permissions"], {"contents": "read"})
        self.assertEqual(JOBS["publish"]["permissions"]["id-token"], "write")
        self.assertEqual(JOBS["publish"]["needs"], "build")
        for job in JOBS.values():
            self.assertEqual(
                job["if"],
                "github.repository == 'platform-factory/hello-world' && "
                "github.event_name == 'push' && github.ref == 'refs/heads/main'",
            )
            for step in job["steps"]:
                if "uses" in step:
                    self.assertRegex(step["uses"], r"@[a-f0-9]{40}$")

    def test_provenance_binds_pushed_digest(self):
        job = JOBS["publish"]
        self.assertEqual(job["permissions"]["attestations"], "write")
        push, sign_in, sign, sign_out, save = job["steps"][-5:]
        self.assertEqual(push["id"], "push")
        self.assertTrue(sign["uses"].startswith("actions/attest@"))
        self.assertEqual(sign["with"]["subject-digest"], "${{ steps.push.outputs.digest }}")
        self.assertEqual(sign["with"]["subject-name"],
                         "us-central1-docker.pkg.dev/${{ inputs.project }}/workloads/hello-world")
        # The record goes in the registry too, and the sign-in for that never outlives the signing step.
        self.assertEqual(sign["with"]["push-to-registry"], "true")
        self.assertEqual(sign_in["env"], {"ACCESS_TOKEN": "${{ steps.auth.outputs.access_token }}"})
        self.assertIn('docker login -u oauth2accesstoken --password-stdin "$HOST"', sign_in["run"])
        self.assertEqual((sign_out["if"], sign_out["run"]), ("always()", 'docker logout "$HOST"'))
        self.assertEqual(save["with"]["path"], "${{ steps.provenance.outputs.bundle-path }}")
        self.assertEqual(save["with"]["if-no-files-found"], "error")

    def test_publisher_is_bound_to_project_provider_and_source(self):
        variables = {
            "PROJECT": "test-images",
            "PROVIDER": "projects/123/locations/global/workloadIdentityPools/ci/providers/github",
            "PUBLISHER": "pf-image-publisher@test-images.iam.gserviceaccount.com",
        }
        env = {**variables, **{f"EXPECTED_{k}": v for k, v in variables.items()}}
        env.update(TAG="abcdef012345-20260101T010101Z", GITHUB_SHA="abcdef012345" + "0" * 28)
        self.assertTrue(gate("publish", "destination", **env))
        for key in variables:
            self.assertFalse(gate("publish", "destination", **{**env, key: variables[key] + "x"}))
        env["PUBLISHER"] = env["EXPECTED_PUBLISHER"] = "admin@test-images.iam.gserviceaccount.com"
        self.assertFalse(gate("publish", "destination", **env))

    def test_scanner_ignores_settings_from_the_service(self):
        scan = "\n".join(step.get("run", "") for step in JOBS["build"]["steps"])
        self.assertIn(": > no-settings.toml", scan)
        self.assertEqual(scan.count("osv-scanner scan image"), 1)
        self.assertEqual(scan.count("osv-scanner scan image --config no-settings.toml "), 1)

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

    def test_scan_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "evidence"
            folder.mkdir()
            package = {"package": {"name": "libc6", "ecosystem": "Ubuntu:24.04"}}
            result = {"source": {"path": "/var/lib/chisel/manifest.wall"}, "packages": [package]}
            sbom = {"spdxVersion": "SPDX-2.3", "packages": [{"name": "libc6", "sourceInfo": "chisel"}]}

            def accepts(status):
                for filename, obj in (
                    ("image.spdx.json", sbom),
                    ("findings.json", {"results": [result]}),
                ):
                    (folder / filename).write_text(json.dumps(obj))
                    (folder / (filename + ".status")).write_text(str(status))
                (folder / "scan-exceptions.json").write_text("[]")
                return gate("build", "policy", RUNNER_TEMP=tmp)

            self.assertTrue(accepts(0))
            self.assertFalse(accepts(1))
            package["vulnerabilities"] = [{"id": "TEST-1"}]
            for severity, allow in [("6.9", True), ("7.0", False), (None, False), ("?", False)]:
                package["groups"] = [{"ids": ["TEST-1"], "max_severity": severity}]
                with self.subTest(severity=severity):
                    self.assertEqual(accepts(1), allow)
            package["groups"] = [{"ids": ["UNRELATED"], "max_severity": "3.2"}]
            self.assertFalse(accepts(1))
            package.pop("vulnerabilities")
            package.pop("groups")
            result["packages"] = []
            self.assertFalse(accepts(0))
            result["packages"] = [package]
            sbom["packages"] = []
            self.assertFalse(accepts(0))

    def test_scan_exceptions(self):
        def day(offset):
            return (datetime.now(timezone.utc) + timedelta(days=offset)).strftime("%Y-%m-%d")

        exception = {"id": "TEST-1", "package": "openssl", "reason": "No fix yet", "expires": day(5)}
        high = {"ids": ["TEST-1"], "max_severity": "7.5"}

        def accepts(exceptions, groups=(high,)):
            packages = [
                {"package": {"name": "libc6", "ecosystem": "Ubuntu:24.04"}},
                {
                    "package": {"name": "openssl", "ecosystem": "Ubuntu:24.04"},
                    "vulnerabilities": [{"id": i} for group in groups for i in group["ids"]] or [{"id": "X"}],
                    "groups": list(groups),
                },
            ]
            findings = {"results": [{"source": {"path": "/var/lib/chisel/manifest.wall"}, "packages": packages}]}
            sbom = {"spdxVersion": "SPDX-2.3", "packages": [{"name": "libc6", "sourceInfo": "chisel"}]}
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp) / "evidence"
                folder.mkdir()
                (folder / "findings.json").write_text(json.dumps(findings))
                (folder / "image.spdx.json").write_text(json.dumps(sbom))
                if exceptions is not None:
                    (folder / "scan-exceptions.json").write_text(
                        exceptions if isinstance(exceptions, str) else json.dumps(exceptions))
                return gate("build", "policy", RUNNER_TEMP=tmp)

        self.assertTrue(accepts([exception]))
        self.assertTrue(accepts([{**exception, "expires": day(29)}]))
        self.assertTrue(accepts([exception], [{**high, "max_severity": None}]))
        refused = {
            "no exception": [],
            "missing list": None,
            "broken list": "not json",
            "expires today": [{**exception, "expires": day(0)}],
            "expired": [{**exception, "expires": day(-1)}],
            "more than 30 days": [{**exception, "expires": day(32)}],
            "no expiry": [{k: v for k, v in exception.items() if k != "expires"}],
            "no reason": [{**exception, "reason": ""}],
            "another package": [{**exception, "package": "libc6"}],
            "part of the ID": [{**exception, "id": "TEST"}],
        }
        for name, exceptions in refused.items():
            with self.subTest(name):
                self.assertFalse(accepts(exceptions))
        # An exception never covers a second finding, even in the same package or group.
        self.assertFalse(accepts([exception], [high, {"ids": ["TEST-2"], "max_severity": "7.5"}]))
        self.assertFalse(accepts([exception], [{**high, "ids": ["TEST-1", "TEST-2"]}]))
        self.assertFalse(accepts([exception], [{**high, "ids": []}]))

    def test_exception_list_is_complete(self):
        latest = (datetime.now(timezone.utc) + timedelta(days=30)).strftime("%Y-%m-%d")
        for item in json.loads(EXCEPTIONS.read_text()):
            with self.subTest(item.get("id")):
                self.assertEqual(set(item), {"id", "package", "reason", "expires"})
                self.assertTrue(all(isinstance(v, str) and v.strip() for v in item.values()))
                self.assertEqual(datetime.strptime(item["expires"], "%Y-%m-%d").strftime("%Y-%m-%d"),
                                 item["expires"])
                # The publishing gate ignores a longer exception, so refuse it in review.
                self.assertLessEqual(item["expires"], latest)
