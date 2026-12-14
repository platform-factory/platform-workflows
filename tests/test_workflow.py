"""Run the workflow's actual shell gates without Docker, GitHub or Google Cloud."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/publish-hello-world.yml"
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
        push, sign, save = job["steps"][-3:]
        self.assertEqual(push["id"], "push")
        self.assertTrue(sign["uses"].startswith("actions/attest@"))
        self.assertEqual(sign["with"]["subject-digest"], "${{ steps.push.outputs.digest }}")
        self.assertEqual(sign["with"]["subject-name"],
                         "us-central1-docker.pkg.dev/${{ inputs.project }}/workloads/hello-world")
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
