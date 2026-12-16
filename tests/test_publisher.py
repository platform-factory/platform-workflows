import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from ops.openbao_trial import PINS
from trusted_build import plan, publish, trial


class CentralPublication(unittest.TestCase):
    def test_publisher_and_openbao_match_the_signing_dependencies(self):
        requirements = (plan.ROOT / "signing-requirements.txt").read_text().splitlines()
        (pin,) = [line for line in requirements if line.startswith("cryptography==")]
        workflows = plan.ROOT / ".github/workflows"
        jobs = yaml.load(
            (workflows / "publish.yml").read_text(), Loader=yaml.BaseLoader
        )["jobs"]
        (sign,) = [
            step for step in jobs["publish"]["steps"] if step.get("id") == "sign"
        ]
        self.assertIn(f"pip install --only-binary=:all: '{pin}'", sign["run"])
        self.assertIn(
            "-r signing-requirements.txt", (workflows / "validate.yml").read_text()
        )
        (wheel,) = [name for name in PINS if name.startswith("cryptography-")]
        self.assertTrue(wheel.startswith(pin.replace("==", "-") + "-"))
        self.assertRegex(PINS[wheel], r"^[a-f0-9]{64}$")
        self.assertIn(pin, (plan.ROOT / "ops/OPENBAO.md").read_text())

    def test_resolve_requires_unique_actual_run_pin(self):
        jobs = yaml.load(
            (plan.ROOT / ".github/workflows/publish.yml").read_text(),
            Loader=yaml.BaseLoader,
        )["jobs"]
        step = jobs["resolve"]["steps"][0]["run"]
        sha = "b" * 40
        path = "example/" + plan.WORKFLOW_PATH + "@"
        approved = {"path": path + sha, "sha": sha}
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            command = folder / "gh"
            command.write_text('#!/bin/sh\ncat "$ATTEMPT"\n')
            command.chmod(0o700)
            env = {
                "PATH": tmp + ":" + os.environ["PATH"],
                "GITHUB_OUTPUT": str(folder / "out"),
                "GITHUB_REPOSITORY": "example/hello-world",
                "GITHUB_REPOSITORY_OWNER": "example",
                "GITHUB_REPOSITORY_OWNER_ID": "42",
                "GITHUB_REPOSITORY_ID": "4711",
                "GITHUB_SHA": "a" * 40,
                "GITHUB_RUN_ID": "123",
                "GITHUB_RUN_ATTEMPT": "1",
                "APPROVED_WORKFLOW_SHA": sha,
                "CONTROL_ID": "800",
                "ATTEMPT": str(folder / "attempt"),
            }

            def accepts(script, data):
                (folder / "attempt").write_text(json.dumps(data))
                run = subprocess.run(
                    ["bash", "-c", script], env=env, check=False, capture_output=True
                )
                return run.returncode == 0

            owner = {"id": 42, "login": "example"}
            repo = {
                "id": 4711,
                "full_name": "example/hello-world",
                "private": True,
                "owner": owner,
            }
            data = {
                "event": "push",
                "head_branch": "main",
                "head_sha": "a" * 40,
                "id": 123,
                "run_attempt": 1,
                "repository": repo,
                "referenced_workflows": [approved],
            }
            self.assertTrue(accepts(step, data))
            for entries in (
                [],
                [approved, approved],
                [dict(approved, sha="c" * 40)],
                [dict(approved, path=path + "main")],
                [dict(approved, path=path + "c" * 40, sha="c" * 40)],
                [dict(approved, path="other/" + plan.WORKFLOW_PATH + "@" + sha)],
            ):
                self.assertFalse(
                    accepts(step, data | {"referenced_workflows": entries}), entries
                )
            for bad in (
                {"id": 34},
                {"run_attempt": 4},
                {"event": "pull_request"},
                {"head_branch": "side"},
                {"head_sha": "d" * 40},
                {"repository": repo | {"private": False}},
                {"repository": repo | {"owner": owner | {"id": 43}}},
                {"repository": repo | {"id": 27}},
            ):
                self.assertFalse(accepts(step, data | bad))
            self.assertEqual((folder / "out").read_text(), f"sha={sha}\n")
            control = {
                "id": 800,
                "owner": owner,
                "full_name": "example/platform-workflows",
                "private": True,
                "archived": False,
            }
            for role in ("build", "publish"):
                check = jobs[role]["steps"][1]["run"]
                result = {"total_count": 1, "repositories": [control]}
                self.assertTrue(accepts(check, result))
                self.assertFalse(accepts(check, result | {"total_count": 2}))
                for bad in (
                    {"id": 7},
                    {"full_name": "other/platform-workflows"},
                    {"private": False},
                    {"archived": True},
                    {"owner": owner | {"id": 32}},
                ):
                    self.assertFalse(
                        accepts(check, result | {"repositories": [control | bad]})
                    )

    def test_publisher_refuses_cross_run_and_cross_repository(self):
        env = {
            "GITHUB_SHA": "a" * 40,
            "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "1",
            "CONTROL_SHA": "b" * 40,
        }
        row = trial.example(0)
        _, recipe = plan.recipe(
            {
                "name": row["name"],
                "domain": row["domain"],
                "runtime": row["profile"],
                "dependencies": [],
                "build": {"language": "dotnet", "version": "10"},
            },
            row,
        )
        proof = dict(
            row,
            **recipe,
            runtime="10.0.16",
            source=env["GITHUB_SHA"],
            architecture="amd64",
            builder=plan.workflow(row) + "@" + env["CONTROL_SHA"],
            tag=f"pf-candidate:{env['GITHUB_SHA']}-123-1",
        )
        with patch("trusted_build.publish.inspect", return_value=proof):
            self.assertEqual(publish.verify(None, row, env), proof)
            for field in env:
                with self.assertRaises(ValueError):
                    publish.verify(None, row, {**env, field: "c" * 40})
            with self.assertRaises(ValueError):
                publish.verify(None, trial.example(1), env)
            with patch.dict(proof, architecture="arm64"), self.assertRaises(ValueError):
                publish.verify(None, row, env)
            for change in (
                {"bases": ["registry.example/base@sha256:" + "b" * 64]},
                {"recipe": "sha256:" + "e" * 64},
                {"version": "9"},
                {"runtime": "11.0.0"},
                {"scope": "synthetic-b04"},
                {"language": "python"},
            ):
                with patch.dict(proof, change), self.assertRaises(ValueError):
                    publish.verify(None, row, env)
