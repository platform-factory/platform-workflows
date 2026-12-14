import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from trusted_build import plan, publish, trial


class CentralPublication(unittest.TestCase):
    def test_resolve_requires_unique_actual_run_pin(self):
        jobs = yaml.load(
            (plan.ROOT / ".github/workflows/publish.yml").read_text(),
            Loader=yaml.BaseLoader,
        )["jobs"]
        step = jobs["resolve"]["steps"][0]["run"]
        sha = "b" * 40
        approved = {"path": plan.WORKFLOW + "@" + sha, "sha": sha}
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            command = folder / "gh"
            command.write_text('#!/bin/sh\ncat "$ATTEMPT"\n')
            command.chmod(0o700)
            env = {
                "PATH": tmp + ":" + os.environ["PATH"],
                "GITHUB_OUTPUT": str(folder / "out"),
                "GITHUB_REPOSITORY": "example/hello-world",
                "GITHUB_RUN_ID": "123",
                "GITHUB_RUN_ATTEMPT": "1",
                "ATTEMPT": str(folder / "attempt"),
            }
            for entries in (
                [approved],
                [],
                [approved, approved],
                [dict(approved, sha="c" * 40)],
                [dict(approved, path=plan.WORKFLOW + "@main")],
            ):
                (folder / "attempt").write_text(
                    json.dumps({"referenced_workflows": entries})
                )
                result = subprocess.run(
                    ["bash", "-c", step], env=env, check=False, capture_output=True
                )
                self.assertEqual(result.returncode == 0, entries == [approved])
            self.assertEqual((folder / "out").read_text(), f"sha={sha}\n")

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
            builder=plan.WORKFLOW + "@" + env["CONTROL_SHA"],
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
                {"language": "python"},
            ):
                with patch.dict(proof, change), self.assertRaises(ValueError):
                    publish.verify(None, row, env)
