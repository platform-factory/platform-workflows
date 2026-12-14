"""Check the worker's real checkout and proposal path without Docker or a network."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from trusted_build import repair, trial
from trusted_build.plan import digest


class RepairWorker(unittest.TestCase):
    def test_scan_failure_or_change_prevents_tested_proposal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "app"
            source.mkdir()
            trial.git(source, "init", "-q", "-b", "main")
            (source / "src").mkdir()
            (source / "src/Api.csproj").write_text(
                '<Project><PackageReference Include="A" Version="1.0.0"/></Project>'
            )
            trial.git(source, "add", ".")
            trial.git(source, "commit", "-qm", "Historical sample")
            previous = trial.git(source, "rev-parse", "HEAD")
            trial.git(source, "commit", "--allow-empty", "-qm", "Unrelated main")
            latest = trial.git(source, "rev-parse", "HEAD")
            bundle = root / "source.bundle"
            trial.git(source, "bundle", "create", str(bundle), "--all")
            row = trial.example(0)
            job = {
                "repositoryId": row["repositoryId"],
                "repository": row["repository"],
                "owner": row["ownerGroup"],
                "source": previous,
                "kind": "dependency",
                "affected": "pkg:nuget/A@1.0.0",
                "replacement": "1.0.1",
            }
            original_run = subprocess.run

            def run(cmd, **kwargs):
                if cmd[0] == "docker":
                    self.assertEqual(cmd[1:3], ["image", "rm"])
                    return subprocess.CompletedProcess(cmd, 0)
                return original_run(cmd, **kwargs)

            def build(folder, head, row, workflow, output, tag, **kwargs):
                self.assertEqual(trial.git(folder, "rev-parse", "HEAD^"), previous)
                self.assertNotIn(head, (previous, latest))
                output.mkdir()
                (output / "head").write_text(head)
                return {"source": head}

            def scanned(folder, scanner, *, offline):
                self.assertTrue(offline)
                self.assertEqual(scanner, "local-scanner")
                return {"source": (folder / "head").read_text()}

            for case in ("failed", "changed", "good"):
                output = root / case
                with (
                    patch("trusted_build.repair.subprocess.run", side_effect=run),
                    patch("trusted_build.repair.build", side_effect=build),
                    patch(
                        "trusted_build.nuget.dependencies",
                        return_value=[{"purl": "pkg:nuget/A@1.0.1"}],
                    ),
                    patch("trusted_build.repair.manifest", return_value=b"manifest"),
                    patch("trusted_build.repair.scan") as scan,
                ):
                    args = {
                        "source_bundle": bundle,
                        "row": row,
                        "workflow": "b" * 40,
                        "output": output,
                        "architecture": "arm64",
                        "scanner": "local-scanner",
                    }
                    if case != "good":
                        if case == "failed":
                            scan.side_effect = ValueError("Scanner failed")
                        else:
                            scan.return_value = {"source": latest}
                        with self.assertRaises(ValueError):
                            repair.test_candidate(job, **args)
                        self.assertFalse((output / "pull-request.json").exists())
                    else:
                        scan.side_effect = scanned
                        result = repair.test_candidate(job, **args)
                        proposal = json.loads(
                            (output / "pull-request.json").read_bytes()
                        )
                        self.assertEqual(result["artifact"], digest(b"manifest"))
                        self.assertEqual(result["testedSource"], proposal["head"])
                        self.assertEqual(result["source"], proposal["base"])
                        self.assertFalse(proposal["published"])
                    scan.assert_called_once_with(output, "local-scanner", offline=True)
