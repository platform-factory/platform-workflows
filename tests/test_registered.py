import json
import tempfile
import unittest
from pathlib import Path

import yaml

from trusted_build import plan, scan, trial
from trusted_build.build import checksum


class Registered(unittest.TestCase):
    def test_central_recipe(self):
        for index in (0, 1):
            with self.subTest(index=index), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "source"
                row = trial.example(index)
                root.mkdir()
                trial.git(root, "init", "-q", "-b", "main")
                workload = {
                    "name": row["name"],
                    "domain": row["domain"],
                    "runtime": "http",
                    "dependencies": [],
                    "build": {"language": "python", "version": "3.13"},
                }
                if index == 0:
                    workload["build"] = {"language": "dotnet", "version": "10"}
                    (root / "src").mkdir()
                    (root / "src/Api.csproj").write_text("<Project/>")
                else:
                    (root / "server.py").write_text("print(1)")
                (root / "workload.yaml").write_text(yaml.safe_dump(workload))
                trial.git(root, "add", ".")
                trial.git(root, "commit", "-qm", "Synthetic source")

                def select(tag="a", root=root, row=row):
                    return plan.inputs(
                        root,
                        trial.git(root, "rev-parse", "HEAD"),
                        row,
                        plan.workflow(row) + "@" + "b" * 40,
                        Path(tmp) / tag,
                    )

                path, before = select()
                selected = (
                    Path(tmp) / "a" / ("src/Api.csproj" if index == 0 else "server.py")
                )
                self.assertEqual(selected.stat().st_mode & 0o777, 0o644)
                self.assertTrue(path.is_relative_to(plan.RECIPES))
                self.assertTrue(before["bases"])
                (root / "Dockerfile").write_text("invalid")
                trial.git(root, "add", ".")
                trial.git(root, "commit", "-qm", "Untrusted Dockerfile")
                after = select("b")[1]
                self.assertEqual(before["recipe"], after["recipe"])
                self.assertNotEqual(before["source"], after["source"])
                self.assertFalse((Path(tmp) / "b" / "Dockerfile").exists())
                for builder in (
                    "wrong",
                    f"other/{plan.WORKFLOW_PATH}@" + "b" * 40,
                    plan.workflow(row) + "@" + "0" * 40,
                ):
                    with self.assertRaises(ValueError):
                        plan.inputs(root, after["source"], row, builder, Path(tmp))
                with self.assertRaises(ValueError):
                    plan.inputs(
                        root, before["source"], row, after["builder"], Path(tmp)
                    )

    def test_reject_unapproved(self):
        index = json.loads((plan.ROOT / "examples/registrations.json").read_text())
        row = trial.example(0)
        for key in ("ownerId", "repositoryId", "repository"):
            invalid = dict(row, **{key: "other"})
            with self.assertRaises(ValueError):
                plan.registration(
                    index,
                    invalid["repository"],
                    invalid["repositoryId"],
                    invalid["ownerId"],
                )
        with self.assertRaises(ValueError):
            plan.registration(
                {"version": 1, "registrations": []},
                row["repository"],
                row["repositoryId"],
                row["ownerId"],
            )
        record = {
            "name": row["name"],
            "domain": row["domain"],
            "runtime": "http",
            "dependencies": [],
            "build": {"language": "dotnet", "version": "10"},
        }
        for change in (
            {"language": "other"},
            {"version": 10},
            {"version": "11"},
            {"dockerfile": "privileged"},
        ):
            with self.assertRaises(ValueError):
                plan.recipe(record | {"build": record["build"] | change}, row)
        with self.assertRaises(ValueError):
            plan.declaration("name: one\nname: two")

    def test_inventory_and_severity(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "image.tar").write_bytes(b"demo")
            (path / "build.json").write_text(
                json.dumps(
                    {
                        "language": "python",
                        "archiveDigest": checksum(path / "image.tar"),
                    }
                )
            )
            (path / "image.spdx.json").write_text(
                json.dumps(
                    {
                        "spdxVersion": "SPDX-2.3",
                        "packages": [{"name": "libc6", "sourceInfo": "dpkg"}],
                    }
                )
            )
            for filename in ("image.spdx.json", "findings.json"):
                (path / (filename + ".status")).write_text("1")
            package = {
                "package": {"name": "libc6", "ecosystem": "Debian:12"},
                "vulnerabilities": [{"id": "demo"}],
            }
            for score, ok in (("6.9", True), (7, False), ("NaN", False), ("?", False)):
                package["groups"] = [{"ids": ["demo"], "max_severity": score}]
                (path / "findings.json").write_text(
                    json.dumps(
                        {
                            "results": [
                                {
                                    "source": {
                                        "type": "os",
                                        "path": "/var/lib/dpkg/status",
                                    },
                                    "packages": [package],
                                }
                            ]
                        }
                    )
                )
                if ok:
                    self.assertTrue(scan.inspect(path)["scanDigest"])
                else:
                    with self.assertRaises(ValueError):
                        scan.inspect(path)

    def test_separate_jobs(self):
        jobs = yaml.load(
            (plan.ROOT / ".github/workflows/publish.yml").read_text(),
            Loader=yaml.BaseLoader,
        )["jobs"]
        self.assertEqual(jobs["build"]["permissions"], {"contents": "read"})
        self.assertEqual(jobs["resolve"]["permissions"], {"actions": "read"})
        self.assertEqual(jobs["publish"]["permissions"]["id-token"], "write")
        for role in ("build", "publish"):
            reader, _, checkout = jobs[role]["steps"][:3]
            self.assertEqual(reader["with"]["permission-contents"], "read")
            self.assertEqual(reader["with"]["repositories"], "platform-workflows")
            self.assertEqual(
                checkout["with"]["token"], "${{ steps.reader.outputs.token }}"
            )
            self.assertEqual(
                checkout["with"]["repository"],
                "${{ github.repository_owner }}/platform-workflows",
            )
            self.assertEqual(checkout["with"]["ref"], "${{ env.CONTROL_SHA }}")
            self.assertEqual(checkout["with"]["persist-credentials"], "false")
        for job in jobs.values():
            for step in job["steps"]:
                if "uses" in step:
                    self.assertRegex(step["uses"], r"@[0-9a-f]{40}$")

    def test_contract_parity(self):
        remote = plan.ROOT.parent / "platform-domains/registry/build-v1.json"
        if remote.is_file():
            self.assertEqual(
                (plan.RECIPES / "build-v1.json").read_bytes(), remote.read_bytes()
            )
