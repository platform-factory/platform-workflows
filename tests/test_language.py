"""Supplemental scan gates run offline with small local reports."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from trusted_build.nuget import augment
from trusted_build.pairs import findings
from trusted_build.scan import check_packages


class LanguageInventory(unittest.TestCase):
    def test_new_nuget_fix_preserves_first_detection_and_highest_score(self):
        package = {"name": "Sample", "ecosystem": "NuGet"}
        group = {"ids": ["demo"], "max_severity": "6.5"}
        affected = {"package": package, "ranges": [{"events": [{"fixed": "1.2.1"}]}]}
        first = {
            "package": package,
            "groups": [group],
            "vulnerabilities": [{"id": "demo", "affected": [affected]}],
        }
        second = {
            "package": package,
            "groups": [dict(group, max_severity="1")],
            "vulnerabilities": [],
        }
        report = {
            "results": [],
            "nuget": {"report": {"results": [{"packages": [first, second]}]}},
        }
        then = "2026-12-01T12:00:00Z"
        (finding,) = findings(report, "2026-12-14T12:00:00Z", first_seen={"demo": then})
        self.assertEqual(
            finding,
            {"id": "demo", "detected": then, "score": 6.5, "fixAvailable": True},
        )

    def test_missing_package_and_failure_refused(self):
        package = {
            "type": "library",
            "name": "Example",
            "version": "1.0",
            "purl": "pkg:nuget/Example@1.0",
        }
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("trusted_build.nuget.dependencies", return_value=[package]),
            patch("trusted_build.nuget.subprocess.run") as scan,
        ):
            folder = Path(tmp)
            (folder / "findings.json").write_text('{"results":[]}')
            (folder / "nuget.json").write_text('{"results":[]}')
            for code in (0, 2):
                scan.return_value.returncode = code
                with self.assertRaises(ValueError):
                    augment(folder, "scanner", offline=True)
            scan.return_value.returncode = 0
            (folder / "nuget.json").write_text(
                json.dumps(
                    {"results": [{"source": {}, "packages": [{"package": package}]}]}
                )
            )
            augment(folder, "scanner", offline=True)
            report = json.loads((folder / "findings.json").read_text())
            self.assertEqual(report["nuget"]["inventory"]["components"], [package])

    def test_block_unscored_group(self):
        group = {"ids": ["other"], "max_severity": "1.0"}
        with self.assertRaisesRegex(ValueError, "Unscored"):
            check_packages(
                [{"groups": [group], "vulnerabilities": [{"id": "example"}]}]
            )
