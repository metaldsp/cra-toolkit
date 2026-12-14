# SPDX-FileCopyrightText: 2026 Pier Luigi Fiorini
# SPDX-License-Identifier: MIT

"""Tests for scripts/scan_vulns.py, using a fake grype on PATH.

Run from the toolkit root: python3 -I -m unittest discover -s tests
"""

from __future__ import annotations

import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

SCANNER = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "scan_vulns.py"

SBOM = {
    "bomFormat": "CycloneDX", "specVersion": "1.6",
    "components": [{"bom-ref": "zlib", "name": "zlib", "version": "1.3.2",
                    "purl": "pkg:github/madler/zlib@1.3.2",
                    "cpe": "cpe:2.3:a:zlib:zlib:1.3.2:*:*:*:*:*:*:*"}],
}

# A fake grype: reports CVE-2018-25032 for zlib 1.2.11, and whatever FAKE_FINDINGS says otherwise.
FAKE_GRYPE = """#!/usr/bin/env python3
import json, os, sys
sbom = json.load(open(sys.argv[1].removeprefix("sbom:")))
matches = []
for c in sbom["components"]:
    if os.environ.get("FAKE_BLIND") != "1" and c["name"] == "zlib" and c["version"] == "1.2.11":
        matches.append({"vulnerability": {"id": "CVE-2018-25032", "severity": "High"},
                        "artifact": {"name": "zlib", "version": "1.2.11"}})
for f in json.loads(os.environ.get("FAKE_FINDINGS", "[]")):
    matches.append({"vulnerability": {"id": f["id"], "severity": f["severity"]},
                    "artifact": {"name": "zlib", "version": "1.3.2"}})
print(json.dumps({"matches": matches}))
"""


class ScanTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        bin_dir = root / "bin"
        bin_dir.mkdir()
        grype = bin_dir / "grype"
        grype.write_text(FAKE_GRYPE)
        grype.chmod(grype.stat().st_mode | stat.S_IEXEC)
        self.path = f"{bin_dir}{os.pathsep}/usr/bin{os.pathsep}/bin"
        self.sbom = root / "sbom.cdx.json"
        self.sbom.write_text(json.dumps(SBOM))
        self.vex = root / "vex.cdx.json"
        self.vex.write_text(json.dumps({"vulnerabilities": []}))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def scan(self, **env: str) -> subprocess.CompletedProcess:
        environment = {"PATH": self.path, **env}
        return subprocess.run([sys.executable, "-I", str(SCANNER), str(self.sbom), "--vex", str(self.vex)],
                              capture_output=True, text=True, env=environment)

    def test_clean_scan_passes_when_the_control_is_detected(self) -> None:
        result = self.scan()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("negative control OK", result.stderr)

    def test_blind_scanner_is_inconclusive(self) -> None:
        result = self.scan(FAKE_BLIND="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("inconclusive", result.stderr)

    def test_high_finding_fails(self) -> None:
        findings = json.dumps([{"id": "CVE-2099-0001", "severity": "Critical"}])
        self.assertEqual(self.scan(FAKE_FINDINGS=findings).returncode, 1)

    def test_low_finding_passes_default_threshold(self) -> None:
        findings = json.dumps([{"id": "CVE-2099-0002", "severity": "Low"}])
        self.assertEqual(self.scan(FAKE_FINDINGS=findings).returncode, 0)

    def test_vex_clears_an_analysed_finding_only_with_detail(self) -> None:
        findings = json.dumps([{"id": "CVE-2099-0001", "severity": "Critical"}])
        entry = {"id": "CVE-2099-0001", "analysis": {"state": "not_affected",
                                                     "justification": "code_not_reachable"}}
        self.vex.write_text(json.dumps({"vulnerabilities": [entry]}))
        self.assertEqual(self.scan(FAKE_FINDINGS=findings).returncode, 1)
        entry["analysis"]["detail"] = "gzip decoding is never called"
        self.vex.write_text(json.dumps({"vulnerabilities": [entry]}))
        self.assertEqual(self.scan(FAKE_FINDINGS=findings).returncode, 0)


class ControlTest(unittest.TestCase):
    def test_control_is_added_when_the_sbom_has_no_zlib(self) -> None:
        sys.path.insert(0, str(SCANNER.parent))
        try:
            import scan_vulns
        finally:
            sys.path.pop(0)
        sbom = {"components": [{"name": "xsimd", "version": "13.2.0"}]}
        control = scan_vulns.make_control(sbom)
        self.assertEqual([c["name"] for c in sbom["components"]], ["xsimd"])
        zlib = next(c for c in control["components"] if c["name"] == "zlib")
        self.assertEqual(zlib["version"], "1.2.11")
        self.assertIn("1.2.11", zlib["purl"])


if __name__ == "__main__":
    unittest.main()
