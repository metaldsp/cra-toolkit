# SPDX-FileCopyrightText: 2026 Pier Luigi Fiorini
# SPDX-License-Identifier: MIT

"""Tests for scripts/init_project.py: both product kinds get a complete, placeholder-free set.

Run from the toolkit root: python3 -I -m unittest discover -s tests
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

INIT = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "init_project.py"
COMMON = {"SECURITY.md", "cmake/cra-toolkit.cmake", "cra/product.json", "cra/vex.cdx.json",
          "docs/cra/README.md", "docs/cra/reporting-runbook.md", "docs/cra/risk-assessment.md",
          "docs/cra/technical-documentation.md", "docs/cra/vulnerability-handling.md"}


class InitTest(unittest.TestCase):
    def init(self, *extra: str) -> pathlib.Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        result = subprocess.run(
            [sys.executable, "-I", str(INIT), "--project-root", str(root), "--product", "Thing",
             "--company", "Example", "--copyright", "2026 Jane Doe", *extra],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return root

    def assert_complete(self, root: pathlib.Path) -> dict:
        created = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
        self.assertEqual(created, COMMON)
        for relative in created:
            self.assertNotIn("{{", (root / relative).read_text(), relative)
        return json.loads((root / "cra/product.json").read_text())

    def test_plugin_is_the_default(self) -> None:
        info = self.assert_complete(self.init())
        self.assertEqual(info["kind"], "plugin")
        self.assertIn("JUCE", info["licences"])

    def test_library(self) -> None:
        root = self.init("--kind", "library")
        info = self.assert_complete(root)
        self.assertEqual(info["kind"], "library")
        self.assertNotIn("JUCE", info["licences"])
        self.assertNotIn("audio plugin", (root / "docs/cra/risk-assessment.md").read_text())

    def test_plugin_texts_are_about_plugins(self) -> None:
        root = self.init("--kind", "plugin")
        self.assertIn("audio plugin", (root / "docs/cra/risk-assessment.md").read_text())

    def test_existing_files_are_kept(self) -> None:
        root = self.init("--kind", "library")
        (root / "SECURITY.md").write_text("mine")
        subprocess.run([sys.executable, "-I", str(INIT), "--project-root", str(root), "--product", "Thing",
                        "--company", "Example", "--copyright", "x", "--kind", "library"],
                       check=True, capture_output=True)
        self.assertEqual((root / "SECURITY.md").read_text(), "mine")


if __name__ == "__main__":
    unittest.main()
