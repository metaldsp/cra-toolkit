# SPDX-FileCopyrightText: 2026 Pier Luigi Fiorini
# SPDX-License-Identifier: MIT

"""Configure-time tests of the manifest functions, for both product kinds.

Run from the toolkit root: python3 -I -m unittest discover -s tests
"""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest

TOOLKIT = pathlib.Path(__file__).resolve().parents[1]
SHA = "0123456789012345678901234567890123456789"


@unittest.skipUnless(shutil.which("cmake"), "cmake is not installed")
class ManifestTest(unittest.TestCase):
    def manifest(self, body: str) -> dict:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        (root / "main.cpp").write_text("int main() {}\n")
        (root / "CMakeLists.txt").write_text(f"""cmake_minimum_required(VERSION 3.25)
project(Probe VERSION 1.2.3 LANGUAGES CXX)
set(CRA_TOOLKIT_GIT_SHA {SHA})
include({TOOLKIT.as_posix()}/cmake/CraToolkit.cmake)
add_library(probe INTERFACE)
add_executable(probe_exe main.cpp)
{body}
""")
        result = subprocess.run(["cmake", "-S", str(root), "-B", str(root / "b")],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return json.loads((root / "b/sbom/manifest.json").read_text())

    def test_library(self) -> None:
        manifest = self.manifest("cra_write_library_sbom_manifest(PRODUCT_NAME Probe COMPANY_NAME X "
                                 "REQUIRES juce_core juce_dsp)")
        self.assertEqual(manifest["product"]["kind"], "library")
        self.assertEqual(manifest["product"]["requires"], ["juce_core", "juce_dsp"])
        self.assertNotIn("juce_modules", manifest)

    def test_plugin(self) -> None:
        manifest = self.manifest("cra_write_sbom_manifest(TARGET probe_exe PRODUCT_NAME Probe "
                                 "COMPANY_NAME X BUNDLE_ID x.y FORMATS VST3)")
        self.assertNotIn("kind", manifest["product"])  # the generator defaults to plugin
        self.assertEqual(manifest["product"]["formats"], ["VST3"])
        self.assertEqual(manifest["juce_modules"], ["juce_audio_plugin_client"])

    def test_hardening_applies_to_executables_and_interface_libraries(self) -> None:
        self.manifest("cra_enable_hardening(probe)\ncra_enable_hardening(probe_exe)\n"
                      "cra_write_library_sbom_manifest(PRODUCT_NAME Probe COMPANY_NAME X)")


if __name__ == "__main__":
    unittest.main()
