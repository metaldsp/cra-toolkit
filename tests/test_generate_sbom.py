# SPDX-FileCopyrightText: 2026 Pier Luigi Fiorini
# SPDX-License-Identifier: MIT

"""Tests for scripts/generate_sbom.py against a small synthetic JUCE project.

Run from the toolkit root: python3 -I -m unittest discover -s tests
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

TOOLKIT = pathlib.Path(__file__).resolve().parents[1]
GENERATOR = TOOLKIT / "scripts" / "generate_sbom.py"


def git_repo(path: pathlib.Path) -> str:
    """Creates a one-commit repository and returns its SHA."""
    path.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, GIT_AUTHOR_DATE="2026-01-01T00:00:00Z", GIT_COMMITTER_DATE="2026-01-01T00:00:00Z")
    for cmd in (["init", "-q"], ["add", "-A"],
                ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q",
                 "--allow-empty", "-m", "init"]):
        subprocess.run(["git", "-C", str(path), *cmd], check=True, env=env, capture_output=True)
    return subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], check=True,
                          capture_output=True, text=True).stdout.strip()


def spdx_package(spdx_id: str, name: str, version: str, licence: str, purl: str | None = None) -> dict:
    package = {"SPDXID": spdx_id, "name": name, "versionInfo": version,
               "supplier": "Organization: Example", "licenseConcluded": licence,
               "licenseDeclared": licence, "downloadLocation": "NOASSERTION"}
    if purl:
        package["externalRefs"] = [{"referenceType": "purl", "referenceLocator": purl}]
    return package


JUCE_LICENCE = "AGPL-3.0-only OR LicenseRef-JUCE-Commercial"
JUCE_SPDX = {
    "packages": [
        spdx_package("SPDXRef-JUCE", "JUCE", "9.0.4", JUCE_LICENCE),
        spdx_package("SPDXRef-juce-core", "juce_core", "9.0.4", JUCE_LICENCE),
        spdx_package("SPDXRef-juce-events", "juce_events", "9.0.4", JUCE_LICENCE),
        spdx_package("SPDXRef-juce-audio-plugin-client", "juce_audio_plugin_client", "9.0.4", JUCE_LICENCE),
        spdx_package("SPDXRef-juce-core.zlib", "zlib", "1.3.2", "Zlib", "pkg:github/madler/zlib@1.3.2"),
        spdx_package("SPDXRef-juce-audio-plugin-client.aax", "AAX SDK", "2.9", "LicenseRef-Avid-AAX"),
        spdx_package("SPDXRef-juce-audio-plugin-client.lv2", "LV2", "1.18", "ISC"),
        spdx_package("SPDXRef-juce-core.flac", "FLAC", "1.5.0", "BSD-3-Clause"),
        spdx_package("SPDXRef-juce-core.libogg", "libogg", "1.3.6", "BSD-3-Clause"),
        spdx_package("SPDXRef-juce-core.libvorbis", "libvorbis", "1.3.7", "BSD-3-Clause"),
        spdx_package("SPDXRef-juce-core.opus", "Opus", "1.6.1", "BSD-3-Clause"),
    ],
    "relationships": [
        {"spdxElementId": "SPDXRef-juce-audio-plugin-client", "relationshipType": "DEPENDS_ON",
         "relatedSpdxElement": "SPDXRef-juce-events"},
        {"spdxElementId": "SPDXRef-juce-events", "relationshipType": "DEPENDS_ON",
         "relatedSpdxElement": "SPDXRef-juce-core"},
        {"spdxElementId": "SPDXRef-juce-core", "relationshipType": "CONTAINS",
         "relatedSpdxElement": "SPDXRef-juce-core.zlib"},
        {"spdxElementId": "SPDXRef-juce-audio-plugin-client", "relationshipType": "CONTAINS",
         "relatedSpdxElement": "SPDXRef-juce-audio-plugin-client.aax"},
        {"spdxElementId": "SPDXRef-juce-audio-plugin-client", "relationshipType": "CONTAINS",
         "relatedSpdxElement": "SPDXRef-juce-audio-plugin-client.lv2"},
    ] + [
        {"spdxElementId": "SPDXRef-juce-core", "relationshipType": "CONTAINS", "relatedSpdxElement": codec}
        for codec in ("SPDXRef-juce-core.flac", "SPDXRef-juce-core.libogg",
                      "SPDXRef-juce-core.libvorbis", "SPDXRef-juce-core.opus")
    ],
}

PRODUCT_INFO = {
    "manufacturer": {"name": "Example", "url": "https://example.invalid"},
    "security_contact": "security@example.invalid",
    "support_period_end": "2032-12-31",
    "licences": {"product": "LicenseRef-Proprietary", "JUCE": "LicenseRef-JUCE-Commercial"},
}


class GeneratorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        self.juce = root / "libs" / "juce"
        self.juce.mkdir(parents=True)
        (self.juce / "JUCE.spdx.json").write_text(json.dumps(JUCE_SPDX))
        self.juce_sha = git_repo(self.juce)
        self.toolkit_sha = subprocess.run(["git", "-C", str(TOOLKIT), "rev-parse", "HEAD"],
                                          capture_output=True, text=True).stdout.strip()
        self.project = root / "project"
        (self.project / "build").mkdir(parents=True)
        self.project_sha = git_repo(self.project)
        self.artefact = root / "Example.vst3" / "Contents" / "MacOS" / "Example"
        self.artefact.parent.mkdir(parents=True)
        self.artefact.write_bytes(b"binary")
        self.product_info = root / "product.json"
        self.product_info.write_text(json.dumps(PRODUCT_INFO))
        self.compile_commands = root / "compile_commands.json"
        self.write_compile_commands(["juce_audio_plugin_client", "juce_core", "juce_events"])
        self.manifest_path = root / "manifest.json"
        self.manifest = {
            "product": {"name": "Example", "version": "1.0.0", "product_name": "Example",
                        "company": "Example", "bundle_id": "com.example", "formats": ["VST3"],
                        "built_formats": ["VST3"]},
            "build": {"platform": "macos-arm64", "system": "Darwin", "processor": "arm64",
                      "compiler": "Clang", "build_type": "Release", "generator": "Ninja",
                      "source_dir": str(self.project), "binary_dir": str(self.project / "build")},
            "juce_modules": ["juce_audio_plugin_client"],
            "juce_definitions": {"JUCE_WEB_BROWSER": "0"},
            "packages": [{"name": "JUCE", "scope": "required", "version": "9.0.4",
                          "git_sha": self.juce_sha, "repository": "juce-framework/JUCE",
                          "license": "", "source_dir": str(self.juce)}],
            "tools": {"cra_toolkit": {"version": "0", "git_sha": self.toolkit_sha,
                                      "source_dir": str(TOOLKIT)}},
        }
        self.output = root / "out.cdx.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write_compile_commands(self, modules: list[str]) -> None:
        entries = [{"file": f"/x/libs/juce/modules/{m}/{m}.cpp", "directory": "/x", "command": "cc"}
                   for m in modules]
        self.compile_commands.write_text(json.dumps(entries))

    def run_generator(self, *extra: str) -> subprocess.CompletedProcess:
        self.manifest_path.write_text(json.dumps(self.manifest))
        env = dict(os.environ)
        env.pop("CRA_SBOM_STRICT", None)
        return subprocess.run(
            [sys.executable, "-I", str(GENERATOR), "--manifest", str(self.manifest_path),
             "--compile-commands", str(self.compile_commands), "--product-info", str(self.product_info),
             "--artefact", f"VST3={self.artefact}", "--output", str(self.output), *extra],
            capture_output=True, text=True, env=env)

    def components(self) -> dict:
        return {c["name"]: c for c in json.loads(self.output.read_text())["components"]}

    def test_selects_linked_modules_and_vendored_code(self) -> None:
        result = self.run_generator()
        self.assertEqual(result.returncode, 0, result.stderr)
        names = set(self.components())
        self.assertTrue({"JUCE", "juce_core", "juce_events", "juce_audio_plugin_client", "zlib"} <= names)
        self.assertNotIn("AAX SDK", names)
        self.assertNotIn("LV2", names)
        self.assertIn("excluded AAX SDK", result.stderr)

    def test_exclusions_follow_the_build_configuration(self) -> None:
        self.manifest["product"]["formats"] = ["VST3", "LV2"]
        self.assertEqual(self.run_generator().returncode, 0)
        self.assertIn("LV2", self.components())

    def test_audio_codecs_follow_juce_defaults_and_switches(self) -> None:
        self.run_generator()
        self.assertTrue({"FLAC", "libogg", "libvorbis", "Opus"} <= set(self.components()))

        self.manifest["juce_definitions"].update(JUCE_USE_FLAC="0", JUCE_USE_OGGVORBIS="0")
        self.assertEqual(self.run_generator().returncode, 0)
        names = set(self.components())
        self.assertNotIn("FLAC", names)
        self.assertNotIn("libvorbis", names)
        self.assertIn("libogg", names)  # still needed by Opus
        self.assertIn("Opus", names)

        self.manifest["juce_definitions"]["JUCE_USE_OPUS"] = "0"
        self.run_generator()
        self.assertFalse({"libogg", "Opus"} & set(self.components()))

    def test_records_effective_and_declared_licences(self) -> None:
        self.run_generator()
        juce = self.components()["JUCE"]
        properties = {p["name"]: p["value"] for p in juce["properties"]}
        self.assertEqual(properties["bsi:component:effectiveLicence"], "LicenseRef-JUCE-Commercial")
        self.assertEqual(juce["licenses"][0]["expression"], JUCE_LICENCE)

    def test_hashes_the_artefact_and_names_the_bundle(self) -> None:
        self.run_generator()
        vst3 = self.components()["Example VST3"]
        self.assertEqual(vst3["hashes"][0]["alg"], "SHA-512")
        properties = {p["name"]: p["value"] for p in vst3["properties"]}
        self.assertEqual(properties["bsi:component:filename"], "Example.vst3")

    def test_output_is_deterministic(self) -> None:
        self.run_generator()
        first = self.output.read_bytes()
        self.run_generator()
        self.assertEqual(first, self.output.read_bytes())

    def test_fails_when_checkout_differs_from_pin(self) -> None:
        self.manifest["packages"][0]["git_sha"] = "0" * 40
        result = self.run_generator()
        self.assertEqual(result.returncode, 1)
        self.assertIn("CMake pins", result.stderr)

    def test_fails_when_sources_are_missing(self) -> None:
        self.manifest["packages"][0]["source_dir"] = str(self.juce.parent / "missing")
        result = self.run_generator()
        self.assertEqual(result.returncode, 1)
        self.assertIn("configure", result.stderr)

    def test_fails_when_compiled_modules_differ(self) -> None:
        self.write_compile_commands(["juce_audio_plugin_client", "juce_core"])
        result = self.run_generator()
        self.assertEqual(result.returncode, 1)
        self.assertIn("differs from the compiled modules", result.stderr)

    def test_fails_when_juce_sbom_version_differs(self) -> None:
        self.manifest["packages"][0]["version"] = "9.0.3"
        self.assertEqual(self.run_generator().returncode, 1)

    def test_strict_mode_rejects_placeholders(self) -> None:
        info = dict(PRODUCT_INFO, security_contact="TODO-security-contact")
        self.product_info.write_text(json.dumps(info))
        self.assertEqual(self.run_generator().returncode, 0)
        result = self.run_generator("--strict")
        self.assertEqual(result.returncode, 1)
        self.assertIn("security_contact is still a placeholder", result.stderr)

    def test_other_shipped_packages_need_a_licence(self) -> None:
        other = self.project.parent / "libs" / "dsp"
        sha = git_repo(other)
        self.manifest["packages"].append({"name": "dsp", "scope": "required", "version": "1.2.0",
                                          "git_sha": sha, "repository": "example/dsp", "license": "",
                                          "source_dir": str(other)})
        self.assertEqual(self.run_generator().returncode, 1)
        self.manifest["packages"][-1]["license"] = "MIT"
        self.assertEqual(self.run_generator().returncode, 0)
        self.assertEqual(self.components()["dsp"]["purl"], "pkg:github/example/dsp@1.2.0")

    def test_every_component_has_a_dependency_entry(self) -> None:
        self.run_generator()
        sbom = json.loads(self.output.read_text())
        refs = {d["ref"] for d in sbom["dependencies"]}
        self.assertTrue({c["bom-ref"] for c in sbom["components"]} <= refs)


class LibraryTest(unittest.TestCase):
    """A library delivered as source (product.kind == "library"): no JUCE SBOM, no plugin artefacts."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        self.dep = root / "libs" / "xsimd"
        self.dep_sha = git_repo(self.dep)
        self.project = root / "project"
        (self.project / "build").mkdir(parents=True)
        (self.project / "include").mkdir()
        (self.project / "include" / "lib.hpp").write_text("// header\n")
        self.project_sha = git_repo(self.project)
        self.product_info = root / "product.json"
        self.product_info.write_text(json.dumps(dict(PRODUCT_INFO, licences={"product": "LicenseRef-Proprietary"})))
        toolkit_sha = subprocess.run(["git", "-C", str(TOOLKIT), "rev-parse", "HEAD"],
                                     capture_output=True, text=True).stdout.strip()
        self.manifest = {
            "product": {"kind": "library", "name": "Lib", "version": "1.0.0", "product_name": "Lib",
                        "company": "Example", "requires": ["juce_core"]},
            "build": {"platform": "macos-arm64", "system": "Darwin", "processor": "arm64",
                      "compiler": "Clang", "build_type": "Release", "generator": "Ninja",
                      "source_dir": str(self.project), "binary_dir": str(self.project / "build")},
            "packages": [{"name": "xsimd", "scope": "required", "version": "13.2.0",
                          "git_sha": self.dep_sha, "repository": "xtensor-stack/xsimd",
                          "license": "BSD-3-Clause", "source_dir": str(self.dep)},
                         {"name": "Catch2", "scope": "excluded", "version": "3.8.1",
                          "git_sha": "0" * 40, "repository": "catchorg/Catch2", "license": "",
                          "source_dir": str(root / "missing")}],
            "tools": {"cra_toolkit": {"version": "0", "git_sha": toolkit_sha, "source_dir": str(TOOLKIT)}},
        }
        self.manifest_path = root / "manifest.json"
        self.output = root / "out.cdx.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_generator(self, *extra: str) -> subprocess.CompletedProcess:
        self.manifest_path.write_text(json.dumps(self.manifest))
        env = dict(os.environ)
        env.pop("CRA_SBOM_STRICT", None)
        return subprocess.run(
            [sys.executable, "-I", str(GENERATOR), "--manifest", str(self.manifest_path),
             "--product-info", str(self.product_info), "--output", str(self.output), *extra],
            capture_output=True, text=True, env=env)

    def sbom(self) -> dict:
        return json.loads(self.output.read_text())

    def test_library_is_the_product_and_lists_its_shipped_dependencies(self) -> None:
        result = self.run_generator()
        self.assertEqual(result.returncode, 0, result.stderr)
        sbom = self.sbom()
        product = sbom["metadata"]["component"]
        self.assertEqual((product["type"], product["name"]), ("library", "Lib"))
        self.assertEqual([c["name"] for c in sbom["components"]], ["xsimd"])
        depends = {d["ref"]: d["dependsOn"] for d in sbom["dependencies"]}
        self.assertEqual(depends["product:lib"], ["pkg:xsimd"])

    def test_source_archive_is_hashed_and_requirements_recorded(self) -> None:
        self.run_generator()
        product = self.sbom()["metadata"]["component"]
        self.assertEqual(product["hashes"][0]["alg"], "SHA-512")
        properties = {(p["name"], p["value"]) for p in product["properties"]}
        self.assertIn(("cra:requires", "juce_core"), properties)
        self.assertIn(("cra:sourceCommit", self.project_sha), properties)
        self.assertIn(("cra:deliverable", "source"), properties)

    def test_output_is_deterministic(self) -> None:
        self.run_generator()
        first = self.output.read_bytes()
        self.run_generator()
        self.assertEqual(first, self.output.read_bytes())

    def test_shipped_dependencies_need_a_licence(self) -> None:
        self.manifest["packages"][0]["license"] = ""
        self.assertEqual(self.run_generator().returncode, 1)

    def test_fails_when_checkout_differs_from_pin(self) -> None:
        self.manifest["packages"][0]["git_sha"] = "0" * 40
        result = self.run_generator()
        self.assertEqual(result.returncode, 1)
        self.assertIn("CMake pins", result.stderr)

    def test_strict_mode_rejects_placeholders(self) -> None:
        info = dict(PRODUCT_INFO, security_contact="TODO-security-contact", licences={"product": "X"})
        self.product_info.write_text(json.dumps(info))
        self.assertEqual(self.run_generator().returncode, 0)
        self.assertEqual(self.run_generator("--strict").returncode, 1)


if __name__ == "__main__":
    unittest.main()
