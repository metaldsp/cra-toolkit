#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Pier Luigi Fiorini
# SPDX-License-Identifier: MIT

"""Generate a CycloneDX 1.6 SBOM for a JUCE plugin or a source library (EU Cyber Resilience Act,
BSI TR-03183-2).

A manifest with product.kind "library" (written by cra_write_library_sbom_manifest()) produces the
SBOM of a library delivered as source: no JUCE SBOM, no plugin artefacts. Everything below
describes the default plugin mode.

Inputs:
  * the configure-time manifest written by cmake/CraSbom.cmake (build/sbom/manifest.json)
  * JUCE's own SPDX SBOM (libs/juce/JUCE.spdx.json): module graph and vendored libraries
  * compile_commands.json: ground truth for which JUCE modules were compiled
  * cra/product.json: manufacturer, security contact, support period, effective licences
  * the built artefacts, one per plugin format, hashed with SHA-512

The output is deterministic: the same inputs give byte-identical output.
Standard library only. Run with `python3 -I`. See docs/sbom.md in the CRA toolkit.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import uuid

TOOLKIT_DIR = pathlib.Path(__file__).resolve().parents[1]
TOOL_NAME = "cra-toolkit"
TOOL_VERSION = (TOOLKIT_DIR / "VERSION").read_text(encoding="utf-8").strip()
SERIAL_NAMESPACE = uuid.UUID("6c1f4f0e-8f4b-4b8e-9d5e-2f3c1a7d9b10")

# Filename suffixes of plugin bundles, used to name the deployable artefact.
BUNDLE_SUFFIXES = (".app", ".vst3", ".component", ".appex", ".aaxplugin", ".lv2", ".clap")


class SbomError(Exception):
    """A problem that makes the SBOM wrong or unverifiable."""


def log(message: str) -> None:
    print(f"[sbom] {message}", file=sys.stderr)


def load_json(path: pathlib.Path, what: str) -> dict:
    if not path.is_file():
        raise SbomError(f"{what} not found: {path}")
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def git(directory: pathlib.Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(directory), *args], capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        raise SbomError(f"git {' '.join(args)} failed in {directory}: {result.stderr.strip()}")
    return result.stdout.strip()


def is_enabled(definitions: dict, name: str, default: bool = False) -> bool | None:
    """True/False for a JUCE_* definition (JUCE's default when it is not set), None when it is a
    generator expression we cannot read."""
    value = definitions.get(name)
    if value is None:
        return default
    if "$<" in value:
        return None
    return value not in ("0", "", "OFF", "FALSE", "false")


# --------------------------------------------------------------------------------------------
# Exclusion rules for code vendored inside JUCE modules that the build does not compile in.
# Every rule reads the configure inputs, so enabling a format or a host option brings the
# component back automatically. Anything not matched by a rule stays in the SBOM.
# --------------------------------------------------------------------------------------------

LV2_PACKAGES = {"LV2", "lilv", "serd", "sord", "sratom"}
OPUS_PACKAGES = {"Opus", "opusfile", "libopusenc"}


def exclusion_reason(name: str, manifest: dict) -> str | None:
    formats = set(manifest["product"]["formats"])
    system = manifest["build"]["system"]
    defs = manifest["juce_definitions"]
    apple = system in ("Darwin", "iOS")

    if name == "AAX SDK" and "AAX" not in formats:
        return "AAX is not in FORMATS"
    if name in LV2_PACKAGES and "LV2" not in formats and is_enabled(defs, "JUCE_PLUGINHOST_LV2") is False:
        return "LV2 is not in FORMATS and JUCE_PLUGINHOST_LV2 is off"
    if name == "ASIO SDK" and not (system == "Windows" and is_enabled(defs, "JUCE_ASIO") is not False):
        return "ASIO is compiled only on Windows with JUCE_ASIO=1"
    if name == "Oboe" and not (system == "Android" and is_enabled(defs, "JUCE_USE_ANDROID_OBOE") is not False):
        return "Oboe is compiled only on Android with JUCE_USE_ANDROID_OBOE=1"
    if name == "AudioUnitSDK" and not (apple and formats & {"AU", "AUv3"}):
        return "AudioUnitSDK is compiled only on Apple platforms with AU or AUv3 in FORMATS"
    if name in ("VST3 SDK", "pslextensions") and "VST3" not in formats and is_enabled(defs, "JUCE_PLUGINHOST_VST3") is False:
        return "VST3 is not in FORMATS and JUCE_PLUGINHOST_VST3 is off"
    # Audio codecs in juce_audio_formats: JUCE enables them unless the build turns them off.
    flac = is_enabled(defs, "JUCE_USE_FLAC", default=True)
    vorbis = is_enabled(defs, "JUCE_USE_OGGVORBIS", default=True)
    opus = is_enabled(defs, "JUCE_USE_OPUS", default=True)
    if name == "FLAC" and flac is False:
        return "JUCE_USE_FLAC=0"
    if name == "libvorbis" and vorbis is False:
        return "JUCE_USE_OGGVORBIS=0"
    if name in OPUS_PACKAGES and opus is False:
        return "JUCE_USE_OPUS=0"
    if name == "libogg" and vorbis is False and opus is False:
        return "JUCE_USE_OGGVORBIS=0 and JUCE_USE_OPUS=0"
    if name == "@juce-framework/webview" and is_enabled(defs, "JUCE_WEB_BROWSER") is False and "JUCE_WEB_BROWSER" in defs:
        return "JUCE_WEB_BROWSER=0"
    return None


# --------------------------------------------------------------------------------------------
# Inputs
# --------------------------------------------------------------------------------------------


def check_packages(manifest: dict) -> dict:
    """Drift guard: every required package is checked out at its pinned SHA."""
    required = {}
    for package in manifest["packages"]:
        if package["scope"] != "required":
            continue
        source_dir = pathlib.Path(package["source_dir"])
        if not source_dir.is_dir():
            raise SbomError(
                f"{package['name']} sources are missing at {source_dir}. "
                "Run `cmake --preset <preset>` first: dependencies are downloaded at configure time."
            )
        head = git(source_dir, "rev-parse", "HEAD")
        if head != package["git_sha"]:
            raise SbomError(
                f"{package['name']} is checked out at {head}, but CMake pins {package['git_sha']}. "
                "Re-run the configure step, or update the pin deliberately."
            )
        required[package["name"]] = package
    return required


def load_juce_sbom(path: pathlib.Path, juce: dict) -> dict:
    spdx = load_json(path, "JUCE SPDX SBOM")
    root = next((p for p in spdx["packages"] if p["SPDXID"] == "SPDXRef-JUCE"), None)
    if root is None:
        raise SbomError(f"{path} has no SPDXRef-JUCE package")
    if root.get("versionInfo") != juce["version"]:
        raise SbomError(
            f"{path} describes JUCE {root.get('versionInfo')}, but CMake declares {juce['version']}"
        )
    return spdx


def compiled_modules(compile_commands: pathlib.Path) -> set[str]:
    entries = load_json(compile_commands, "compile_commands.json")
    pattern = re.compile(r"[\\/]modules[\\/](juce_[a-z0-9_]+)[\\/]\1[^\\/]*\.(?:c|cpp|mm)$")
    modules = set()
    for entry in entries:
        match = pattern.search(entry["file"])
        if match:
            modules.add(match.group(1))
    return modules


def artefact_hash(path: pathlib.Path) -> tuple[str, str, str]:
    """Returns (filename to record, SHA-512 hex, the file that was hashed relative to the filename)."""
    if not path.is_file():
        raise SbomError(f"artefact not found: {path}. Build the plugin first.")
    digest = hashlib.sha512()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    # Inside a bundle, the deployable is the bundle: record its name, and which file was hashed.
    for parent in path.parents:
        if parent.suffix in BUNDLE_SUFFIXES:
            # An .appex inside an .app (AUv3) is its own deployable; stop at the innermost bundle.
            return parent.name, digest.hexdigest(), path.relative_to(parent).as_posix()
    return path.name, digest.hexdigest(), path.name


# --------------------------------------------------------------------------------------------
# CycloneDX construction
# --------------------------------------------------------------------------------------------


def supplier_from_spdx(value: str | None) -> dict | None:
    if not value or value == "NOASSERTION":
        return None
    name = re.sub(r"^(Organization|Person):\s*", "", value)
    return {"name": name}


def bom_ref(spdx_id: str) -> str:
    return "juce:" + spdx_id.removeprefix("SPDXRef-")


def bsi_properties(*, executable: bool, filename: str | None, effective_licence: str) -> list:
    properties = [
        {"name": "bsi:component:archive", "value": "no archive"},
        {"name": "bsi:component:effectiveLicence", "value": effective_licence},
        {"name": "bsi:component:executable", "value": "executable" if executable else "non-executable"},
        {"name": "bsi:component:structured", "value": "structured" if executable else "unstructured"},
    ]
    if filename:
        properties.append({"name": "bsi:component:filename", "value": filename})
    return sorted(properties, key=lambda p: p["name"])


def spdx_component(package: dict, juce_effective: str, juce_sha: str) -> dict:
    is_juce = package["name"] == "JUCE" or package["name"].startswith("juce_")
    declared = package.get("licenseDeclared") or package.get("licenseConcluded") or "NOASSERTION"
    concluded = package.get("licenseConcluded") or declared
    effective = juce_effective if is_juce else concluded

    component: dict = {
        "type": "framework" if package["name"] == "JUCE" else "library",
        "bom-ref": bom_ref(package["SPDXID"]),
        "name": package["name"],
    }
    version = package.get("versionInfo")
    if version and version != "NOASSERTION":
        component["version"] = version
    supplier = supplier_from_spdx(package.get("supplier"))
    if supplier:
        component["supplier"] = supplier
    if declared != "NOASSERTION":
        component["licenses"] = [{"expression": declared, "acknowledgement": "declared"}]
    copyright_text = package.get("copyrightText")
    if copyright_text and copyright_text != "NOASSERTION":
        component["copyright"] = copyright_text
    for ref in package.get("externalRefs", []):
        if ref["referenceType"] == "purl":
            component["purl"] = ref["referenceLocator"]
        elif ref["referenceType"] == "cpe23Type":
            component["cpe"] = ref["referenceLocator"]
    if is_juce and "purl" not in component:
        # JUCE's SBOM gives no purl for itself or its modules; derive one from the pinned source.
        subpath = "" if package["name"] == "JUCE" else f"#modules/{package['name']}"
        component["purl"] = f"pkg:github/juce-framework/juce@{package.get('versionInfo')}{subpath}"
    if is_juce:
        component["externalReferences"] = [
            {"type": "vcs", "url": f"https://github.com/juce-framework/JUCE/tree/{juce_sha}"}
        ]
    elif package.get("downloadLocation") not in (None, "NOASSERTION", "NONE"):
        component["externalReferences"] = [{"type": "distribution", "url": package["downloadLocation"]}]
    properties = bsi_properties(executable=False, filename=None, effective_licence=effective)
    if package.get("sourceInfo"):
        properties.append({"name": "cra:sourceInfo", "value": package["sourceInfo"]})
    component["properties"] = properties
    return component


def tool_components(manifest: dict, toolkit: dict) -> list[dict]:
    tools = [{
        "type": "application",
        "name": TOOL_NAME,
        "version": toolkit["version"],
        "externalReferences": [
            {"type": "vcs", "url": f"https://github.com/metaldsp/cra-toolkit/tree/{toolkit['git_sha']}"}
        ],
    }]
    cpm = manifest.get("tools", {}).get("cpm")
    if cpm:
        tools.append({"type": "application", "name": "CPM.cmake", "version": cpm["version"],
                      "hashes": [{"alg": "SHA-256", "content": cpm["sha256"]}]})
    return tools


def cpm_component(package: dict) -> dict:
    """A shipped dependency added with cra_add_package(), other than JUCE."""
    owner, _, repo = package["repository"].partition("/")
    licence = package.get("license") or "NOASSERTION"
    component = {
        "type": "library",
        "bom-ref": f"pkg:{package['name']}",
        "name": package["name"],
        "version": package["version"],
        "supplier": {"name": owner},
        "purl": f"pkg:github/{owner.lower()}/{repo.lower()}@{package['version']}",
        "externalReferences": [
            {"type": "vcs", "url": f"https://github.com/{package['repository']}/tree/{package['git_sha']}"}
        ],
        "properties": bsi_properties(executable=False, filename=None, effective_licence=licence),
    }
    if licence != "NOASSERTION":
        component["licenses"] = [{"expression": licence, "acknowledgement": "concluded"}]
    return component


def check_toolkit(manifest: dict, strict: bool, errors: list[str], warnings: list[str]) -> dict:
    """The toolkit that generates the SBOM is pinned too; flag local overrides."""
    toolkit = manifest.get("tools", {}).get("cra_toolkit", {})
    pinned = toolkit.get("git_sha", "")
    try:
        actual = git(pathlib.Path(toolkit.get("source_dir") or TOOLKIT_DIR), "rev-parse", "HEAD")
        dirty = bool(git(pathlib.Path(toolkit.get("source_dir") or TOOLKIT_DIR),
                         "status", "--porcelain", "--untracked-files=no"))
    except SbomError:
        actual, dirty = "", False
    if not pinned or actual != pinned or dirty:
        message = (f"CRA toolkit is not at its pinned commit (pinned {pinned or 'nothing'}, "
                   f"checked out {actual or 'unknown'}{', modified' if dirty else ''}): "
                   "a local override (CPM_cra_toolkit_SOURCE) is fine for development, not for a release")
        (errors if strict else warnings).append(message)
    return {"version": toolkit.get("version", TOOL_VERSION), "git_sha": actual or pinned}


def source_identity(manifest: dict, warnings: list[str]) -> tuple[pathlib.Path, str, bool, dt.datetime]:
    """The product's source directory, commit, dirty flag and the deterministic SBOM timestamp."""
    source_dir = pathlib.Path(manifest["build"]["source_dir"])
    commit = git(source_dir, "rev-parse", "HEAD")
    dirty = bool(git(source_dir, "status", "--porcelain", "--untracked-files=no"))
    if "SOURCE_DATE_EPOCH" in os.environ:
        timestamp = dt.datetime.fromtimestamp(int(os.environ["SOURCE_DATE_EPOCH"]), dt.UTC)
    else:
        timestamp = dt.datetime.fromtimestamp(int(git(source_dir, "log", "-1", "--format=%ct")), dt.UTC)
    if dirty:
        warnings.append("the source tree has uncommitted changes: this SBOM does not match a commit")
    return source_dir, commit, dirty, timestamp


def manufacturer_block(product_info: dict, strict: bool, errors: list[str], warnings: list[str]) -> dict:
    manufacturer = {"name": product_info["manufacturer"]["name"]}
    contact_email = product_info["security_contact"]
    url = product_info["manufacturer"].get("url", "")
    if url and not url.startswith("TODO"):
        manufacturer["url"] = [url]
    if contact_email and not contact_email.startswith("TODO"):
        manufacturer["contact"] = [{"name": "Security contact", "email": contact_email}]
    for key in ("security_contact", "support_period_end"):
        if str(product_info.get(key, "")).startswith("TODO"):
            (errors if strict else warnings).append(f"cra/product.json: {key} is still a placeholder")
    if str(url).startswith("TODO"):
        (errors if strict else warnings).append("cra/product.json: manufacturer.url is still a placeholder")
    return manufacturer


def source_archive_hash(source_dir: pathlib.Path, commit: str) -> str:
    """SHA-512 of `git archive --format=tar <commit>`: the deliverable of a source library.
    git archive is reproducible: entries and timestamps come from the commit."""
    result = subprocess.run(["git", "-C", str(source_dir), "archive", "--format=tar", commit],
                            capture_output=True, check=False)
    if result.returncode != 0:
        raise SbomError(f"git archive failed in {source_dir}: {result.stderr.decode().strip()}")
    return hashlib.sha512(result.stdout).hexdigest()


def build_library_sbom(args: argparse.Namespace, manifest: dict, product_info: dict
                       ) -> tuple[dict, list[str], list[str]]:
    """SBOM of a library delivered as source (product.kind == "library").

    The library is the product. Its shipped dependencies are the packages added with
    cra_add_package(). Things the library only requires from its consumer (for example JUCE
    modules) are recorded as cra:requires properties, not as components: the consuming product
    ships them and lists them in its own SBOM."""
    errors: list[str] = []
    warnings: list[str] = []
    toolkit = check_toolkit(manifest, args.strict, errors, warnings)
    required = check_packages(manifest)
    for package in required.values():
        if not package.get("license"):
            errors.append(f"cra_add_package({package['name']}): LICENSE is required for shipped packages")

    product = manifest["product"]
    name, version = product["name"], product["version"]
    product_ref = f"product:{name.lower()}"
    source_dir, commit, dirty, timestamp = source_identity(manifest, warnings)
    licence = product_info["licences"]["product"]

    components = [cpm_component(required[n]) for n in sorted(required)]
    dependencies = [{"ref": product_ref, "dependsOn": sorted(c["bom-ref"] for c in components)}]
    dependencies += [{"ref": c["bom-ref"], "dependsOn": []} for c in components]
    dependencies.sort(key=lambda d: d["ref"])

    platform = manifest["build"]["platform"]
    serial = uuid.uuid5(SERIAL_NAMESPACE, f"{name}|{version}|{platform}|{commit}|{dirty}")
    properties = bsi_properties(executable=False, filename=None, effective_licence=licence) + [
        {"name": "cra:deliverable", "value": "source"},
        {"name": "cra:hashedFile", "value": f"git archive --format=tar {commit}"},
        {"name": "cra:sourceCommit", "value": commit},
        {"name": "cra:sourceDirty", "value": str(dirty).lower()},
        {"name": "cra:supportPeriodEnd", "value": product_info["support_period_end"]},
    ] + [{"name": "cra:requires", "value": item} for item in product.get("requires", [])]
    metadata_component = {
        "type": "library",
        "bom-ref": product_ref,
        "name": name,
        "version": version,
        "description": f"{product['product_name']} library, delivered as source",
        "supplier": {"name": product_info["manufacturer"]["name"]},
        "licenses": [{"expression": licence, "acknowledgement": "concluded"}],
        "purl": f"pkg:generic/{product['company'].lower()}/{name.lower()}@{version}",
        "hashes": [{"alg": "SHA-512", "content": source_archive_hash(source_dir, commit)}],
        "properties": sorted(properties, key=lambda p: (p["name"], p["value"])),
    }
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "lifecycles": [{"phase": "build"}],
            "tools": {"components": tool_components(manifest, toolkit)},
            "manufacturer": manufacturer_block(product_info, args.strict, errors, warnings),
            "component": metadata_component,
            "properties": [
                {"name": "cra:buildType", "value": manifest["build"]["build_type"] or "multi-config"},
                {"name": "cra:compiler", "value": manifest["build"]["compiler"]},
                {"name": "cra:platform", "value": platform},
            ],
        },
        "components": sorted(components, key=lambda c: c["bom-ref"]),
        "dependencies": dependencies,
    }
    errors.extend(validate(sbom, warnings))
    return sbom, errors, warnings


def build_sbom(args: argparse.Namespace) -> tuple[dict, list[str], list[str]]:
    """Returns (sbom, errors, warnings). Errors make the SBOM wrong; warnings are known gaps."""
    errors: list[str] = []
    warnings: list[str] = []

    manifest = load_json(args.manifest, "SBOM manifest (run cmake configure first)")
    product_info = load_json(args.product_info, "product info")
    if manifest["product"].get("kind", "plugin") == "library":
        return build_library_sbom(args, manifest, product_info)
    toolkit = check_toolkit(manifest, args.strict, errors, warnings)
    required = check_packages(manifest)
    if "JUCE" not in required:
        raise SbomError("the manifest has no required JUCE package")
    juce = required["JUCE"]
    other_required = [required[n] for n in sorted(set(required) - {"JUCE"})]
    for package in other_required:
        if not package.get("license"):
            errors.append(f"cra_add_package({package['name']}): LICENSE is required for shipped packages")

    juce_sbom_path = args.juce_sbom or pathlib.Path(juce["source_dir"]) / "JUCE.spdx.json"
    spdx = load_juce_sbom(juce_sbom_path, juce)
    packages = {p["SPDXID"]: p for p in spdx["packages"]}
    by_name = {p["name"]: p["SPDXID"] for p in spdx["packages"]}
    depends: dict[str, set[str]] = {}
    contains: dict[str, set[str]] = {}
    dev_only = set()
    for rel in spdx["relationships"]:
        a, kind, b = rel["spdxElementId"], rel["relationshipType"], rel["relatedSpdxElement"]
        if kind == "DEPENDS_ON":
            depends.setdefault(a, set()).add(b)
        elif kind == "CONTAINS" and a != "SPDXRef-JUCE":
            contains.setdefault(a, set()).add(b)
        elif kind == "DEV_DEPENDENCY_OF":
            dev_only.add(a)

    # Module closure from the linked roots.
    roots = []
    for module in manifest["juce_modules"]:
        if module not in by_name:
            errors.append(f"linked module {module} is not in {juce_sbom_path.name}")
        else:
            roots.append(by_name[module])
    closure: set[str] = set()
    stack = list(roots)
    while stack:
        current = stack.pop()
        if current in closure:
            continue
        closure.add(current)
        stack.extend(depends.get(current, ()))
    module_names = {packages[i]["name"] for i in closure}

    # Ground truth: the modules that were actually compiled.
    if args.compile_commands and args.compile_commands.is_file():
        compiled = compiled_modules(args.compile_commands)
        if not compiled:
            errors.append(f"no JUCE module sources found in {args.compile_commands}")
        elif compiled != module_names:
            missing = sorted(compiled - module_names)
            extra = sorted(module_names - compiled)
            errors.append(
                "SBOM module set differs from the compiled modules: "
                f"compiled but not in SBOM {missing}, in SBOM but not compiled {extra}"
            )
    else:
        message = (
            "compile_commands.json is not available (Xcode and Visual Studio generators do not "
            "write it), so the module set was not cross-checked against the build"
        )
        (errors if args.strict else warnings).append(message)

    # Vendored third-party code in those modules, minus what the build configuration excludes.
    vendored: dict[str, str] = {}  # SPDX id -> containing module SPDX id
    excluded: list[tuple[str, str]] = []
    for module_id in sorted(closure):
        for child in sorted(contains.get(module_id, ())):
            name = packages[child]["name"]
            reason = "development-only package" if child in dev_only else exclusion_reason(name, manifest)
            if reason:
                excluded.append((name, reason))
            else:
                vendored[child] = module_id
    for name, reason in sorted(excluded):
        log(f"excluded {name}: {reason}")

    juce_effective = product_info["licences"]["JUCE"]
    product_licence = product_info["licences"]["product"]
    juce_sha = juce["git_sha"]

    components = [spdx_component(packages["SPDXRef-JUCE"], juce_effective, juce_sha)]
    for spdx_id in sorted(closure | set(vendored)):
        components.append(spdx_component(packages[spdx_id], juce_effective, juce_sha))
    other_refs = []
    for package in other_required:
        components.append(cpm_component(package))
        other_refs.append(f"pkg:{package['name']}")

    # Deployable artefacts: one per plugin format.
    product = manifest["product"]
    name, version = product["name"], product["version"]
    product_ref = f"product:{name.lower()}"
    artefacts: dict[str, pathlib.Path] = {}
    for item in args.artefact or []:
        fmt, _, path = item.partition("=")
        if not path:
            raise SbomError(f"--artefact expects FORMAT=PATH, got {item!r}")
        artefacts[fmt] = pathlib.Path(path)
    for fmt in sorted(set(product["formats"]) - set(product["built_formats"])):
        warnings.append(
            f"format {fmt} is in FORMATS but this build ({manifest['build']['generator']}) does not "
            "produce it; generate its SBOM from a build that does (AUv3 needs the Xcode generator)"
        )
    format_refs = []
    for fmt in product["built_formats"]:
        ref = f"{product_ref}:{fmt.lower()}"
        format_refs.append(ref)
        component = {
            "type": "application",
            "bom-ref": ref,
            "name": f"{name} {fmt}",
            "version": version,
            "supplier": {"name": product_info["manufacturer"]["name"]},
            "licenses": [{"expression": product_licence, "acknowledgement": "concluded"}],
        }
        filename = None
        if fmt in artefacts:
            filename, digest, hashed = artefact_hash(artefacts[fmt])
            component["hashes"] = [{"alg": "SHA-512", "content": digest}]
            extra = [{"name": "cra:hashedFile", "value": hashed}]
        else:
            extra = []
            message = f"no artefact given for format {fmt}: its SHA-512 hash is missing"
            (errors if args.strict else warnings).append(message)
        component["properties"] = (
            bsi_properties(executable=True, filename=filename, effective_licence=product_licence) + extra
        )
        components.append(component)

    # Dependency graph: product -> formats -> linked modules -> module closure / vendored code.
    root_refs = sorted(bom_ref(i) for i in roots)
    dependencies = [
        {"ref": product_ref, "dependsOn": sorted(format_refs)},
        {"ref": bom_ref("SPDXRef-JUCE"), "dependsOn": sorted(bom_ref(i) for i in closure)},
    ]
    for ref in format_refs:
        dependencies.append({"ref": ref, "dependsOn": sorted(root_refs + other_refs + [bom_ref("SPDXRef-JUCE")])})
    for other in other_refs:
        dependencies.append({"ref": other, "dependsOn": []})
    for module_id in sorted(closure):
        children = {bom_ref(d) for d in depends.get(module_id, ()) if d in closure}
        children |= {bom_ref(v) for v, owner in vendored.items() if owner == module_id}
        dependencies.append({"ref": bom_ref(module_id), "dependsOn": sorted(children)})
    for spdx_id in sorted(vendored):
        dependencies.append({"ref": bom_ref(spdx_id), "dependsOn": []})
    dependencies.sort(key=lambda d: d["ref"])

    # Deterministic identity and timestamp.
    _, commit, dirty, timestamp = source_identity(manifest, warnings)
    platform = manifest["build"]["platform"]
    serial = uuid.uuid5(SERIAL_NAMESPACE, f"{name}|{version}|{platform}|{commit}|{dirty}")
    manufacturer = manufacturer_block(product_info, args.strict, errors, warnings)

    metadata_component = {
        "type": "application",
        "bom-ref": product_ref,
        "name": name,
        "version": version,
        "description": f"{product['product_name']} audio plugin ({', '.join(product['built_formats'])})",
        "supplier": {"name": product_info["manufacturer"]["name"]},
        "licenses": [{"expression": product_licence, "acknowledgement": "concluded"}],
        "purl": f"pkg:generic/{product['company'].lower()}/{name.lower()}@{version}",
        "properties": bsi_properties(executable=True, filename=None, effective_licence=product_licence)
        + [
            {"name": "cra:bundleId", "value": product["bundle_id"]},
            {"name": "cra:sourceCommit", "value": commit},
            {"name": "cra:sourceDirty", "value": str(dirty).lower()},
            {"name": "cra:supportPeriodEnd", "value": product_info["support_period_end"]},
        ],
    }

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "lifecycles": [{"phase": "build"}],
            "tools": {"components": tool_components(manifest, toolkit)},
            "manufacturer": manufacturer,
            "component": metadata_component,
            "properties": [
                {"name": "cra:buildType", "value": manifest["build"]["build_type"] or "multi-config"},
                {"name": "cra:compiler", "value": manifest["build"]["compiler"]},
                {"name": "cra:platform", "value": platform},
            ]
            + [
                {"name": "cra:excluded", "value": f"{n}: {r}"} for n, r in sorted(excluded)
            ],
        },
        "components": sorted(components, key=lambda c: c["bom-ref"]),
        "dependencies": dependencies,
    }

    errors.extend(validate(sbom, warnings))
    return sbom, errors, warnings


# --------------------------------------------------------------------------------------------
# Validation against the BSI TR-03183-2 minimum fields
# --------------------------------------------------------------------------------------------


def validate(sbom: dict, warnings: list[str]) -> list[str]:
    errors = []
    refs = {c["bom-ref"] for c in sbom["components"]} | {sbom["metadata"]["component"]["bom-ref"]}
    if len(refs) != len(sbom["components"]) + 1:
        errors.append("duplicate bom-ref values")
    dep_refs = {d["ref"] for d in sbom["dependencies"]}
    for dep in sbom["dependencies"]:
        for target in dep["dependsOn"]:
            if target not in refs:
                errors.append(f"dependency {dep['ref']} -> {target} points to no component")
    for component in sbom["components"]:
        ref = component["bom-ref"]
        if ref not in dep_refs:
            errors.append(f"{ref} has no dependencies entry (TR-03183-2 requires them, even if empty)")
        names = {p["name"] for p in component.get("properties", [])}
        for required in ("bsi:component:executable", "bsi:component:archive",
                         "bsi:component:structured", "bsi:component:effectiveLicence"):
            if required not in names:
                errors.append(f"{ref} lacks property {required}")
        # Gaps in JUCE's upstream data are reported, not papered over.
        if "version" not in component:
            warnings.append(f"{component['name']}: no version in upstream SBOM data")
        if "supplier" not in component:
            warnings.append(f"{component['name']}: no supplier in upstream SBOM data")
        if "purl" not in component and "cpe" not in component and component["type"] != "application":
            warnings.append(f"{component['name']}: no purl or CPE, vulnerability matching is limited")
    return errors


def validate_with_cyclonedx_cli(path: pathlib.Path, strict: bool) -> list[str]:
    cli = shutil.which("cyclonedx") or shutil.which("cyclonedx-cli")
    if not cli:
        message = "cyclonedx CLI not installed: JSON schema validation skipped (brew install cyclonedx-cli)"
        if strict:
            return [message]
        log(f"warning: {message}")
        return []
    result = subprocess.run(
        [cli, "validate", "--input-file", str(path), "--input-format", "json",
         "--input-version", "v1_6", "--fail-on-errors"],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        return [f"CycloneDX schema validation failed:\n{result.stdout}{result.stderr}"]
    log("CycloneDX 1.6 schema validation passed")
    return []


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", type=pathlib.Path, default=pathlib.Path("build/sbom/manifest.json"))
    parser.add_argument("--juce-sbom", type=pathlib.Path, help="default: <JUCE source dir>/JUCE.spdx.json")
    parser.add_argument("--compile-commands", type=pathlib.Path,
                        help="default: compile_commands.json next to the manifest's build dir")
    parser.add_argument("--product-info", type=pathlib.Path, default=pathlib.Path("cra/product.json"))
    parser.add_argument("--artefact", action="append", metavar="FORMAT=PATH",
                        help="built artefact for a plugin format, for example VST3=path/to/binary")
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--strict", action="store_true",
                        help="release mode: treat gaps (placeholders, missing hashes, no schema check) as errors")
    args = parser.parse_args()
    # scripts/cra/check.py sets this when it drives the build's `sbom` target.
    if os.environ.get("CRA_SBOM_STRICT") == "1":
        args.strict = True

    if args.compile_commands is None:
        try:
            manifest = load_json(args.manifest, "SBOM manifest (run cmake configure first)")
            args.compile_commands = pathlib.Path(manifest["build"]["binary_dir"]) / "compile_commands.json"
        except SbomError as error:
            log(f"error: {error}")
            return 1

    try:
        sbom, errors, warnings = build_sbom(args)
    except SbomError as error:
        log(f"error: {error}")
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(sbom, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    errors.extend(validate_with_cyclonedx_cli(args.output, args.strict))

    for warning in sorted(set(warnings)):
        log(f"warning: {warning}")
    for error in errors:
        log(f"error: {error}")
    log(f"wrote {args.output} ({len(sbom['components'])} components)")
    if errors:
        log("SBOM has errors; do not ship it")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
