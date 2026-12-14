#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Pier Luigi Fiorini
# SPDX-License-Identifier: MIT

"""One-shot Cyber Resilience Act (CRA) compliance gate for a JUCE plugin project.

Runs every check, prints a summary and exits non-zero if any check fails:

  reuse         licensing metadata is complete (reuse lint)
  product-info  cra/product.json and SECURITY.md have no placeholders left
  support       the support period ends in the future and lasts at least five years
  pinning       every dependency (and this toolkit) is pinned to a commit SHA; CPM is hash-checked
  sbom          the build's SBOM generates cleanly in strict (release) mode
  vulns         the SBOM has no open high/critical findings, and the scanner passes its control
  sbom-archive  committed sbom/<version>/ files describe the commit their version tag points to
  release       (with --release, on the release tag) archives the SBOM under sbom/<version>/

Build the plugin first (cmake --preset Clang && cmake --build --preset Clang), then run from the
project root:  python3 -I <toolkit>/scripts/check.py [--build-dir build] [--release]
The toolkit is at libs/cra-toolkit once CMake has fetched it. See README.md in the toolkit.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

TOOLKIT_SCRIPTS = pathlib.Path(__file__).resolve().parent
ROOT = pathlib.Path.cwd()  # replaced by --project-root in main()
# Files allowed to call CPMAddPackage() directly: the toolkit bootstrap, which pins it by SHA.
BOOTSTRAP_FILES = {"cmake/cra-toolkit.cmake"}
MIN_SUPPORT_YEARS = 5
# Directories never scanned for dependency declarations.
SKIP_DIRS = {"libs", ".git", "node_modules"}


class Result:
    def __init__(self) -> None:
        self.rows: list[tuple[str, str, str]] = []

    def add(self, name: str, ok: bool | None, detail: str = "") -> None:
        self.rows.append((name, {True: "PASS", False: "FAIL", None: "SKIP"}[ok], detail))

    @property
    def failed(self) -> bool:
        return any(status == "FAIL" for _, status, _ in self.rows)


def run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False, **kwargs)


def check_reuse(result: Result) -> None:
    if not shutil.which("reuse"):
        result.add("reuse", False, "reuse is not installed (pipx install reuse)")
        return
    proc = run(["reuse", "lint"])
    missing = [line[2:] for line in proc.stdout.split("# SUMMARY")[0].splitlines() if line.startswith("* ")]
    result.add("reuse", proc.returncode == 0, "" if proc.returncode == 0 else
               "no licensing info: " + ", ".join(missing) if missing else proc.stdout[-1000:])


def check_product_info(result: Result) -> dict:
    info = json.loads((ROOT / "cra/product.json").read_text(encoding="utf-8"))
    problems = []

    def walk(value, path):
        if isinstance(value, dict):
            for key, child in value.items():
                walk(child, f"{path}.{key}" if path else key)
        elif isinstance(value, str) and value.startswith("TODO"):
            problems.append(f"cra/product.json {path} = {value}")

    walk(info, "")
    security = ROOT / "SECURITY.md"
    if not security.is_file():
        problems.append("SECURITY.md is missing")
    elif "TODO" in security.read_text(encoding="utf-8"):
        problems.append("SECURITY.md still contains TODO placeholders")
    if info.get("kind", "plugin") not in ("plugin", "library"):
        problems.append('cra/product.json kind must be "plugin" or "library"')
    if info.get("kind", "plugin") != "library" and info.get("licences", {}).get("JUCE") not in ("LicenseRef-JUCE-Commercial", "AGPL-3.0-only"):
        problems.append("cra/product.json licences.JUCE must record the JUCE licence actually used")
    result.add("product-info", not problems, "; ".join(problems))
    return info


def check_support(result: Result, info: dict) -> None:
    value = info.get("support_period_end", "")
    try:
        end = dt.date.fromisoformat(value)
    except ValueError:
        result.add("support", False, f"support_period_end is not a YYYY-MM-DD date: {value!r}")
        return
    today = dt.datetime.now(dt.UTC).date()
    if end <= today:
        result.add("support", False, f"support period ended on {end}: security updates are overdue")
        return
    minimum = dt.date(today.year + MIN_SUPPORT_YEARS, today.month, min(today.day, 28))
    if end < minimum and not info.get("support_period_justification"):
        result.add("support", False,
                   f"support period ends {end}, under {MIN_SUPPORT_YEARS} years from today; "
                   "CRA Art. 13(8) requires a documented reason in support_period_justification")
        return
    result.add("support", True, f"security updates until {end}")


def check_pinning(result: Result) -> None:
    problems = []
    forbidden = re.compile(r"^\s*(CPMAddPackage|FetchContent_Declare|ExternalProject_Add)\s*\(", re.M | re.I)
    for path in sorted(ROOT.rglob("*")):
        relative = path.relative_to(ROOT)
        if not path.is_file() or (path.name != "CMakeLists.txt" and path.suffix != ".cmake"):
            continue
        if relative.parts[0] in SKIP_DIRS or (ROOT / relative.parts[0] / "CMakeCache.txt").exists():
            continue
        if relative.as_posix() in BOOTSTRAP_FILES:
            continue
        for match in forbidden.finditer(path.read_text(encoding="utf-8")):
            problems.append(f"{relative}: {match.group(1)}() bypasses cra_add_package() (no SHA pin, not in SBOM)")
    cpm_file = ROOT / "cmake/cpm.cmake"
    if cpm_file.is_file() and "EXPECTED_HASH" not in cpm_file.read_text(encoding="utf-8"):
        problems.append("cmake/cpm.cmake downloads CPM without EXPECTED_HASH")
    for bootstrap in sorted(BOOTSTRAP_FILES):
        path = ROOT / bootstrap
        if not path.is_file():
            problems.append(f"{bootstrap} is missing (it fetches and pins the CRA toolkit)")
        elif not re.search(r"set\(CRA_TOOLKIT_GIT_SHA\s+[0-9a-f]{40}\)", path.read_text(encoding="utf-8")):
            problems.append(f"{bootstrap}: CRA_TOOLKIT_GIT_SHA is not a 40-hex commit SHA")
    # cra_add_package() rejects non-SHA tags at configure time; double-check the source.
    for path in [ROOT / "CMakeLists.txt", *sorted((ROOT / "cmake").glob("*.cmake"))]:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for block in re.findall(r"^\s*cra_add_package\((.*?)\n\)", text, re.S | re.M):
            tag = re.search(r"GIT_TAG\s+(\S+)", block)
            if not tag or not re.fullmatch(r"[0-9a-f]{40}", tag.group(1)):
                problems.append(f"{path.relative_to(ROOT)}: GIT_TAG is not a commit SHA in {block.split()[:4]}")
    result.add("pinning", not problems, "; ".join(problems))


def check_sbom(result: Result, build_dir: pathlib.Path) -> pathlib.Path | None:
    manifest_path = build_dir / "sbom/manifest.json"
    if not manifest_path.is_file():
        result.add("sbom", False, f"{manifest_path} missing: configure and build first")
        return None
    env = dict(os.environ, CRA_SBOM_STRICT="1")
    proc = run(["cmake", "--build", str(build_dir), "--target", "sbom"], env=env)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    product, platform = manifest["product"], manifest["build"]["platform"]
    output = build_dir / "sbom" / f"{product['name']}-{product['version']}-{platform}.cdx.json".lower()
    errors = [line for line in (proc.stdout + proc.stderr).splitlines() if "error:" in line]
    result.add("sbom", proc.returncode == 0, "; ".join(errors)[-2000:] if proc.returncode else str(output))
    return output if output.is_file() else None


def check_vulns(result: Result, sbom: pathlib.Path | None) -> None:
    if sbom is None:
        result.add("vulns", None, "no SBOM to scan")
        return
    proc = run([sys.executable, "-I", str(TOOLKIT_SCRIPTS / "scan_vulns.py"), str(sbom),
                "--vex", str(ROOT / "cra/vex.cdx.json")])
    lines = [line for line in proc.stderr.splitlines() if line.strip()]
    result.add("vulns", proc.returncode == 0, " | ".join(lines[-6:]))


def check_release(result: Result, sbom: pathlib.Path | None, build_dir: pathlib.Path) -> None:
    """Run on the release tag. Archives the SBOM under sbom/<version>/ for a follow-up commit."""
    if sbom is None:
        result.add("release", False, "no SBOM was generated")
        return
    manifest = json.loads((build_dir / "sbom/manifest.json").read_text(encoding="utf-8"))
    version = manifest["product"]["version"]
    problems = []
    if version == "0.0.0":
        problems.append("project version is still 0.0.0")
    if f"v{version}" not in run(["git", "tag", "--points-at", "HEAD"]).stdout.split():
        problems.append(f"HEAD is not tagged v{version}")
    if run(["git", "status", "--porcelain", "--untracked-files=no"]).stdout.strip():
        problems.append("working tree has uncommitted changes")
    archived = ROOT / "sbom" / version / sbom.name
    if not problems:
        if archived.is_file() and archived.read_bytes() != sbom.read_bytes():
            problems.append(f"{archived.relative_to(ROOT)} exists and differs from the fresh SBOM")
        else:
            archived.parent.mkdir(parents=True, exist_ok=True)
            archived.write_bytes(sbom.read_bytes())
    result.add("release", not problems, "; ".join(problems) if problems else
               f"archived {archived.relative_to(ROOT)}: commit it after the tag, attach it to the release")


def check_archive(result: Result) -> None:
    """Every committed release SBOM must describe the commit its version tag points to."""
    problems = []
    files = sorted((ROOT / "sbom").glob("*/*.cdx.json"))
    for path in files:
        version = path.parent.name
        sbom = json.loads(path.read_text(encoding="utf-8"))
        properties = {p["name"]: p["value"] for p in sbom["metadata"]["component"].get("properties", [])}
        tag = run(["git", "rev-parse", "--verify", "--quiet", f"v{version}^{{commit}}"]).stdout.strip()
        if sbom["metadata"]["component"].get("version") != version:
            problems.append(f"{path.relative_to(ROOT)}: describes version {sbom['metadata']['component'].get('version')}")
        if not tag:
            problems.append(f"{path.relative_to(ROOT)}: tag v{version} does not exist")
        elif properties.get("cra:sourceCommit") != tag:
            problems.append(f"{path.relative_to(ROOT)}: built from {properties.get('cra:sourceCommit')}, tag is {tag}")
        if properties.get("cra:sourceDirty") != "false":
            problems.append(f"{path.relative_to(ROOT)}: built from a dirty tree")
    result.add("sbom-archive", not problems, "; ".join(problems) if problems else f"{len(files)} release SBOM(s)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--project-root", type=pathlib.Path, default=pathlib.Path.cwd())
    parser.add_argument("--build-dir", type=pathlib.Path, help="default: <project-root>/build")
    parser.add_argument("--release", action="store_true", help="also run the release checks")
    parser.add_argument("--skip-scan", action="store_true", help="skip the vulnerability scan (offline use)")
    args = parser.parse_args()
    global ROOT
    ROOT = args.project_root.resolve()
    if not (ROOT / "cra/product.json").is_file():
        print(f"error: {ROOT} has no cra/product.json; run from the project root or pass --project-root",
              file=sys.stderr)
        return 2
    build_dir = (args.build_dir or ROOT / "build")
    build_dir = build_dir if build_dir.is_absolute() else (pathlib.Path.cwd() / build_dir)

    result = Result()
    check_reuse(result)
    info = check_product_info(result)
    check_support(result, info)
    check_pinning(result)
    check_archive(result)
    sbom = check_sbom(result, build_dir.resolve())
    if args.skip_scan:
        result.add("vulns", None, "skipped (--skip-scan)")
    else:
        check_vulns(result, sbom)
    if args.release:
        check_release(result, sbom, build_dir.resolve())

    width = max(len(name) for name, _, _ in result.rows)
    for name, status, detail in result.rows:
        print(f"{status}  {name:<{width}}  {detail}")
    print("\nCRA check FAILED" if result.failed else "\nCRA check passed")
    return 1 if result.failed else 0


if __name__ == "__main__":
    sys.exit(main())
