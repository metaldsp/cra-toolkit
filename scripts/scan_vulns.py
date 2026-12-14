#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Pier Luigi Fiorini
# SPDX-License-Identifier: MIT

"""Scan a CycloneDX SBOM for known vulnerabilities, with a negative control.

A clean scan only means something if the scanner can match our components at all. JUCE's
vendored libraries are C/C++ code identified by pkg:github purls and CPEs, which some scanners
match poorly. So before trusting a clean result, this script scans a copy of the SBOM in which
zlib is set to 1.2.11 (CVE-2018-25032), or added when the SBOM has no zlib. If the scanner reports nothing for that copy, the scan
is inconclusive and the script fails.

Findings with severity at or above --fail-on fail the run unless cra/vex.cdx.json records an
analysis for them (state not_affected, false_positive or resolved, with a justification).

Scanners: grype (required), osv-scanner (also run when installed).
Standard library only. Run with `python3 -I`. See docs/sbom.md in the CRA toolkit.
"""

from __future__ import annotations

import argparse
import copy
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

SEVERITIES = ["unknown", "negligible", "low", "medium", "high", "critical"]
CONTROL_LIBRARY = "zlib"
CONTROL_VERSION = "1.2.11"
CONTROL_CVE = "CVE-2018-25032"
VEX_CLEARED_STATES = {"not_affected", "false_positive", "resolved", "resolved_with_pedigree"}


def log(message: str) -> None:
    print(f"[scan] {message}", file=sys.stderr)


def run_grype(sbom: pathlib.Path) -> list[dict]:
    result = subprocess.run(
        ["grype", f"sbom:{sbom}", "--output", "json", "--quiet"],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"grype failed: {result.stderr.strip()}")
    findings = []
    for match in json.loads(result.stdout).get("matches", []):
        vulnerability = match["vulnerability"]
        artifact = match["artifact"]
        ids = {vulnerability["id"]} | {r["id"] for r in match.get("relatedVulnerabilities", [])}
        findings.append({
            "scanner": "grype",
            "id": vulnerability["id"],
            "aliases": sorted(ids),
            "severity": vulnerability.get("severity", "unknown").lower(),
            "component": artifact["name"],
            "version": artifact.get("version", ""),
            "fix": ", ".join(vulnerability.get("fix", {}).get("versions", [])),
        })
    return findings


def run_osv(sbom: pathlib.Path) -> list[dict]:
    # osv-scanner v2 syntax; v1 used `osv-scanner --sbom`.
    result = subprocess.run(
        ["osv-scanner", "scan", "source", "--format", "json", "-L", str(sbom)],
        capture_output=True, text=True, check=False,
    )
    # Exit code 1 means "vulnerabilities found"; anything above is an error.
    if result.returncode > 1:
        raise RuntimeError(f"osv-scanner failed: {result.stderr.strip()}")
    findings = []
    for entry in json.loads(result.stdout or "{}").get("results", []):
        for package in entry.get("packages", []):
            info = package["package"]
            groups = {g["ids"][0]: g for g in package.get("groups", []) if g.get("ids")}
            for vulnerability in package.get("vulnerabilities", []):
                severity = "unknown"
                group = groups.get(vulnerability["id"])
                if group and group.get("max_severity"):
                    score = float(group["max_severity"])
                    severity = ("critical" if score >= 9 else "high" if score >= 7
                                else "medium" if score >= 4 else "low")
                findings.append({
                    "scanner": "osv-scanner",
                    "id": vulnerability["id"],
                    "aliases": sorted({vulnerability["id"], *vulnerability.get("aliases", [])}),
                    "severity": severity,
                    "component": info.get("name", ""),
                    "version": info.get("version", ""),
                    "fix": "",
                })
    return findings


def scanners() -> list:
    available = []
    if shutil.which("grype"):
        available.append(run_grype)
    if shutil.which("osv-scanner"):
        available.append(run_osv)
    return available


def make_control(sbom: dict) -> dict:
    control = copy.deepcopy(sbom)
    for component in control["components"]:
        if component["name"] == CONTROL_LIBRARY:
            old = component["version"]
            component["version"] = CONTROL_VERSION
            for key in ("purl", "cpe"):
                if key in component:
                    component[key] = component[key].replace(old, CONTROL_VERSION)
            return control
    # No zlib in this SBOM (for example a library with a single dependency): the control adds
    # one, which still proves the scanner can match C/C++ components of this kind.
    control["components"].append({
        "type": "library", "bom-ref": "control:zlib", "name": CONTROL_LIBRARY,
        "version": CONTROL_VERSION, "purl": f"pkg:github/madler/zlib@{CONTROL_VERSION}",
        "cpe": f"cpe:2.3:a:zlib:zlib:{CONTROL_VERSION}:*:*:*:*:*:*:*",
    })
    return control


def load_vex(path: pathlib.Path) -> dict[str, dict]:
    if not path.is_file():
        return {}
    vex = json.loads(path.read_text(encoding="utf-8"))
    cleared = {}
    for vulnerability in vex.get("vulnerabilities", []):
        analysis = vulnerability.get("analysis", {})
        if analysis.get("state") in VEX_CLEARED_STATES and analysis.get("detail"):
            cleared[vulnerability["id"]] = analysis
    return cleared


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("sbom", type=pathlib.Path)
    parser.add_argument("--vex", type=pathlib.Path, default=pathlib.Path("cra/vex.cdx.json"))
    parser.add_argument("--fail-on", choices=SEVERITIES, default="high")
    parser.add_argument("--report", type=pathlib.Path, help="write all findings as JSON here")
    args = parser.parse_args()

    available = scanners()
    if not available:
        log("error: no scanner installed. Install grype (brew install grype), optionally osv-scanner.")
        return 2

    sbom = json.loads(args.sbom.read_text(encoding="utf-8"))
    status = 0
    all_findings: list[dict] = []
    with tempfile.TemporaryDirectory() as tmp:
        control_path = pathlib.Path(tmp) / "control.cdx.json"
        control_path.write_text(json.dumps(make_control(sbom)), encoding="utf-8")
        for scan in available:
            name = scan.__name__.removeprefix("run_")
            control = scan(control_path)
            hit = [f for f in control if f["component"] == CONTROL_LIBRARY]
            if not hit:
                log(f"error: {name} found nothing in the negative control ({CONTROL_LIBRARY} "
                    f"{CONTROL_VERSION}, {CONTROL_CVE}): its results for this SBOM are inconclusive")
                status = 1
                continue
            known = any(CONTROL_CVE in f["aliases"] for f in hit)
            log(f"{name}: negative control OK ({len(hit)} findings for {CONTROL_LIBRARY} {CONTROL_VERSION}"
                f"{', including ' + CONTROL_CVE if known else ''})")
            all_findings.extend(scan(args.sbom))

    cleared = load_vex(args.vex)
    threshold = SEVERITIES.index(args.fail_on)
    unique = {(f["id"], f["component"], f["version"]): f for f in all_findings}
    for finding in sorted(unique.values(), key=lambda f: (-SEVERITIES.index(f["severity"]), f["id"])):
        vex = next((cleared[a] for a in finding["aliases"] if a in cleared), None)
        verdict = f"VEX {vex['state']}" if vex else "open"
        log(f"{finding['severity'].upper():9} {finding['id']:20} {finding['component']} "
            f"{finding['version']} [{verdict}] {('fix: ' + finding['fix']) if finding['fix'] else ''}")
        if not vex and SEVERITIES.index(finding["severity"]) >= threshold:
            status = max(status, 1)
    if not unique:
        log("no known vulnerabilities (negative control passed, so this result is meaningful)"
            if status == 0 else "no findings, but see the errors above")
    if args.report:
        args.report.write_text(json.dumps(sorted(unique.values(), key=lambda f: f["id"]), indent=2) + "\n",
                               encoding="utf-8")
    if status:
        log(f"FAILED: open findings at or above '{args.fail_on}', or an inconclusive scanner")
    return status


if __name__ == "__main__":
    sys.exit(main())
