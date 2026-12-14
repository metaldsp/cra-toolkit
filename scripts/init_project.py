#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Pier Luigi Fiorini
# SPDX-License-Identifier: MIT

"""Set up CRA compliance files in a JUCE plugin project from the toolkit templates.

Copies templates/ into the project (the SECURITY.md and docs/cra texts are written for plugins;
review them for a library), filling in the product, company, copyright and licences, and pins
the toolkit to its current commit in cmake/cra-toolkit.cmake. Existing files are never
overwritten: re-run it safely to add templates introduced by newer toolkit versions.

  python3 -I /path/to/cra-toolkit/scripts/init_project.py \\
      --project-root . --product MyPlugin --company MetalDSP --copyright "2026 Jane Doe"

Then wire the CMake functions into the project; see "Adopting the toolkit" in README.md.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys

TOOLKIT_DIR = pathlib.Path(__file__).resolve().parents[1]
TEMPLATES = TOOLKIT_DIR / "templates"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--project-root", type=pathlib.Path, default=pathlib.Path.cwd())
    parser.add_argument("--product", required=True, help="product name, for example MyPlugin")
    parser.add_argument("--company", required=True, help="manufacturer name, for example MetalDSP")
    parser.add_argument("--copyright", required=True, help='SPDX copyright text, for example "2026 Jane Doe"')
    parser.add_argument("--license", default="LicenseRef-Proprietary",
                        help="SPDX licence of the generated docs and SECURITY.md (default: %(default)s)")
    parser.add_argument("--build-license", default="CC0-1.0",
                        help="SPDX licence of the generated CMake file (default: %(default)s)")
    parser.add_argument("--kind", choices=["plugin", "library"], default="plugin",
                        help="product kind: a library (delivered as source) has no JUCE licence entry")
    parser.add_argument("--toolkit-sha", help="commit to pin (default: the toolkit's current HEAD)")
    args = parser.parse_args()

    sha = args.toolkit_sha or subprocess.run(
        ["git", "-C", str(TOOLKIT_DIR), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    values = {
        "{{PRODUCT}}": args.product,
        "{{COMPANY}}": args.company,
        "{{COPYRIGHT}}": args.copyright,
        "{{TOOLKIT_SHA}}": sha,
        "{{LICENSE}}": args.license,
        "{{BUILD_LICENSE}}": args.build_license,
    }

    root = args.project_root.resolve()
    for template in sorted(p for p in TEMPLATES.rglob("*") if p.is_file()):
        target = root / template.relative_to(TEMPLATES)
        if target.exists():
            print(f"kept     {target.relative_to(root)} (already exists)")
            continue
        text = template.read_text(encoding="utf-8")
        for key, value in values.items():
            text = text.replace(key, value)
        if args.kind == "library" and template.name == "product.json":
            info = json.loads(text)
            info["kind"] = "library"
            info["licences"].pop("JUCE", None)
            text = json.dumps(info, indent=4) + "\n"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        print(f"created  {target.relative_to(root)}")

    print("\nNext: fill in the TODO placeholders (check.py fails until they are gone), cover "
          "cra/*.json and sbom/**/*.cdx.json in REUSE.toml, and wire CMake as README.md describes.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
