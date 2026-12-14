<!--
SPDX-FileCopyrightText: 2026 Pier Luigi Fiorini
SPDX-License-Identifier: MIT
-->

# MetalDSP CRA Toolkit

Shared tooling that keeps MetalDSP's JUCE plugins and the libraries they use compliant with the EU Cyber Resilience Act
(CRA, Regulation (EU) 2024/2847) from their first release:

- **SBOM**: CycloneDX 1.6 SBOMs that meet BSI TR-03183-2, built from the plugin's real build
  configuration and JUCE's own SPDX SBOM (`scripts/generate_sbom.py`, `cmake/CraSbom.cmake`)
- **Dependency pinning**: `cra_add_package()` accepts only full commit SHAs and records each
  package for the SBOM
- **Vulnerability scan** with a negative control, so a clean result means something
  (`scripts/scan_vulns.py`)
- **Compliance gate**: one command, non-zero exit on any gap (`scripts/check.py`)
- **Hardening**: exploit-mitigation compiler and linker flags (`cmake/CraHardening.cmake`)
- **Templates** for each product's records: `SECURITY.md`, `cra/product.json`, reporting
  runbook, vulnerability handling, risk assessment, technical-documentation checklist

Product-specific records (contact, support period, risk assessment, SBOM archive) live in each
product's repository, not here.

## Adopting the Toolkit

Requirements: CMake 3.22+, CPM (`cmake/cpm.cmake` with `EXPECTED_HASH`), Python 3.11+, git.
Optional: `grype` (needed for the scan), `osv-scanner`, `cyclonedx` CLI (schema validation,
required in release mode), `reuse`.

1. Create the product's files from the templates:

   ```sh
   python3 -I /path/to/cra-toolkit/scripts/init_project.py \
       --project-root . --product MyPlugin --company MetalDSP --copyright "2026 Jane Doe"
   ```

   This writes `cmake/cra-toolkit.cmake` (fetches this repo, pinned to the current commit),
   `SECURITY.md`, `cra/product.json`, `cra/vex.cdx.json` and `docs/cra/*.md`. It never
   overwrites existing files.

2. Wire it into the top-level `CMakeLists.txt`:

   ```cmake
   include(cmake/cpm.cmake)
   include(cmake/cra-toolkit.cmake)   # provides the cra_* functions

   cra_add_package(
       SBOM_SCOPE required             # shipped; use `excluded` for test/build-only packages
       NAME JUCE
       GITHUB_REPOSITORY juce-framework/JUCE
       GIT_TAG 3fb5cbc0340758596dac39f7c8de47d562b4896e   # 9.0.4
       VERSION 9.0.4
       SOURCE_DIR ${LIB_DIR}/juce
   )
   # ... add_subdirectory(source) etc.

   cra_write_sbom_manifest(
       TARGET ${PROJECT_NAME}          # the juce_add_plugin() target
       PRODUCT_NAME "${PRODUCT_NAME}"
       COMPANY_NAME "${COMPANY_NAME}"
       BUNDLE_ID "${BUNDLE_ID}"
       FORMATS ${FORMATS}
   )
   ```

   and, after `juce_add_plugin()`, `cra_enable_hardening(${PROJECT_NAME})`.

   Shipped packages other than JUCE also need `LICENSE <SPDX expression>`. JUCE licences come
   from JUCE's SBOM; the licence you actually use JUCE under goes in `cra/product.json`.

3. Cover `cra/*.json` and `sbom/**/*.cdx.json` in `REUSE.toml`, fill in the `TODO`
   placeholders, and run the gate:

   ```sh
   cmake --preset Clang && cmake --build --preset Clang
   python3 -I libs/cra-toolkit/scripts/check.py            # day to day, CI
   python3 -I libs/cra-toolkit/scripts/check.py --release  # on the release tag
   ```

### Plugins and Libraries

The toolkit supports two kinds of product, set by `"kind"` in `cra/product.json`:

| | Plugin (default) | Library |
| --- | --- | --- |
| What it is | a JUCE plugin, built into binaries | a library delivered as source, used by products |
| Init | `init_project.py ...` | `init_project.py ... --kind library` |
| SBOM function | `cra_write_sbom_manifest()` | `cra_write_library_sbom_manifest()` |
| SBOM content | the plugin formats with SHA-512 hashes, JUCE's module graph and vendored code, shipped packages | the library with the SHA-512 of its `git archive`, shipped packages, `cra:requires` |
| Hardening | `cra_enable_hardening(<plugin target>)` | on its own test executables; the product hardens its binary |
| Templates | `templates/common` + `templates/plugin` | `templates/common` + `templates/library` |

The `sbom` target and `check.py` work the same for both. A library keeps its toolkit setup
behind `if(NOT COMMAND cra_add_package)` so a plugin that adds it as a dependency supplies the
functions, and the library's own `cra_add_package()` calls then register in the plugin's SBOM. See
"Libraries" in [docs/sbom.md](docs/sbom.md).

## What `check.py` Verifies

| Check | Fails when |
| ----- | ---------- |
| `reuse` | a file lacks SPDX licensing information |
| `product-info` | `cra/product.json` or `SECURITY.md` still has `TODO` placeholders |
| `support` | the support period is over, or under 5 years without a reason (Art. 13(8)) |
| `pinning` | a dependency bypasses `cra_add_package()`, a tag is not a SHA, CPM is not hash-checked |
| `sbom-archive` | a committed `sbom/<version>/` SBOM does not match the commit of tag `v<version>` |
| `sbom` | strict SBOM generation reports a gap (drift, module mismatch, missing hash, schema) |
| `vulns` | an open high/critical finding, or the scanner misses the negative control |
| `release` | (`--release`) not on a clean `v<version>` tag; otherwise archives the SBOM |

See [docs/sbom.md](docs/sbom.md) for how the SBOM is built, and
[docs/roadmap.md](docs/roadmap.md) for further CRA measures.

## Updating a Product to a Newer Toolkit

Set `CRA_TOOLKIT_GIT_SHA` in the product's `cmake/cra-toolkit.cmake` to the new commit and
re-run the configure step. Re-run `init_project.py` to pick up any new templates.

## Developing the Toolkit

Work in a product against your local checkout, without committing first:

```sh
cmake --preset Clang -DCPM_cra_toolkit_SOURCE=/path/to/cra-toolkit
```

The SBOM records that the toolkit is not at its pinned commit, and release mode refuses it.

Run the tests before every commit:

```sh
python3 -I -m unittest discover -s tests
reuse lint
```

Bump `VERSION` and add a `CHANGELOG.md` entry for changes that products should notice.

## License

MIT; see [LICENSE](LICENSE). Files that `init_project.py` generates in a product take the
product's licence (`--license`, `--build-license`).
