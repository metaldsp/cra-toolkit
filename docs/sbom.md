<!--
SPDX-FileCopyrightText: 2026 Pier Luigi Fiorini
SPDX-License-Identifier: MIT
-->

# How the SBOM Is Built

CRA Annex I Part II(1) requires an SBOM in a commonly used, machine-readable format, covering
at least the top-level dependencies. The toolkit produces **CycloneDX 1.6 JSON**, the minimum
version BSI TR-03183-2 v2.1.0 accepts. It covers the whole JUCE module graph and the third-party
code vendored inside JUCE, not only the top level.

## Inputs

1. **`build/sbom/manifest.json`**, written by `cra_write_sbom_manifest()` at configure time.
   It records:
   - the product: name, version, bundle ID, the formats requested and the formats this build
     produces
   - the platform
   - the JUCE modules the plugin links
   - the `JUCE_*` compile definitions
   - every `cra_add_package()` package
   - the CPM version and hash, and the toolkit commit
2. **`libs/juce/JUCE.spdx.json`**, JUCE's own SPDX 2.3 SBOM. It gives the module `DEPENDS_ON`
   graph and each module's vendored libraries (`CONTAINS`), with versions, licences, purls and
   CPEs.
3. **`compile_commands.json`**: the JUCE module sources actually compiled.
4. **`cra/product.json`**: manufacturer, security contact, support period, and the licences
   actually used (for example JUCE commercial rather than AGPL).
5. **Artefacts**: one per built format, hashed with SHA-512.

## Rules

- **Pins are verified.** Each shipped package's checkout must be at its pinned SHA. JUCE's SBOM
  must describe the declared JUCE version. Otherwise generation fails.
- **Modules.** The transitive `DEPENDS_ON` closure of the linked modules must equal the set
  compiled according to `compile_commands.json`. A difference in either direction is an error.
  Xcode and Visual Studio builds write no compile database: that is a warning, or an error in
  strict mode.
- **Vendored code** of those modules is included unless a rule driven by the configuration
  excludes it. Each exclusion is printed and recorded in `metadata.properties`:

  | Component | Included when |
  | --------- | ------------- |
  | AAX SDK | `AAX` in FORMATS |
  | LV2, lilv, serd, sord, sratom | `LV2` in FORMATS or `JUCE_PLUGINHOST_LV2` |
  | VST3 SDK, pslextensions | `VST3` in FORMATS or `JUCE_PLUGINHOST_VST3` |
  | AudioUnitSDK | Apple platform with `AU` or `AUv3` |
  | ASIO SDK | Windows with `JUCE_ASIO` |
  | Oboe | Android with `JUCE_USE_ANDROID_OBOE` |
  | FLAC | unless `JUCE_USE_FLAC=0` |
  | libvorbis | unless `JUCE_USE_OGGVORBIS=0` |
  | Opus, opusfile, libopusenc | unless `JUCE_USE_OPUS=0` |
  | libogg | unless both `JUCE_USE_OGGVORBIS=0` and `JUCE_USE_OPUS=0` |
  | @juce-framework/webview | unless `JUCE_WEB_BROWSER=0` |
  | `DEV_DEPENDENCY_OF` packages | never |

  When in doubt, a component stays in: an extra component costs a false positive, a missing
  one is a compliance gap.
- **Licences.** `licenses` holds the declared licence (acknowledgement `declared`).
  `bsi:component:effectiveLicence` holds the licence actually used, as BSI's CycloneDX taxonomy
  defines it.
- **Artefacts.** Each built format is an `application` component with a SHA-512 hash and
  `bsi:component:filename`. For bundles, the filename is the bundle name, and
  `cra:hashedFile` names the executable inside it that was hashed.
- **Determinism.** The timestamp comes from `SOURCE_DATE_EPOCH`, or else from the commit time.
  The serial number is a UUIDv5 of product, version, platform, commit and dirty flag.
  Components are sorted. The same inputs give the same bytes, so release SBOMs can be
  regenerated and compared.

## One SBOM per Platform

macOS and Windows builds compile different code (AU and AUv3 exist only on Apple platforms,
ASIO only on Windows), so each release has one SBOM per platform build:
`sbom/<version>/<product>-<version>-<platform>.cdx.json`. AUv3 is built only by the Xcode
generator. A Ninja build reports AUv3 as not built rather than inventing it.

## Libraries

A library delivered as source (a header-only core, a JUCE module folder) is not a plugin: it has no
JUCE SBOM, no plugin formats and no binary to hash. Set `"kind": "library"` in `cra/product.json` (`init_project.py --kind library` does), which drops the
JUCE licence requirement and uses the library document templates. Call `cra_write_library_sbom_manifest()`
instead of `cra_write_sbom_manifest()`. The manifest then has `product.kind = "library"`, and
`generate_sbom.py` writes:

- the library as the product component, with the SHA-512 of `git archive --format=tar <commit>`
  (reproducible: it comes from the commit) and the commit in `cra:sourceCommit`
- every shipped `cra_add_package()` dependency as a component, each needing a `LICENSE`
- `cra:requires` properties for what the library needs from its consumer and does not ship, such
  as JUCE modules

**As a dependency of a plugin.** When a plugin adds a library with `cra_add_package()`, the plugin's
SBOM lists the library as a package. If the library adds its own dependencies with
`cra_add_package()` when it is not the top-level project, those register in the plugin's SBOM too,
so the plugin's SBOM stays complete. A library therefore guards its toolkit setup with
`if(NOT COMMAND cra_add_package)` and its tests with `PROJECT_IS_TOP_LEVEL`. Plugin mode records
the library as a single package with no `cra:requires`, and does not read the library's own SBOM.

**Hardening.** `cra_enable_hardening()` also takes executables (flags stay private) and INTERFACE
libraries (flags go to consumers). A header-only library should not impose flags on consumers:
apply them to its own test executables, and the consuming plugin applies them to the code it
builds.

## Known Gaps

- **Library hashes** cover a `git archive` of the commit, not a release tarball or any installer.
- **Hashes** cover the plugin executables, not installer archives. Pass the shipped archives
  once release packaging exists.
- **Vendored libraries** are compiled into the plugin, not shipped as separate files. They have
  no file hash and are marked `non-executable` and `unstructured`. This reading of TR-03183-2
  needs review.
- **Upstream gaps.** Where JUCE's SBOM has no version (for example `pslextensions`), the
  generator reports the gap rather than inventing a version.
- **Vulnerability matching.** JUCE and its modules have derived `pkg:github` purls and no CPEs,
  so scanners rarely match them. Watch JUCE's own advisories as well. The scan's negative
  control proves matching works for the vendored libraries that carry CPEs.
