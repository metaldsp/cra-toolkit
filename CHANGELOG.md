<!--
SPDX-FileCopyrightText: 2026 Pier Luigi Fiorini
SPDX-License-Identifier: MIT
-->

# Changelog

## 0.1.0

First version, licensed under MIT:

- `cra_add_package()`: SHA-pinned CPM dependencies, recorded for the SBOM
- `cra_write_sbom_manifest()` and `generate_sbom.py`: CycloneDX 1.6 SBOM per platform, based
  on JUCE's SPDX SBOM, checked against the compile database, deterministic; drops FLAC,
  libvorbis, Opus/opusfile/libopusenc and libogg when the build turns off `JUCE_USE_FLAC`,
  `JUCE_USE_OGGVORBIS` or `JUCE_USE_OPUS` (JUCE enables them by default)
- `scan_vulns.py`: grype/osv-scanner scan with a negative control and VEX support
- `check.py`: one-shot CRA compliance gate
- `cra_enable_hardening()`: exploit-mitigation compiler and linker flags
- `init_project.py` and templates for the per-product records; `--license` and
  `--build-license` set the SPDX licence of generated files
