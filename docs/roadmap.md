<!--
SPDX-FileCopyrightText: 2026 Pier Luigi Fiorini
SPDX-License-Identifier: MIT
-->

# CRA Roadmap

These measures are not yet automated by the toolkit. They are ordered by how much compliance
risk they remove.

1. **CI.** Run `check.py` and the product tests (including the ASan preset) on every push. Also
   schedule a weekly vulnerability scan of every supported release's committed SBOMs, so new
   CVEs in old code are found without a rebuild.
2. **Release signing.** macOS: Developer ID signing with Hardened Runtime, and notarisation.
   Windows: Authenticode. Publish SHA-256 checksums of the installers, signed. A stolen
   signing key is a reportable severe incident, so keep keys in an HSM or a CI secret store.
3. **Provenance.** SLSA build provenance or GitHub artifact attestations for release builds.
   Users and authorities can then verify that a binary came from a given commit.
4. **Hashes of installer archives.** Pass the shipped `.pkg`, `.dmg` or `.exe` to
   `generate_sbom.py --artefact` once packaging exists.
5. **Continuous monitoring.** Upload each release's SBOM to Dependency-Track, and get alerts
   when a new CVE matches a shipped component.
6. **Machine-readable advisories.** Publish CSAF 2.0 advisories, with VEX for not-affected
   products. Art. 14(8) asks for a structured, machine-readable format where appropriate.
7. **Update notification.** An opt-in, privacy-preserving check for security updates in the
   plugin or the installer (Annex I Part II(7)).
8. **Secret scanning.** gitleaks in pre-commit and CI.
9. **Website.** `/.well-known/security.txt` pointing to the security contact, the support
   period shown on product pages (Art. 13(19)), and the EU declaration of conformity online.
10. **JUCE cadence.** Review each JUCE release's changelog and SBOM diff for security fixes,
    and update promptly. The SBOM diff between releases shows the vendored-library changes.
11. **Benchmarks.** Measure the CPU cost of the hardening flags on the release build of each
    product, and record the result.
