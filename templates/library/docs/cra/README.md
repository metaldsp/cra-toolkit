<!--
SPDX-FileCopyrightText: {{COPYRIGHT}}
SPDX-License-Identifier: {{LICENSE}}
-->

# {{PRODUCT}}: Cyber Resilience Act Compliance

{{PRODUCT}} is a product with digital elements under the EU Cyber Resilience Act (Regulation (EU)
2024/2847). This folder holds its compliance records. The tooling (SBOM generator,
vulnerability scan, compliance check, hardening flags) comes from the shared {{COMPANY}} CRA
toolkit, which CMake fetches into `build/_deps/cra_toolkit-src`. {{PRODUCT}} is a library delivered
as source (`"kind": "library"` in `cra/product.json`), so the SBOM is the library's own: {{PRODUCT}}, with
its SHA-512 over `git archive`, plus its shipped dependencies. Products that use {{PRODUCT}} add it with
`cra_add_package()` and get those dependencies in their SBOM too; see "Use by products" below.

## Timeline

- **11 September 2026**: reporting obligations (Art. 14) apply, for every version on the
  market. See [reporting-runbook.md](reporting-runbook.md).
- **11 December 2027**: all other obligations apply.

Source: Art. 71. Check against the Official Journal text.

## Day-to-Day

```sh
cmake -S . -B build -G Ninja && cmake --build build
python3 -I build/_deps/cra_toolkit-src/scripts/check.py --build-dir build           # every change; CI
python3 -I build/_deps/cra_toolkit-src/scripts/check.py --build-dir build --release # on the release tag
```

- Add dependencies only with `cra_add_package()`, pinned to a commit SHA.
- Keep `cra/product.json` (contact, support period, licences) current.
- Record vulnerability analyses in `cra/vex.cdx.json`.
- Commit each release's SBOM under `sbom/<version>/`.

## Use by Products

Products (for example plugins) use {{PRODUCT}} as a dependency:

- They add it with `cra_add_package()`, pinned to a commit SHA, with `SBOM_SCOPE required` and
  `LICENSE LicenseRef-Proprietary`. The {{PRODUCT}} release SBOM in `sbom/<version>/` identifies the
  commit and its `git archive` hash.
- {{PRODUCT}}'s own `cra_add_package()` calls run inside the product's build, so its dependencies land
  in the product's SBOM with its pin and licence. {{PRODUCT}}'s tests and SBOM target are off then.
- The product, not {{PRODUCT}}, applies hardening flags to the binary that contains {{PRODUCT}}'s code,
  lists the JUCE modules it links, and keeps its own SBOM, scan and records.
- {{PRODUCT}} tells those manufacturers about security fixes (Art. 13(6)); see
  [vulnerability-handling.md](vulnerability-handling.md).

## Records

| Document | Purpose |
| -------- | ------- |
| [`SECURITY.md`](../../SECURITY.md) | Coordinated vulnerability disclosure policy, single point of contact |
| [`reporting-runbook.md`](reporting-runbook.md) | Art. 14 reporting of exploited vulnerabilities and severe incidents |
| [`vulnerability-handling.md`](vulnerability-handling.md) | Annex I Part II process |
| [`risk-assessment.md`](risk-assessment.md) | Cybersecurity risk assessment |
| [`technical-documentation.md`](technical-documentation.md) | Annex VII / II / V checklist |
| `cra/product.json` | Manufacturer, contact, support period, effective licences |
| `cra/vex.cdx.json` | Vulnerability exploitability statements |
| `sbom/<version>/` | SBOM of each release |
