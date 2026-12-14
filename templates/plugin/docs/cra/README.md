<!--
SPDX-FileCopyrightText: {{COPYRIGHT}}
SPDX-License-Identifier: {{LICENSE}}
-->

# {{PRODUCT}}: Cyber Resilience Act Compliance

{{PRODUCT}} is a product with digital elements under the EU Cyber Resilience Act (Regulation (EU)
2024/2847). This folder holds its compliance records. The tooling (SBOM generator,
vulnerability scan, compliance check, hardening flags) comes from the shared MetalDSP CRA
toolkit, which CMake fetches into `libs/cra-toolkit`.

## Timeline

- **11 September 2026**: reporting obligations (Art. 14) apply, for every version on the
  market. See [reporting-runbook.md](reporting-runbook.md).
- **11 December 2027**: all other obligations apply.

Source: Art. 71. Check against the Official Journal text.

## Day-to-Day

```sh
cmake --preset Clang && cmake --build --preset Clang
python3 -I libs/cra-toolkit/scripts/check.py           # every change; CI
python3 -I libs/cra-toolkit/scripts/check.py --release # on the release tag
```

- Add dependencies only with `cra_add_package()`, pinned to a commit SHA.
- Keep `cra/product.json` (contact, support period, licences) current.
- Record vulnerability analyses in `cra/vex.cdx.json`.
- Commit each release's SBOM under `sbom/<version>/`.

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
