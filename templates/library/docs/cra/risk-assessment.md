<!--
SPDX-FileCopyrightText: {{COPYRIGHT}}
SPDX-License-Identifier: {{LICENSE}}
-->

# {{PRODUCT}}: Cybersecurity Risk Assessment

The CRA risk assessment for {{PRODUCT}} (Art. 13(2), Annex VII point 3). Review it whenever the
attack surface changes (new inputs, netlist or state formats, new devices, new dependencies) and at
every release.

## Product and Assets

- {{PRODUCT}} is a C++ library delivered as source (TODO: describe its parts). It has no
  executable of its own: it runs inside the process of products that use it, such as audio
  plugins hosted in a DAW. Those products are the manufacturers of products with digital
  elements under the CRA, and {{PRODUCT}} is a component they integrate.
- Assets: the integrity and availability of the host process of a product using {{PRODUCT}}, and so
  of the user's session; the integrity of the source delivered to those products.

## Attack Surface

| Input | Trust | Notes |
| ----- | ----- | ----- |
| Data passed to the API | Caller-controlled | TODO: input validation, tests, fuzzing |
| Netlists and device parameters | Own generated headers, compiled in | No runtime parsing, by design |
| Files and network | TODO: none? confirm | |
| Dependencies | TODO: list; each pinned to a commit SHA and listed in the SBOM | Updates go through `cra_add_package()` |
| Delivery to consumers | Source from the repository, pinned by version tag or SHA | `sbom/<version>/` records the commit and a hash of its archive |

## Threats and Mitigations (Annex I, Part I)

| Requirement | How {{PRODUCT}} meets it |
| ----------- | ------------------------ |
| No known exploitable vulnerabilities at release (2(a)) | SBOM and vulnerability scan with a negative control on every release |
| Secure by default (2(b)) | TODO |
| Security updates (2(c)) | `docs/cra/vulnerability-handling.md` |
| Protection from unauthorised access (2(d)) | TODO |
| Confidentiality and integrity of data (2(e), 2(f)) | TODO: the API validates its input |
| Data minimisation (2(g)) | TODO: what is collected? |
| Availability (2(h), 2(i)) | TODO: bounded work and no crash on malformed input, verified by tests |
| Limit attack surface (2(j)) | Header-only core with no I/O. Hardening flags are applied to {{PRODUCT}}'s test executables, and the consuming product applies them to its own binary |
| Reduce impact of incidents (2(k)) | Hardening flags in the consuming product, and sanitizer runs of {{PRODUCT}}'s own tests (TODO: add) |
| Security logging (2(l)) | TODO: a library with no I/O logs nothing; justify |
| Secure removal of data (2(m)) | TODO |

## Residual Risks

TODO: risks accepted, with justification.
