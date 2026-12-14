<!--
SPDX-FileCopyrightText: {{COPYRIGHT}}
SPDX-License-Identifier: {{LICENSE}}
-->

# {{PRODUCT}}: CRA Technical Documentation Checklist

The technical documentation (CRA Annex VII) and the EU declaration of conformity must exist
before {{PRODUCT}} is placed on the EU market. Keep them for **at least 10 years** after it is
placed on the market, or for the support period if that is longer (Art. 13(13)). Keep one
archive per release.

> Classification assumption: {{PRODUCT}} is a software library supplied to manufacturers, not listed in
> Annex III or IV, so it is in the default category and can be self-assessed with internal control
> (module A, Annex VIII). Whether a closed-source component supplied to a manufacturer is itself a
> product with digital elements that needs its own declaration, or only supports the integrating
> manufacturer's duties (Art. 13(5), 13(6)), **needs legal review.**

## Annex VII: Technical Documentation

- [ ] General description: intended purpose, versions affecting security, how it is made
      available (download, installer), user information (Annex II, below)
- [ ] Design, development and production description, including system architecture and how
      components interact: `README.md`, `docs/cra/risk-assessment.md`
- [ ] Vulnerability handling: `SECURITY.md`, `docs/cra/vulnerability-handling.md`, the SBOM of
      each release (`sbom/<version>/`), how updates are distributed securely
- [ ] Cybersecurity risk assessment: `docs/cra/risk-assessment.md`
- [ ] How the support period was determined: `cra/product.json`
- [ ] Standards and specifications applied (for example BSI TR-03183-2 for the SBOM, CycloneDX 1.6)
- [ ] Test reports proving conformity: CRA check output, test and sanitizer results, fuzzing
      results for the release
- [ ] Copy of the EU declaration of conformity (below)
- [ ] SBOM: available to market surveillance authorities on request

## Annex II: Information for Users

Ship this with the product (installer, manual or website) and keep it available for 10 years
or the support period, whichever is longer (Art. 13(18)):

- [ ] Manufacturer name, trademark, postal address, email and website
- [ ] Single point of contact for vulnerabilities, and where the disclosure policy is (`SECURITY.md`)
- [ ] Product name, type and version identification
- [ ] Intended purpose, security environment, essential functions and security properties
- [ ] Known or foreseeable circumstances that may lead to significant cybersecurity risks
- [ ] Where the EU declaration of conformity can be found online
- [ ] Type of security support and **end date of the support period (at least month and
      year)**, shown clearly at the time of purchase (Art. 13(19))
- [ ] Instructions: secure installation and use, installing security updates, secure removal
      and deletion of user data
- [ ] Where the SBOM can be obtained, if you make it available to users

## Annex V: EU Declaration of Conformity (Template)

> 1. Product: {{PRODUCT}}, version …, delivered as source
> 2. Manufacturer: {{COMPANY}}, address …
> 3. This declaration of conformity is issued under the sole responsibility of the manufacturer.
> 4. Object of the declaration: {{PRODUCT}} library, version …
> 5. The object of the declaration described above is in conformity with Regulation (EU)
>    2024/2847 (Cyber Resilience Act).
> 6. References to harmonised standards or other specifications used: …
> 7. Conformity assessment procedure: internal control (module A, Annex VIII).
> 8. Signed for and on behalf of: … Place and date: … Name, function, signature: …

## CE Marking

Affix the CE marking before placing {{PRODUCT}} on the market: in the about box or installer,
and on the website or packaging (Art. 30).
