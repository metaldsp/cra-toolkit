<!--
SPDX-FileCopyrightText: {{COPYRIGHT}}
SPDX-License-Identifier: {{LICENSE}}
-->

# Security Policy

{{COMPANY}} takes the security of {{PRODUCT}} seriously. This policy explains how to report a
vulnerability and what happens after you do. It is our coordinated vulnerability disclosure
policy under the EU Cyber Resilience Act.

## Supported Versions

Security updates are provided free of charge until the end of the support period.

| Version | Security updates until |
| ------- | ---------------------- |
| 1.x     | TODO-YYYY-MM           |

## Reporting a Vulnerability

Email **TODO-security-contact**. If you need another channel (for example postal mail or
a phone call), say so in your first message and we will arrange it.

Please include:

- the {{PRODUCT}} version or commit, the product that uses it (if you know), compiler and OS
- what an attacker can achieve, and the steps or input (for example a control value or audio
  buffer)
  that reproduces it
- whether you know of the issue being exploited, or shared with anyone else

Do not include personal data that we do not need.

## What Happens Next

- We acknowledge your report within **3 working days**.
- We give you an initial assessment, including severity, within **10 working days**.
- We aim to release a fix within **90 days**, and faster for actively exploited or critical
  issues. We tell you if we need longer, and why.
- We publish a security advisory once a fix is available, and credit you unless you prefer
  otherwise.
- If the vulnerability is actively exploited, we notify the authorities as EU law requires
  (CSIRT and ENISA, through the CRA single reporting platform).

## Coordinated Disclosure

Please give us the chance to fix the issue before you disclose it publicly. We will agree a
disclosure date with you, normally when the fix is released or 90 days after your report,
whichever comes first.

## Safe Harbour

We will not take legal action against anyone who, in good faith, researches and reports a
vulnerability under this policy: they test only their own copies, avoid harm to other users
and their data, and give us reasonable time to fix the issue before public disclosure.

## Third-Party Components

{{PRODUCT}} depends on third-party libraries (TODO: list them). Our software bill of materials lists
the dependencies we ship. If a vulnerability is in one of them, please still report it to us: we coordinate
with the upstream project.
