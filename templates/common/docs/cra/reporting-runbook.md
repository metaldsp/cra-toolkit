<!--
SPDX-FileCopyrightText: {{COPYRIGHT}}
SPDX-License-Identifier: {{LICENSE}}
-->

# {{PRODUCT}}: CRA Reporting Runbook

Use this runbook when someone at {{COMPANY}} learns that a vulnerability in {{PRODUCT}} is being
**actively exploited**, or that a **severe incident** has affected the security of {{PRODUCT}}.
These reporting duties come from CRA Article 14 and have applied since **11 September 2026**.
They cover every version on the EU market, including versions that are no longer sold.

> Deadlines and wording are from secondary sources (Springlex) on Regulation (EU) 2024/2847.
> **Check them against the Official Journal text and get legal review before you rely on them.**

## Who Does What

| Role                | Person   | Backup   |
| ------------------- | -------- | -------- |
| Incident lead       | TODO     | TODO     |
| Submits the reports | TODO     | TODO     |
| Informs users       | TODO     | TODO     |

The clock starts when **anyone at {{COMPANY}}** becomes aware, not when the incident lead does.
Write down that moment (date, time and timezone) first.

## 1. Does It Have to Be Reported?

- **Actively exploited vulnerability** (Art. 14(1)): there is reliable evidence that someone has
  exploited the vulnerability in {{PRODUCT}} without permission. A proof of concept on its own
  does not count; exploitation in the wild does.
- **Severe incident** (Art. 14(3), (5)): an incident that affects or could affect the ability of
  {{PRODUCT}} to protect the availability, authenticity, integrity or confidentiality of
  sensitive or important data or functions, **or** that has led or could lead to malicious code
  running in {{PRODUCT}} or on a user's systems. Example: a tampered installer or update on
  the download server, or a stolen code-signing key.

If unsure, treat it as reportable: a late report is a breach, an unnecessary one is not.

## 2. Deadlines

Reports go **at the same time to the CSIRT designated as coordinator and to ENISA**, through the
**ENISA Single Reporting Platform** (Art. 14(1), Art. 16). The coordinator is the CSIRT of the
Member State where {{COMPANY}} has its main establishment in the EU (Art. 14(7)).

| Report | Actively exploited vulnerability (14(2)) | Severe incident (14(4)) |
| ------ | ---------------------------------------- | ----------------------- |
| Early warning | **24 h** after awareness. Where known, the Member States where {{PRODUCT}} is available. | **24 h** after awareness. At least whether it is suspected to be unlawful or malicious. |
| Notification | **72 h** after awareness. Product, general nature of the exploit and vulnerability, corrective or mitigating measures taken and those users can take, and how sensitive the information is. | **72 h** after awareness. Nature of the incident, initial assessment, measures taken and those users can take, sensitivity. |
| Final report | **14 days after a fix or mitigation is available**. Description, severity and impact; information on the malicious actor if available; details of the security update. | **1 month after the notification**. Detailed description, severity and impact; likely root cause; mitigation applied and ongoing. |

The CSIRT may also ask for intermediate status reports (Art. 14(6)).

## 3. Inform Users

After becoming aware, inform the impacted users, and all users where appropriate, about the
vulnerability or incident and what they should do. Where appropriate, use a structured,
machine-readable format such as a CSAF advisory (Art. 14(8)). Channels:

- security advisory on the website and in the release notes
- email to registered customers
- TODO: any in-product notification

## 4. Fix and Close

1. Follow [vulnerability-handling.md](vulnerability-handling.md) to fix, release and publish
   the advisory. Security fixes are free of charge.
2. Send the final report within the deadline above.
3. Record everything (timeline, reports sent, platform receipts, user communication) in the
   technical documentation archive and keep it at least 10 years.

## Checklist

- [ ] Awareness time recorded
- [ ] Reportable? Decision and reason recorded
- [ ] Early warning sent (24 h)
- [ ] Notification sent (72 h)
- [ ] Users informed
- [ ] Fix released, advisory published
- [ ] Final report sent (14 days after fix / 1 month after notification)
- [ ] Records archived
