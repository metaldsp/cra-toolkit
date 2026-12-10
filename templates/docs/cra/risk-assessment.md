<!--
SPDX-FileCopyrightText: {{COPYRIGHT}}
SPDX-License-Identifier: {{LICENSE}}
-->

# {{PRODUCT}}: Cybersecurity Risk Assessment

The CRA risk assessment for {{PRODUCT}} (Art. 13(2), Annex VII point 3). Review it whenever the
attack surface changes (new inputs, network features, file formats, plugin formats) and at
every release.

## Product and Assets

- {{PRODUCT}} is an audio plugin (TODO: formats) that runs inside a host (DAW) process, and as a
  Standalone application.
- Assets: the integrity and availability of the host process and the user's session; the
  user's audio and project files; the integrity of the distributed binaries and updates.

## Attack Surface

| Input | Trust | Notes |
| ----- | ----- | ----- |
| Saved plugin state (`setStateInformation`) | **Untrusted**: DAW sessions and presets are shared and downloaded | TODO: validation in place, tests, fuzzing |
| Parameter automation from the host | Host-controlled | Values arrive normalised; the APVTS keeps them in range |
| Audio buffers | Host-controlled | TODO: NaN/denormal handling in the DSP |
| Standalone audio/MIDI device I/O | OS-mediated | TODO |
| Files the plugin opens (if any) | TODO | |
| Network | TODO: none? check `JUCE_USE_CURL`, `JUCE_WEB_BROWSER` | |
| Installer and updates | Distribution channel | Code signing and notarisation; see the toolkit roadmap |

## Threats and Mitigations (Annex I, Part I)

| Requirement | How {{PRODUCT}} meets it |
| ----------- | ------------------------ |
| No known exploitable vulnerabilities at release (2(a)) | SBOM and vulnerability scan with a negative control on every release |
| Secure by default (2(b)) | TODO |
| Security updates (2(c)) | `docs/cra/vulnerability-handling.md` |
| Protection from unauthorised access (2(d)) | TODO |
| Confidentiality and integrity of data (2(e), 2(f)) | State loading validates its input |
| Data minimisation (2(g)) | TODO: what is collected? |
| Availability (2(h), 2(i)) | Malformed state is ignored rather than crashing the host |
| Limit attack surface (2(j)) | Unused JUCE features disabled; hardening flags (`cra_enable_hardening`) |
| Reduce impact of incidents (2(k)) | Stack protector, FORTIFY_SOURCE, CFG/CET, RELRO |
| Security logging (2(l)) | TODO: not applicable to an audio plugin? justify |
| Secure removal of data (2(m)) | TODO |

## Residual Risks

TODO: risks accepted, with justification.
