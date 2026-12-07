# Nguyen Anh Duc — SOC Analyst · Detection Engineering

I write detections, run the attacks that should trigger them, and publish the
evidence — including the cases my own rules miss.

**Live repositories**

| Repo | What it is |
|---|---|
| [soc-detection-lab](https://github.com/nad1102/soc-detection-lab) | 5 ATT&CK detections as Sigma + KQL + EQL, each validated before shipping |
| [detection-engineering-casebook](https://github.com/nad1102/detection-engineering-casebook) | 5 detections in 7 fixed sections, including what was tried first and what still misses |
| [soc-investigation-reports-lab](https://github.com/nad1102/soc-investigation-reports-lab) | 3 Tier 1 reports: alert → evidence → timeline → decision → escalation |
| [security-automation-tools](https://github.com/nad1102/security-automation-tools) | IOC enrichment and timeline builder, standard-library Python, run on real lab exports |

**How I work**

- The query returns the attack events first; the rule is created second.
- Every rule ships with a known-gaps section. A rule without stated blind spots
  has not been thought about.
- Sigma is the source of truth; KQL and EQL are translations, and every place
  where the translation is not exact is written down.
- Numbers are measurements: a 637.58 s lockout delay is not "about ten minutes".

**Currently:** SOC Tier 1 · Windows telemetry (Security log, Sysmon, PowerShell
4104) · Elastic Security 8.17 · Sigma / KQL / EQL.

**Contact:** open an issue on any repository — I answer concrete questions about
detections faster than generic messages.
