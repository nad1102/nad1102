# Nguyen Duc — SOC Analyst · Detection Engineering

I build Sigma, Elastic, and CloudTrail detections, run the attacks that should
trigger them, and publish the validation evidence — including the bugs and blind
spots my own tests uncovered.

## Live repositories & upstream contributions

| Project | What it is |
|---|---|
| [soc-detection-lab](https://github.com/nad1102/soc-detection-lab) | **20 detections** (10 Windows + 10 AWS CloudTrail) in Sigma, KQL, EQL, and SPL, validated across 40 Windows JSON, 30 live Elastic, 24 Kibana preview, and 76/76 CloudTrail Sigma + ELK tests |
| [detection-engineering-casebook](https://github.com/nad1102/detection-engineering-casebook) | 5 core scenarios in 7 fixed sections (telemetry, Sigma, KQL/EQL, false positives, Tier 1 triage, known gaps) linked to the 20-rule lab (incl. `R6b` 4698 `5/25` real lab hits) |
| [soc-investigation-reports-lab](https://github.com/nad1102/soc-investigation-reports-lab) | 3 Tier 1 investigation reports: alert → evidence → timeline → containment decision → escalation |
| [security-automation-tools](https://github.com/nad1102/security-automation-tools) | Standard-library Python IP enrichment (pre-API private/TEST-NET filtering, 100-IP batching, RFC-4180 CSV) and rule-aware timeline builder (`6/6` unit tests) |
| SigmaHQ PRs [#6794](https://github.com/SigmaHQ/sigma/pull/6794) & [#6795](https://github.com/SigmaHQ/sigma/pull/6795) | Upstream `SigmaHQ/sigma` rules for public S3 bucket policies/ACLs and weakened AWS CloudTrail `PutEventSelectors` (both camelCase and PascalCase) |

## How I work

- Prove the query returns the attack events first; write and tune the rule second.
- Test negative cases as rigorously as positives — catching traps like unescaped `Principal: '*'` wildcards, `http://` matching Task Scheduler `xmlns` headers (`25/25` FPs → `5/25` real hits), and Elasticsearch `standard` analyzer compound tokens (`$wc.DownloadString`).
- Quantify thresholds and gaps: a `637.58 s` lockout delay is not "about ten minutes", and R2 tuning (`48 → 14` alerts + `R2a` single-event cradle split) preserves coverage while cutting noise.
- Document every blind spot and scope boundary openly instead of claiming 100% coverage.

**Focus:** SOC Analyst Tier 1 → Detection Engineering · Windows telemetry (Security log `4625`/`4624`/`4698`, Sysmon EID `1`/`10`, PowerShell `4104`) · AWS CloudTrail (`IAM`, `S3`, `CloudTrail`) · Elastic Security 8.17 · Sigma / KQL / EQL / SPL.

**Contact:** open an issue on any repository — I answer concrete questions about detections faster than generic messages.
