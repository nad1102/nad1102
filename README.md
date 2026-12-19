# Nguyen Duc | SOC Analyst & Detection Engineering

I write Sigma, Elastic, and AWS CloudTrail detections, run the attacks meant to
trigger them, and publish the test output, including the bugs and blind spots
that showed up along the way.

## Repositories & upstream contributions

| Project | Summary |
|---|---|
| [soc-detection-lab](https://github.com/nad1102/soc-detection-lab) | **20 detections** across Windows and AWS CloudTrail (Sigma, KQL, EQL, SPL). Verified with 40 Windows JSON, 30 live Elastic, 24 Kibana preview, and 76/76 CloudTrail Sigma + ELK tests. |
| [detection-engineering-casebook](https://github.com/nad1102/detection-engineering-casebook) | 5 detection case studies structured around telemetry, Sigma, KQL/EQL, false positives, Tier 1 triage, and known gaps, mapped to the 20-rule lab including `R6b` 4698 (`5/25` real hits). |
| [soc-investigation-reports-lab](https://github.com/nad1102/soc-investigation-reports-lab) | 3 Tier 1 investigation write-ups tracing alert, evidence, timeline, containment decision, and escalation. |
| [security-automation-tools](https://github.com/nad1102/security-automation-tools) | Python 3.12 stdlib CLI tools for IP enrichment and rule-aware event timelines, with PowerShell fallbacks and `6/6` unit tests. |
| SigmaHQ PRs [#6794](https://github.com/SigmaHQ/sigma/pull/6794) & [#6795](https://github.com/SigmaHQ/sigma/pull/6795) | Upstream `SigmaHQ/sigma` rules for public S3 bucket policies/ACLs and weakened AWS CloudTrail `PutEventSelectors` across camelCase and PascalCase variants. |

## How I work

- Prove the query returns the attack events first; write and tune the rule second.
- Write negative tests alongside positives. That caught unescaped `Principal: '*'` wildcards, `http://` matching Task Scheduler `xmlns` headers (`25/25` FPs down to `5/25` real hits), and Elasticsearch `standard` analyzer misses on `$wc.DownloadString`.
- Keep exact measurements instead of rounding: a Windows lockout shifted a takeover gap to `637.58 s` (beyond a 10m window), and splitting `R2a` out of `R2` cut campaign noise from `48` to `14` alerts without dropping single-event download cradles.
- Write down known blind spots and scope limits instead of implying full coverage.

**Focus:** SOC Analyst Tier 1 to Detection Engineering. Windows telemetry (`4625`/`4624`/`4698`, Sysmon EID `1`/`10`, PowerShell `4104`), AWS CloudTrail (`IAM`, `S3`, `CloudTrail`), Elastic Security 8.17, and Sigma/KQL/EQL/SPL.

**Contact:** Feel free to open an issue on any repo if you have questions about a rule, query, or test case.
