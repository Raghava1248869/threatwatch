# ThreatWatch

AWS CloudTrail detection and triage, built from scratch in Python
(stdlib only). It turns raw CloudTrail events into a ranked incident
report an analyst can act on — the report matters more than a dashboard.

## Quickstart
```bash
pip install -e .
threatwatch demo                      # synthetic 180-event triage exercise
threatwatch analyse events.json       # your CloudTrail export (Records or JSON-lines)
threatwatch analyse events.json --json --report incident.md
```

## Detections
| ID | Detection | Severity | MITRE |
|---|---|---|---|
| TW001 | Root console login | Critical | Persistence / T1078.004 |
| TW002 | Console login without MFA | High | Initial Access / T1078.004 |
| TW003 | Failed console login burst (>=5/10min) | High | Credential Access / T1110 |
| TW004 | AdministratorAccess / wildcard inline policy | Critical | Privilege Escalation / T1098 |
| TW005 | Access key created for another user/root | High | Persistence / T1098.001 |
| TW006 | Security group open to 0.0.0.0/0 on 22/3389 | High | Defense Evasion / T1562.007 |
| TW007 | S3 bucket policy made public | High | Exfiltration / T1567 |
| TW008 | CloudTrail stopped/deleted | Critical | Defense Evasion / T1562.001 |

Sigma-style rule files for all 8 detections are in `rules/`
(detection-as-code evidence). Each alert includes evidence, rationale,
false-positive notes and triage steps; see `docs/triage-playbook.md`.

## Synthetic data — honest labelling
`threatwatch demo` and `data/sample_cloudtrail.json` use a **synthetic**
dataset (fake account 111122223333, example IPs): a labelled attack
chain (brute force -> no-MFA login -> admin grant -> persistence key ->
open SSH -> public bucket -> logging stopped, plus a root login) inside
benign noise. 180 events triage down to a handful of ranked alerts.
This demonstrates the funnel; it is not real telemetry.

## Limitations
- v1 is file-based ingestion; no live Elastic/Splunk/SIEM integration is claimed.
- Detections cover the 8 controls above, not full CloudTrail coverage.
- No allow-list suppression yet: everything is reported and ranked.
- Validate against your own CloudTrail exports before operational use.
