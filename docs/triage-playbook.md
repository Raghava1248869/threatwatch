# Triage playbook

For every alert: verify against the raw CloudTrail record, identify the
actor and source IP, check for a change record, then follow the rule steps.

| Rule | First check | Escalate when |
|---|---|---|
| TW001 Root login | Confirm with account owner | Unexplained, or any root changes made |
| TW002 Login without MFA | Confirm with user | Success from unusual IP, sensitive actions follow |
| TW003 Failed login burst | Did a success follow? | Success after burst, or many actors targeted |
| TW004 Admin granted | Change record? | No approval, or principal acts immediately |
| TW005 Key for another user | Business need? | Key used, or target unaware |
| TW006 SG open admin port | Attached instances? | Instance reachable and auth attempts seen |
| TW007 S3 public policy | Bucket contents sensitive? | Downloads in access logs |
| TW008 CloudTrail stopped | Restore logging first | Any gap with unexplained activity |

False positives are documented per rule in the code (`RULES` in
`detections.py`) and summarised in each alert. Tune by allow-listing
known automation actors/IPs in a future version; v1 reports everything
and ranks it, rather than silently suppressing.
