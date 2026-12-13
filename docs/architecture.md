# Architecture

CloudTrail JSON (Records or JSON-lines)
  -> ingestion + normalisation (time, actor, IP, region, params)
  -> 8 detections (MITRE-mapped, rationale + false positives + triage steps)
  -> triage engine (group by actor+rule, score, rank, timeline)
  -> Markdown incident report + JSON

Design choice: the report matters more than a dashboard. Every alert
carries evidence, a plain-English rationale, false-positive notes and
recommended triage steps, so an analyst can act without re-querying raw logs.

Stdlib-only Python: no SIEM dependency in v1, runs anywhere, fully offline tests.
