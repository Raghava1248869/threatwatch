"""CloudTrail event ingestion and normalisation (stdlib only)."""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any

def _actor(raw: dict) -> str:
    ident = raw.get("userIdentity") or {}
    if ident.get("type") == "Root":
        return "root"
    return ident.get("userName") or ident.get("principalId") or ident.get("arn") or "unknown"

def normalise(raw: dict) -> dict:
    return {
        "time": raw.get("eventTime", ""),
        "event_name": raw.get("eventName", ""),
        "event_source": raw.get("eventSource", ""),
        "actor": _actor(raw),
        "actor_type": (raw.get("userIdentity") or {}).get("type", ""),
        "source_ip": raw.get("sourceIPAddress", ""),
        "region": raw.get("awsRegion", ""),
        "error_code": raw.get("errorCode", ""),
        "request_params": raw.get("requestParameters") or {},
        "response_elements": raw.get("responseElements") or {},
        "additional": raw.get("additionalEventData") or {},
        "raw": raw,
    }

def load_events(path: str | Path) -> list[dict]:
    text = Path(path).read_text()
    text = text.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = None
    if isinstance(data, dict) and isinstance(data.get("Records"), list):
        records = data["Records"]
    elif isinstance(data, list):
        records = data
    elif isinstance(data, dict):
        records = [data]
    else:  # JSON-lines
        records = [json.loads(line) for line in text.splitlines() if line.strip()]
    events = [normalise(r) for r in records if isinstance(r, dict)]
    return sorted(events, key=lambda e: e["time"])
