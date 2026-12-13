"""Triage: group, score and rank alerts."""
from __future__ import annotations
from collections import Counter, defaultdict

SEVERITY_SCORE = {"critical": 100, "high": 70, "medium": 40, "low": 15, "info": 5}

def triage(alerts, total_events=0):
    groups = {}
    for a in alerts:
        key = (a["actor"], a["rule_id"])
        g = groups.setdefault(key, {"actor": a["actor"], "rule_id": a["rule_id"], "title": a["title"],
            "severity": a["severity"], "mitre_tactic": a["mitre_tactic"], "mitre_technique": a["mitre_technique"],
            "count": 0, "first_seen": a["time"], "last_seen": a["time"], "source_ips": set(),
            "triage_steps": a["triage_steps"], "alerts": []})
        g["count"] += 1
        g["first_seen"] = min(g["first_seen"], a["time"]); g["last_seen"] = max(g["last_seen"], a["time"])
        if a["source_ip"]: g["source_ips"].add(a["source_ip"])
        g["alerts"].append(a)
    ranked = []
    for g in groups.values():
        score = SEVERITY_SCORE.get(g["severity"], 0) + min(g["count"] - 1, 10) * 2
        if g["actor"] == "root": score += 25
        if g["rule_id"] in ("TW004", "TW008"): score += 15
        g["score"] = score
        g["source_ips"] = sorted(g["source_ips"])
        ranked.append(g)
    ranked.sort(key=lambda g: (-g["score"], g["first_seen"]))
    sev = Counter(a["severity"] for a in alerts)
    timeline = sorted(alerts, key=lambda a: a["time"])
    top_actions = []
    for g in ranked[:5]:
        top_actions.append(f"[{g['severity'].upper()}] {g['title']} by {g['actor']} (x{g['count']}): {g['triage_steps'][0]}")
    return {"summary": {"total_events": total_events, "total_alerts": len(alerts),
                         "groups": len(ranked), "by_severity": dict(sev)},
            "ranked_groups": ranked, "timeline": timeline, "top_actions": top_actions}
