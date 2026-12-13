import json
from threatwatch import cli, detections, report, synthetic, triage
from threatwatch.events import load_events, normalise

def demo_result(n=180):
    events = sorted((normalise(r) for r in synthetic.generate(total=n)), key=lambda e: e["time"])
    alerts = detections.detect(events)
    return events, alerts, triage.triage(alerts, total_events=len(events))

def test_demo_funnel_and_all_rules_fire():
    events, alerts, result = demo_result()
    assert len(events) == 180
    assert {a["rule_id"] for a in alerts} == {f"TW00{i}" for i in range(1, 9)}
    assert result["summary"]["total_alerts"] < 20  # triage funnel: 180 events -> few alerts
    assert result["ranked_groups"][0]["severity"] == "critical"
    assert result["top_actions"]

def test_grouping_and_ranking():
    _, alerts, result = demo_result()
    keys = [(g["actor"], g["rule_id"]) for g in result["ranked_groups"]]
    assert len(keys) == len(set(keys))
    scores = [g["score"] for g in result["ranked_groups"]]
    assert scores == sorted(scores, reverse=True)

def test_report_markdown():
    _, _, result = demo_result()
    md = report.render_markdown(result, source="synthetic")
    assert "# ThreatWatch incident report" in md and "Top actions" in md and "Timeline" in md

def test_load_records_and_jsonlines(tmp_path):
    raw = synthetic.generate(total=20)
    p1 = tmp_path / "a.json"; p1.write_text(json.dumps({"Records": raw}))
    p2 = tmp_path / "b.jsonl"; p2.write_text("\n".join(json.dumps(r) for r in raw))
    assert len(load_events(p1)) == 20 and len(load_events(p2)) == 20

def test_cli_demo_and_analyse(tmp_path, capsys):
    assert cli.main(["demo", "--events", "180"]) == 0
    out = capsys.readouterr().out
    assert "ThreatWatch incident report" in out
    p = tmp_path / "events.json"; p.write_text(json.dumps({"Records": synthetic.generate(total=180)}))
    rpt = tmp_path / "out.md"
    assert cli.main(["analyse", str(p), "--json", "--report", str(rpt)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["total_events"] == 180 and rpt.exists()
