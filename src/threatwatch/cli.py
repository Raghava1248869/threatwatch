"""CLI: threatwatch analyse <file> | threatwatch demo."""
from __future__ import annotations
import argparse, json, sys
from . import detections, report, synthetic, triage
from .events import load_events, normalise

def _run(events, as_json, report_path, source):
    alerts = detections.detect(events)
    result = triage.triage(alerts, total_events=len(events))
    if report_path:
        with open(report_path, "w") as fh:
            fh.write(report.render_markdown(result, source=source))
    if as_json:
        slim = {"summary": result["summary"], "top_actions": result["top_actions"],
                "ranked_groups": [{k: v for k, v in g.items() if k != "alerts"} for g in result["ranked_groups"]],
                "timeline": result["timeline"]}
        print(json.dumps(slim, indent=2, default=str))
    else:
        print(report.render_markdown(result, source=source))
    return 0

def main(argv=None):
    parser = argparse.ArgumentParser(prog="threatwatch")
    sub = parser.add_subparsers(dest="command", required=True)
    a = sub.add_parser("analyse"); a.add_argument("file"); a.add_argument("--json", action="store_true"); a.add_argument("--report")
    d = sub.add_parser("demo"); d.add_argument("--events", type=int, default=180); d.add_argument("--json", action="store_true"); d.add_argument("--report")
    args = parser.parse_args(argv)
    if args.command == "analyse":
        return _run(load_events(args.file), args.json, args.report, args.file)
    raw = synthetic.generate(total=args.events)
    events = sorted((normalise(r) for r in raw), key=lambda e: e["time"])
    print(f"# SYNTHETIC demo dataset ({len(events)} events, fake account 111122223333)", file=sys.stderr)
    return _run(events, args.json, args.report, "synthetic demo dataset")

if __name__ == "__main__":
    raise SystemExit(main())
