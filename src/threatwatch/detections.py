"""Eight CloudTrail detections with MITRE mapping and triage guidance."""
from __future__ import annotations
import json
from collections import defaultdict
from datetime import datetime, timedelta

RULES = {
 "TW001": dict(title="Root console login", severity="critical", tactic="Persistence", technique="T1078.004 Valid Accounts: Cloud Accounts",
   rationale="Root should almost never sign in interactively; any root console login is high-risk and must be verified.",
   false_positives="Planned break-glass use by the account owner with MFA and a change record.",
   triage=["Confirm with account owner immediately","Check MFA used and source IP","Review all root actions in the session","Rotate root credentials if unexplained"]),
 "TW002": dict(title="Console login without MFA", severity="high", tactic="Initial Access", technique="T1078.004 Valid Accounts: Cloud Accounts",
   rationale="Password-only console access defeats MFA protection and is a common account-takeover path.",
   false_positives="Legacy users not yet enrolled in MFA; federated logins where MFA is enforced at the IdP and not reflected here.",
   triage=["Confirm the login with the user","Enforce MFA via IAM policy","Review actions taken in the session"]),
 "TW003": dict(title="Failed console login burst", severity="high", tactic="Credential Access", technique="T1110 Brute Force",
   rationale="Five or more failed console logins for one actor/IP in 10 minutes suggests password guessing or credential stuffing.",
   false_positives="User repeatedly mistyping a new password; stale saved credentials.",
   triage=["Check whether a success followed the failures","Confirm with the user","Consider password reset and MFA enforcement","Block/allow-list source IP if hostile"]),
 "TW004": dict(title="AdministratorAccess attached or wildcard inline policy", severity="critical", tactic="Privilege Escalation", technique="T1098 Account Manipulation",
   rationale="Granting full admin or wildcard permissions removes all guardrails for that principal.",
   false_positives="Approved break-glass or admin provisioning through change control.",
   triage=["Identify who granted it and why","Check for a change record","Detach or scope down if unapproved","Review actions by the privileged principal"]),
 "TW005": dict(title="Access key created for another user or root", severity="high", tactic="Persistence", technique="T1098.001 Additional Cloud Credentials",
   rationale="Creating credentials for someone else (or root) is a classic persistence and impersonation move.",
   false_positives="Approved onboarding automation creating keys for new users.",
   triage=["Confirm business need with both parties","Disable the key if unexplained","Review key usage in CloudTrail"]),
 "TW006": dict(title="Security group opened to internet on admin port", severity="high", tactic="Defense Evasion", technique="T1562.007 Impair Defenses: Disable or Modify Cloud Firewall",
   rationale="SSH/RDP open to 0.0.0.0/0 invites brute force and exploitation from anywhere.",
   false_positives="Short-lived troubleshooting with a planned revert; bastion intentionally public with compensating controls.",
   triage=["Identify attached instances","Narrow source to a named CIDR or remove rule","Check instance auth logs for attempts"]),
 "TW007": dict(title="S3 bucket policy made public", severity="high", tactic="Exfiltration", technique="T1567 Exfiltration Over Web Service",
   rationale="A public bucket policy can expose data to anyone on the internet immediately.",
   false_positives="Intentional public website bucket with only publishable content, allow-listed.",
   triage=["Check bucket contents sensitivity","Enable Block Public Access if unintended","Review access logs for downloads"]),
 "TW008": dict(title="CloudTrail logging stopped or trail deleted", severity="critical", tactic="Defense Evasion", technique="T1562.001 Impair Defenses: Disable Cloud Logs",
   rationale="Stopping audit logging blinds defenders and often precedes malicious activity.",
   false_positives="Approved trail migration/replacement with equivalent logging in place.",
   triage=["Restore logging immediately","Investigate the actor and surrounding activity","Check for gaps in the audit record"]),
}

def _alert(rule_id, event, evidence):
    r = RULES[rule_id]
    return {"rule_id": rule_id, "title": r["title"], "severity": r["severity"],
            "mitre_tactic": r["tactic"], "mitre_technique": r["technique"],
            "rationale": r["rationale"], "false_positives": r["false_positives"],
            "triage_steps": list(r["triage"]), "time": event["time"], "actor": event["actor"],
            "source_ip": event["source_ip"], "region": event["region"],
            "event_name": event["event_name"], "evidence": evidence}

def _login_failed(e):
    resp = e["response_elements"]
    return e["event_name"] == "ConsoleLogin" and (resp.get("ConsoleLogin") == "Failure" or bool(e["error_code"]))

def _login_succeeded(e):
    return e["event_name"] == "ConsoleLogin" and e["response_elements"].get("ConsoleLogin") == "Success"

def _parse_time(s):
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        return None

def detect(events):
    alerts = []
    failures = defaultdict(list)
    for e in events:
        name, params = e["event_name"], e["request_params"]
        if name == "ConsoleLogin" and e["actor_type"] == "Root" and _login_succeeded(e):
            alerts.append(_alert("TW001", e, {"mfa_used": e["additional"].get("MFAUsed")}))
        if _login_succeeded(e) and str(e["additional"].get("MFAUsed", "")).lower() == "no":
            alerts.append(_alert("TW002", e, {"mfa_used": "No"}))
        if _login_failed(e):
            failures[(e["actor"], e["source_ip"])].append(e)
        if name in ("AttachUserPolicy", "AttachRolePolicy"):
            arn = str(params.get("policyArn", ""))
            if arn.endswith("AdministratorAccess"):
                alerts.append(_alert("TW004", e, {"policy_arn": arn, "target": params.get("userName") or params.get("roleName")}))
        if name in ("PutUserPolicy", "PutRolePolicy"):
            doc = params.get("policyDocument", "")
            try:
                parsed = json.loads(doc) if isinstance(doc, str) else doc
            except Exception:
                parsed = {}
            stmts = parsed.get("Statement", []) if isinstance(parsed, dict) else []
            if isinstance(stmts, dict): stmts = [stmts]
            for st in stmts:
                if isinstance(st, dict) and st.get("Effect") == "Allow" and st.get("Action") in ("*", ["*"]) and st.get("Resource") in ("*", ["*"]):
                    alerts.append(_alert("TW004", e, {"inline_policy": params.get("policyName"), "target": params.get("userName") or params.get("roleName")}))
        if name == "CreateAccessKey":
            target = params.get("userName")
            if target and target != e["actor"]:
                alerts.append(_alert("TW005", e, {"target_user": target}))
            elif e["actor_type"] == "Root":
                alerts.append(_alert("TW005", e, {"target_user": "root"}))
        if name == "AuthorizeSecurityGroupIngress":
            perms = (params.get("ipPermissions") or {}).get("items", []) if isinstance(params.get("ipPermissions"), dict) else params.get("ipPermissions", [])
            for p in perms or []:
                proto = str(p.get("ipProtocol", ""))
                lo, hi = p.get("fromPort"), p.get("toPort")
                admin = proto == "-1" or (lo is not None and hi is not None and any(lo <= port <= hi for port in (22, 3389)))
                ranges = []
                for key in ("ipRanges", "ipv6Ranges"):
                    v = p.get(key) or {}
                    items = v.get("items", []) if isinstance(v, dict) else v
                    for it in items or []:
                        ranges.append(it.get("cidrIp") or it.get("cidrIpv6"))
                if admin and any(r in ("0.0.0.0/0", "::/0") for r in ranges):
                    alerts.append(_alert("TW006", e, {"group_id": params.get("groupId"), "ports": [lo, hi], "ranges": ranges}))
        if name == "PutBucketPolicy":
            doc = params.get("bucketPolicy", "")
            try:
                parsed = json.loads(doc) if isinstance(doc, str) else doc
            except Exception:
                parsed = {}
            stmts = parsed.get("Statement", []) if isinstance(parsed, dict) else []
            if isinstance(stmts, dict): stmts = [stmts]
            for st in stmts:
                if isinstance(st, dict) and st.get("Effect") == "Allow" and st.get("Principal") in ("*", {"AWS": "*"}):
                    alerts.append(_alert("TW007", e, {"bucket": params.get("bucketName")}))
        if name in ("StopLogging", "DeleteTrail"):
            alerts.append(_alert("TW008", e, {"trail": params.get("name")}))
    # Burst rule: >=5 failures, same actor+IP, within any 10-minute window
    for (actor, ip), evts in failures.items():
        evts = sorted(evts, key=lambda x: x["time"])
        i = 0
        while i < len(evts):
            start = _parse_time(evts[i]["time"])
            if start is None:
                i += 1; continue
            window = [x for x in evts[i:] if (_parse_time(x["time"]) or start) - start <= timedelta(minutes=10)]
            if len(window) >= 5:
                alerts.append(_alert("TW003", window[0], {"failures": len(window), "window_minutes": 10,
                                     "first": window[0]["time"], "last": window[-1]["time"]}))
                i += len(window)
            else:
                i += 1
    return sorted(alerts, key=lambda a: a["time"])
