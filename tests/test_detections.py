import json
from threatwatch import detections
from threatwatch.events import normalise

def ev(name, actor="alice", ip="192.0.2.10", minute=0, params=None, response=None, additional=None, error=None, actor_type="IAMUser"):
    raw = {"eventTime": f"2026-12-13T09:{minute:02d}:00Z", "eventName": name, "eventSource": "x.amazonaws.com",
           "awsRegion": "eu-west-2", "sourceIPAddress": ip,
           "userIdentity": {"type": actor_type, "userName": actor},
           "requestParameters": params or {}, "responseElements": response or {},
           "additionalEventData": additional or {}}
    if error: raw["errorCode"] = error
    return normalise(raw)

def rules(alerts): return [a["rule_id"] for a in alerts]

def test_root_login():
    a = detections.detect([ev("ConsoleLogin", actor="root", actor_type="Root", response={"ConsoleLogin": "Success"}, additional={"MFAUsed": "Yes"})])
    assert rules(a) == ["TW001"] and a[0]["severity"] == "critical"

def test_login_without_mfa_and_with_mfa():
    bad = detections.detect([ev("ConsoleLogin", response={"ConsoleLogin": "Success"}, additional={"MFAUsed": "No"})])
    good = detections.detect([ev("ConsoleLogin", response={"ConsoleLogin": "Success"}, additional={"MFAUsed": "Yes"})])
    assert rules(bad) == ["TW002"] and good == []

def test_failed_burst_threshold_and_window():
    fails = [ev("ConsoleLogin", minute=i, response={"ConsoleLogin": "Failure"}, error="Failed") for i in range(5)]
    assert "TW003" in rules(detections.detect(fails))
    assert "TW003" not in rules(detections.detect(fails[:4]))
    spread = [ev("ConsoleLogin", minute=i*20, response={"ConsoleLogin": "Failure"}, error="Failed") for i in range(5)]
    assert "TW003" not in rules(detections.detect(spread))

def test_admin_attach_and_inline_wildcard():
    a = detections.detect([ev("AttachUserPolicy", params={"userName": "alice", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})])
    assert rules(a) == ["TW004"]
    doc = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    b = detections.detect([ev("PutUserPolicy", params={"userName": "alice", "policyName": "p", "policyDocument": doc})])
    assert rules(b) == ["TW004"]
    scoped = json.dumps({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]})
    assert detections.detect([ev("PutUserPolicy", params={"userName": "alice", "policyDocument": scoped})]) == []

def test_access_key_for_other_and_self():
    assert rules(detections.detect([ev("CreateAccessKey", params={"userName": "bob"})])) == ["TW005"]
    assert detections.detect([ev("CreateAccessKey", params={"userName": "alice"})]) == []

def test_sg_open_admin_and_scoped():
    open_sg = {"groupId": "sg-1", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}
    assert rules(detections.detect([ev("AuthorizeSecurityGroupIngress", params=open_sg)])) == ["TW006"]
    scoped = {"groupId": "sg-1", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "192.0.2.0/24"}]}}]}}
    assert detections.detect([ev("AuthorizeSecurityGroupIngress", params=scoped)]) == []
    web = {"groupId": "sg-1", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 443, "toPort": 443, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}
    assert detections.detect([ev("AuthorizeSecurityGroupIngress", params=web)]) == []

def test_s3_public_policy():
    doc = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]})
    assert rules(detections.detect([ev("PutBucketPolicy", params={"bucketName": "b", "bucketPolicy": doc})])) == ["TW007"]

def test_cloudtrail_stopped():
    assert rules(detections.detect([ev("StopLogging", params={"name": "t"})])) == ["TW008"]
    assert rules(detections.detect([ev("DeleteTrail", params={"name": "t"})])) == ["TW008"]
