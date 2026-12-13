"""Synthetic CloudTrail dataset generator. SYNTHETIC DATA ONLY.

Fake account 111122223333 and documentation/example IPs. Contains a
labelled attack chain plus benign noise so the triage funnel
(many events -> few prioritised alerts) is demonstrable honestly.
"""
from __future__ import annotations
import random
from datetime import datetime, timedelta, timezone

ACCOUNT = "111122223333"
BASE = datetime(2026, 12, 13, 9, 0, tzinfo=timezone.utc)

def _ev(minutes, name, source, actor, ip, params=None, response=None, additional=None, error=None, actor_type="IAMUser"):
    e = {"eventVersion": "1.08", "eventTime": (BASE + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "eventSource": source, "eventName": name, "awsRegion": "eu-west-2", "sourceIPAddress": ip,
         "userIdentity": {"type": actor_type, "principalId": "AIDEXAMPLE", "arn": f"arn:aws:iam::{ACCOUNT}:user/{actor}",
                          "accountId": ACCOUNT, "userName": actor},
         "requestParameters": params or {}, "responseElements": response or {},
         "additionalEventData": additional or {}, "synthetic": True}
    if error: e["errorCode"] = error
    return e

def attack_chain():
    ev = []
    # Brute force then success without MFA, privilege escalation, persistence, exposure, log tampering
    for i in range(6):
        ev.append(_ev(i, "ConsoleLogin", "signin.amazonaws.com", "alice", "203.0.113.66",
                      response={"ConsoleLogin": "Failure"}, additional={"MFAUsed": "No"}, error="Failed authentication"))
    ev.append(_ev(8, "ConsoleLogin", "signin.amazonaws.com", "alice", "203.0.113.66",
                  response={"ConsoleLogin": "Success"}, additional={"MFAUsed": "No"}))
    ev.append(_ev(12, "AttachUserPolicy", "iam.amazonaws.com", "alice", "203.0.113.66",
                  params={"userName": "alice", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}))
    ev.append(_ev(15, "CreateAccessKey", "iam.amazonaws.com", "alice", "203.0.113.66", params={"userName": "bob"}))
    ev.append(_ev(18, "AuthorizeSecurityGroupIngress", "ec2.amazonaws.com", "alice", "203.0.113.66",
                  params={"groupId": "sg-0123456789abcdef0", "ipPermissions": {"items": [
                      {"ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
                       "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}))
    ev.append(_ev(21, "PutBucketPolicy", "s3.amazonaws.com", "alice", "203.0.113.66",
                  params={"bucketName": "example-data-bucket", "bucketPolicy":
                          '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-data-bucket/*"}]}'}))
    ev.append(_ev(25, "StopLogging", "cloudtrail.amazonaws.com", "alice", "203.0.113.66", params={"name": "example-trail"}))
    ev.append(_ev(30, "ConsoleLogin", "signin.amazonaws.com", "root", "198.51.100.9",
                  response={"ConsoleLogin": "Success"}, additional={"MFAUsed": "Yes"}, actor_type="Root"))
    return ev

def benign(count, rng, start_minute=0):
    users = ["alice", "bob", "carol", "dave"]
    reads = [("DescribeInstances", "ec2.amazonaws.com"), ("ListBuckets", "s3.amazonaws.com"),
             ("GetCallerIdentity", "sts.amazonaws.com"), ("DescribeSecurityGroups", "ec2.amazonaws.com"),
             ("ListUsers", "iam.amazonaws.com")]
    ev = []
    for i in range(count):
        user = rng.choice(users)
        ip = f"192.0.2.{rng.randint(10, 60)}"
        minute = start_minute + rng.randint(0, 600)
        if i % 7 == 0:
            ev.append(_ev(minute, "ConsoleLogin", "signin.amazonaws.com", user, ip,
                          response={"ConsoleLogin": "Success"}, additional={"MFAUsed": "Yes"}))
        else:
            name, source = rng.choice(reads)
            ev.append(_ev(minute, name, source, user, ip))
    return ev

def generate(total=180, seed=42):
    """Return `total` synthetic events: attack chain + benign noise, time-ordered."""
    rng = random.Random(seed)
    chain = attack_chain()
    noise = benign(max(total - len(chain), 0), rng)
    events = sorted(chain + noise, key=lambda e: e["eventTime"])
    return events[:total] if total >= len(chain) else events
