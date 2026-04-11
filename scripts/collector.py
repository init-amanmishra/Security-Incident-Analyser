import json
import sys
import os
from datetime import datetime, timedelta, timezone
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import get_aws_session

OPEN_CIDR = ["0.0.0.0/0", "::/0"]
RISKY_PORTS = {22: "SSH", 3389: "RDP", 0: "All Traffic"}

SUSPICIOUS_EVENTS = {
    "ConsoleLogin", "CreateUser", "DeleteUser",
    "AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy",
    "AuthorizeSecurityGroupIngress", "DeleteTrail",
    "StopLogging", "CreateAccessKey", "DeleteAccessKey",
}


def _make_finding(source, severity, title, detail):
    return {
        "id": f"{source}-{hash(title + str(detail))}",
        "source": source,
        "severity": severity,
        "title": title,
        "detail": detail,
    }


def collect_guardduty(session):
    findings = []
    gd = session.client("guardduty")

    try:
        detector_ids = gd.list_detectors().get("DetectorIds", [])
        if not detector_ids:
            return findings

        detector_id = detector_ids[0]
        finding_ids = gd.list_findings(
            DetectorId=detector_id,
            FindingCriteria={"Criterion": {"service.archived": {"Eq": ["false"]}}},
            MaxResults=20,
        ).get("FindingIds", [])

        if not finding_ids:
            return findings

        raw = gd.get_findings(DetectorId=detector_id, FindingIds=finding_ids).get("Findings", [])

        for f in raw:
            score = f.get("Severity", 0)
            severity = "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"
            findings.append(_make_finding(
                source="guardduty",
                severity=severity,
                title=f.get("Type", "Unknown Threat"),
                detail={
                    "description": f.get("Description", ""),
                    "resource": f.get("Resource", {}).get("ResourceType", "N/A"),
                    "region": f.get("Region", "N/A"),
                    "severity_score": score,
                },
            ))
    except Exception:
        pass

    return findings


def collect_cloudtrail(session):
    findings = []
    ct = session.client("cloudtrail")
    start_time = datetime.now(timezone.utc) - timedelta(hours=24)

    try:
        paginator = ct.get_paginator("lookup_events")
        events = []
        for page in paginator.paginate(
            StartTime=start_time,
            LookupAttributes=[{"AttributeKey": "ReadOnly", "AttributeValue": "false"}],
        ):
            events.extend(page.get("Events", []))
    except Exception:
        return findings

    for event in events:
        name = event.get("EventName", "")
        if name not in SUSPICIOUS_EVENTS:
            continue

        source_ip = "N/A"
        try:
            raw = json.loads(event.get("CloudTrailEvent", "{}"))
            source_ip = raw.get("sourceIPAddress", "N/A")
        except Exception:
            pass

        username = event.get("Username", "N/A")
        severity = "HIGH" if username == "root" else "MEDIUM"

        findings.append(_make_finding(
            source="cloudtrail",
            severity=severity,
            title=f"{name} by {username}",
            detail={
                "event": name,
                "user": username,
                "source_ip": source_ip,
                "time": str(event.get("EventTime", ""))[:19],
            },
        ))

    return findings


def collect_security_groups(session):
    findings = []
    ec2 = session.client("ec2")

    try:
        groups = ec2.describe_security_groups().get("SecurityGroups", [])
    except Exception:
        return findings

    for sg in groups:
        for rule in sg.get("IpPermissions", []):
            cidrs = [r.get("CidrIp", "") for r in rule.get("IpRanges", [])]
            cidrs += [r.get("CidrIpv6", "") for r in rule.get("Ipv6Ranges", [])]

            if not any(c in OPEN_CIDR for c in cidrs):
                continue

            fp = rule.get("FromPort", -1)
            tp = rule.get("ToPort", -1)

            for port, label in RISKY_PORTS.items():
                if fp <= port <= tp or (fp == -1 and tp == -1):
                    findings.append(_make_finding(
                        source="security_groups",
                        severity="HIGH",
                        title=f"{label} open to internet on {sg['GroupId']}",
                        detail={
                            "sg_id": sg["GroupId"],
                            "sg_name": sg.get("GroupName", "N/A"),
                            "port": label,
                            "protocol": rule.get("IpProtocol", "all"),
                            "open_to": ", ".join(c for c in cidrs if c),
                        },
                    ))

    return findings


def collect_iam(session):
    findings = []
    iam = session.client("iam")

    try:
        summary = iam.get_account_summary().get("SummaryMap", {})
        if summary.get("AccountAccessKeysPresent", 0) > 0:
            findings.append(_make_finding(
                source="iam",
                severity="CRITICAL",
                title="Root account has active access keys",
                detail={"reason": "Root access keys are a critical security risk and should never exist."},
            ))
    except Exception:
        pass

    try:
        users = iam.list_users().get("Users", [])
        for user in users:
            uname = user["UserName"]
            mfa = iam.list_mfa_devices(UserName=uname).get("MFADevices", [])
            if not mfa:
                findings.append(_make_finding(
                    source="iam",
                    severity="MEDIUM",
                    title=f"IAM user '{uname}' has no MFA enabled",
                    detail={"username": uname, "reason": "Console access without MFA is a security risk."},
                ))
    except Exception:
        pass

    return findings


def collect_s3(session):
    findings = []
    s3 = session.client("s3")

    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except Exception:
        return findings

    for bucket in buckets:
        name = bucket["Name"]
        try:
            block = s3.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration", {})
            if not all([
                block.get("BlockPublicAcls"),
                block.get("IgnorePublicAcls"),
                block.get("BlockPublicPolicy"),
                block.get("RestrictPublicBuckets"),
            ]):
                findings.append(_make_finding(
                    source="s3",
                    severity="HIGH",
                    title=f"S3 bucket '{name}' has public access enabled",
                    detail={"bucket": name, "block_config": block},
                ))
        except Exception:
            findings.append(_make_finding(
                source="s3",
                severity="HIGH",
                title=f"S3 bucket '{name}' has no public access block configured",
                detail={"bucket": name},
            ))

    return findings


def collect_all():
    session = get_aws_session()
    all_findings = []

    all_findings.extend(collect_guardduty(session))
    all_findings.extend(collect_cloudtrail(session))
    all_findings.extend(collect_security_groups(session))
    all_findings.extend(collect_iam(session))
    all_findings.extend(collect_s3(session))

    return all_findings
