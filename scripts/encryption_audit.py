#!/usr/bin/env python3
"""
Encryption audit for the Cloud Security Lab (Project 3).

Read only. Checks that data is encrypted at rest and in transit across KMS,
EBS, S3, RDS, load balancers and CloudWatch Logs, then writes a JSON and
Markdown report. Same options and output as iam_audit.py.

Usage:
    python scripts/encryption_audit.py
    python scripts/encryption_audit.py --role-arn arn:aws:iam::123456789012:role/cloud-security-lab-security-auditor
    python scripts/encryption_audit.py --redact --fail-on high
"""

import argparse
import datetime as dt
import json
import os
import sys

import boto3
from botocore.exceptions import ClientError

SEVERITIES = ["HIGH", "MEDIUM", "LOW", "INFO"]

# Load balancer TLS policies that still allow TLS 1.0 or 1.1.
WEAK_TLS_POLICIES = (
    "ELBSecurityPolicy-2016-08",
    "ELBSecurityPolicy-2015-05",
    "ELBSecurityPolicy-TLS-1-0-2015-04",
    "ELBSecurityPolicy-TLS-1-1-2017-01",
    "ELBSecurityPolicy-FS-2018-06",
    "ELBSecurityPolicy-FS-1-1-2019-08",
    "ELBSecurityPolicy-TLS13-1-0-2021-06",
    "ELBSecurityPolicy-TLS13-1-1-2021-06",
)


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def code(e):
    return e.response["Error"]["Code"]


class EncryptionAudit:
    def __init__(self, session):
        self.session = session
        self.region = session.region_name
        self.findings = []
        self.account_id = session.client("sts").get_caller_identity()["Account"]
        self.aws_managed_keys = set()

    def add(self, severity, check, resource, detail, cis=""):
        self.findings.append({
            "severity": severity,
            "check": check,
            "resource": resource,
            "detail": detail,
            "cis": cis,
        })

    def run(self):
        steps = [
            ("KMS keys", self.check_kms),
            ("EBS", self.check_ebs),
            ("S3 buckets", self.check_s3),
            ("RDS", self.check_rds),
            ("load balancers", self.check_elb),
            ("CloudWatch log groups", self.check_logs),
        ]
        for name, step in steps:
            print(f"  checking {name}...")
            try:
                step()
            except ClientError as e:
                self.add("INFO", "Audit error", name, f"Could not run this check: {code(e)}")
            except Exception as e:  # keep going so one bad check doesn't lose the whole report
                self.add("INFO", "Audit error", name, f"Check crashed: {type(e).__name__}: {e}")
        order = {s: i for i, s in enumerate(SEVERITIES)}
        self.findings.sort(key=lambda f: (order[f["severity"]], f["check"], f["resource"]))
        return self.findings

    def is_aws_managed(self, key_id):
        """True if the key is an AWS managed key (aws/s3, aws/ebs...) rather than one of ours."""
        if not key_id:
            return True
        if "alias/aws/" in key_id:
            return True
        return key_id.split("/")[-1] in self.aws_managed_keys

    # --- KMS ----------------------------------------------------------------
    def check_kms(self):
        kms = self.session.client("kms")
        aliases = {}
        for page in kms.get_paginator("list_aliases").paginate():
            for a in page["Aliases"]:
                if a.get("TargetKeyId"):
                    aliases.setdefault(a["TargetKeyId"], a["AliasName"])

        for page in kms.get_paginator("list_keys").paginate():
            for k in page["Keys"]:
                meta = kms.describe_key(KeyId=k["KeyId"])["KeyMetadata"]
                name = aliases.get(k["KeyId"], k["KeyId"])
                if meta.get("KeyManager") == "AWS":
                    self.aws_managed_keys.add(k["KeyId"])
                    continue
                state = meta.get("KeyState")
                if state == "PendingDeletion":
                    self.add("INFO", "KMS key pending deletion", name,
                             f"Scheduled for deletion on {meta.get('DeletionDate')}")
                    continue
                if state != "Enabled":
                    continue
                symmetric = meta.get("KeySpec", "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT"
                if symmetric and meta.get("Origin") == "AWS_KMS":
                    rotation = kms.get_key_rotation_status(KeyId=k["KeyId"])["KeyRotationEnabled"]
                    if not rotation:
                        self.add("MEDIUM", "KMS key rotation", name, "Automatic key rotation is off", "3.6")

    # --- EBS ----------------------------------------------------------------
    def check_ebs(self):
        ec2 = self.session.client("ec2")
        if not ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]:
            self.add("MEDIUM", "EBS default encryption", self.region,
                     "New EBS volumes are not encrypted by default", "2.2.1")
        else:
            try:
                key = ec2.get_ebs_default_kms_key_id().get("KmsKeyId", "")
            except Exception:
                key = None
            if key is not None and self.is_aws_managed(key):
                self.add("INFO", "EBS default key", self.region,
                         "Default encryption uses the AWS managed key (aws/ebs), not a customer managed key")

        for page in ec2.get_paginator("describe_volumes").paginate():
            for v in page["Volumes"]:
                name = v["VolumeId"]
                if not v.get("Encrypted"):
                    attached = ", ".join(a["InstanceId"] for a in v.get("Attachments", [])) or "not attached"
                    self.add("HIGH", "Unencrypted EBS volume", name, f"Volume is not encrypted ({attached})")
                elif self.is_aws_managed(v.get("KmsKeyId")):
                    self.add("LOW", "EBS volume key", name, "Encrypted with the AWS managed key, not a customer managed key")

        for page in ec2.get_paginator("describe_snapshots").paginate(OwnerIds=["self"]):
            for s in page["Snapshots"]:
                if not s.get("Encrypted"):
                    self.add("HIGH", "Unencrypted EBS snapshot", s["SnapshotId"], "Snapshot is not encrypted")

    # --- S3 -----------------------------------------------------------------
    def check_s3(self):
        s3 = self.session.client("s3")
        for b in s3.list_buckets().get("Buckets", []):
            name = b["Name"]
            try:
                self.check_bucket(s3, name)
            except ClientError as e:
                self.add("INFO", "S3 check skipped", name, f"Could not read bucket settings: {code(e)}")

    def check_bucket(self, s3, name):
        location = s3.get_bucket_location(Bucket=name).get("LocationConstraint") or "us-east-1"
        if location != self.region:
            # The lab's permissions boundary keeps the auditor in one region.
            regional = self.session.client("s3", region_name=location)
        else:
            regional = s3

        # Encryption at rest.
        try:
            rules = regional.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"]
            default = rules[0]["ApplyServerSideEncryptionByDefault"]
            algo = default.get("SSEAlgorithm")
            if algo == "AES256":
                self.add("LOW", "S3 encryption key", name,
                         "Uses SSE-S3 (AWS owned key). No control over the key or audit trail of its use")
            elif algo in ("aws:kms", "aws:kms:dsse"):
                if self.is_aws_managed(default.get("KMSMasterKeyID")):
                    self.add("LOW", "S3 encryption key", name, "Uses the AWS managed key (aws/s3), not a customer managed key")
                elif not rules[0].get("BucketKeyEnabled"):
                    self.add("INFO", "S3 bucket key", name, "SSE-KMS without a bucket key. Every object costs a KMS call")
        except ClientError as e:
            if code(e) == "ServerSideEncryptionConfigurationNotFoundError":
                self.add("HIGH", "S3 encryption", name, "No default encryption configured")
            else:
                raise

        # Encryption in transit.
        secure_only = False
        try:
            policy = json.loads(regional.get_bucket_policy(Bucket=name)["Policy"])
            for stmt in as_list(policy.get("Statement")):
                if stmt.get("Effect") != "Deny":
                    continue
                cond = stmt.get("Condition", {}).get("Bool", {})
                if str(cond.get("aws:SecureTransport", "")).lower() == "false":
                    secure_only = True
        except ClientError as e:
            if code(e) != "NoSuchBucketPolicy":
                raise
        if not secure_only:
            self.add("MEDIUM", "S3 HTTPS only", name, "Bucket policy does not deny plain HTTP requests", "2.1.1")

        # Public access.
        try:
            block = regional.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            if not all(block.values()):
                self.add("MEDIUM", "S3 public access block", name, "Block Public Access is not fully on", "2.1.4")
        except ClientError as e:
            if code(e) == "NoSuchPublicAccessBlockConfiguration":
                self.add("MEDIUM", "S3 public access block", name, "No Block Public Access settings on the bucket", "2.1.4")
            else:
                raise

    # --- RDS ----------------------------------------------------------------
    def check_rds(self):
        rds = self.session.client("rds")
        for page in rds.get_paginator("describe_db_instances").paginate():
            for db in page["DBInstances"]:
                name = db["DBInstanceIdentifier"]
                if not db.get("StorageEncrypted"):
                    self.add("HIGH", "RDS encryption", name, "Database storage is not encrypted", "2.3.1")
                elif self.is_aws_managed(db.get("KmsKeyId")):
                    self.add("LOW", "RDS encryption key", name, "Encrypted with the AWS managed key (aws/rds)")
                if db.get("PubliclyAccessible"):
                    self.add("HIGH", "RDS public access", name, "Database is publicly accessible", "2.3.3")

                engine = db.get("Engine", "")
                wanted = {"postgres": ("rds.force_ssl", "1"),
                          "mysql": ("require_secure_transport", "1"),
                          "mariadb": ("require_secure_transport", "1")}.get(engine)
                if not wanted:
                    continue
                for group in db.get("DBParameterGroups", []):
                    value = self.db_parameter(rds, group["DBParameterGroupName"], wanted[0])
                    if str(value).upper() not in (wanted[1], "ON", "TRUE"):
                        self.add("MEDIUM", "RDS SSL", name,
                                 f"{wanted[0]} is {value or 'not set'}, so unencrypted connections are allowed")

    @staticmethod
    def db_parameter(rds, group, param):
        for page in rds.get_paginator("describe_db_parameters").paginate(DBParameterGroupName=group):
            for p in page["Parameters"]:
                if p["ParameterName"] == param:
                    return p.get("ParameterValue")
        return None

    # --- Load balancers -----------------------------------------------------
    def check_elb(self):
        elb = self.session.client("elbv2")
        for page in elb.get_paginator("describe_load_balancers").paginate():
            for lb in page["LoadBalancers"]:
                name = lb["LoadBalancerName"]
                listeners = elb.describe_listeners(LoadBalancerArn=lb["LoadBalancerArn"])["Listeners"]
                for li in listeners:
                    port, proto = li.get("Port"), li.get("Protocol")
                    if proto in ("HTTP", "TCP"):
                        redirects = any(
                            a.get("Type") == "redirect" and a.get("RedirectConfig", {}).get("Protocol") == "HTTPS"
                            for a in li.get("DefaultActions", [])
                        )
                        if not redirects and proto == "HTTP":
                            self.add("MEDIUM", "Unencrypted listener", f"{name}:{port}",
                                     "HTTP listener serves traffic instead of redirecting to HTTPS")
                    elif proto in ("HTTPS", "TLS"):
                        policy = li.get("SslPolicy", "")
                        if policy in WEAK_TLS_POLICIES:
                            self.add("MEDIUM", "Weak TLS policy", f"{name}:{port}",
                                     f"{policy} still allows TLS 1.0 or 1.1")

    # --- CloudWatch Logs ----------------------------------------------------
    def check_logs(self):
        logs = self.session.client("logs")
        for page in logs.get_paginator("describe_log_groups").paginate():
            for g in page["logGroups"]:
                if not g.get("kmsKeyId"):
                    self.add("LOW", "Log group encryption", g["logGroupName"],
                             "Not encrypted with a customer managed KMS key")


# -----------------------------------------------------------------------------
# Output (same format as iam_audit.py)
# -----------------------------------------------------------------------------
def redact(text, account_id):
    return text.replace(account_id, "<account-id>")


def to_markdown(findings, account_id, generated):
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    lines = [
        "# Encryption audit report",
        "",
        f"Account: `{account_id}`  ",
        f"Run at: {generated}",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    lines += [f"| {s} | {counts[s]} |" for s in SEVERITIES]
    lines += ["", "## Findings", "", "| Severity | Check | Resource | Detail | CIS |", "|---|---|---|---|---|"]
    for f in findings:
        detail = f["detail"].replace("|", "\\|")
        lines.append(f"| {f['severity']} | {f['check']} | `{f['resource']}` | {detail} | {f['cis']} |")
    return "\n".join(lines) + "\n"


def print_table(findings):
    if not findings:
        print("\nNo findings.")
        return
    width = max(len(f["resource"]) for f in findings)
    width = min(max(width, 8), 55)
    print()
    for f in findings:
        res = f["resource"] if len(f["resource"]) <= width else f["resource"][: width - 3] + "..."
        print(f"[{f['severity']:<6}] {res:<{width}}  {f['check']}: {f['detail']}")
    counts = ", ".join(f"{s} {sum(1 for f in findings if f['severity'] == s)}" for s in SEVERITIES)
    print(f"\nTotal {len(findings)} findings ({counts})")


def main():
    parser = argparse.ArgumentParser(description="Read only encryption audit (Cloud Security Lab, Project 3)")
    parser.add_argument("--profile", help="AWS CLI profile to use")
    parser.add_argument("--region", default="ap-southeast-2")
    parser.add_argument("--role-arn", help="Assume this role first (the security auditor role)")
    parser.add_argument("--output-dir", default="reports")
    parser.add_argument("--redact", action="store_true", help="Hide the account ID in the saved reports")
    parser.add_argument("--fail-on", choices=["high", "medium", "never"], default="never",
                        help="Exit with code 2 if findings at this level or above exist (for CI)")
    args = parser.parse_args()

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    if args.role_arn:
        creds = session.client("sts").assume_role(
            RoleArn=args.role_arn, RoleSessionName="encryption-audit", DurationSeconds=3600
        )["Credentials"]
        session = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=args.region,
        )

    identity = session.client("sts").get_caller_identity()
    print(f"Running encryption audit as {identity['Arn']}")

    audit = EncryptionAudit(session)
    findings = audit.run()
    print_table(findings)

    generated = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    os.makedirs(args.output_dir, exist_ok=True)

    report = {"account": audit.account_id, "generated": generated, "findings": findings}
    json_text = json.dumps(report, indent=2, default=str)
    md_text = to_markdown(findings, audit.account_id, generated)
    if args.redact:
        json_text = redact(json_text, audit.account_id)
        md_text = redact(md_text, audit.account_id)

    json_path = os.path.join(args.output_dir, f"encryption-audit-{stamp}.json")
    md_path = os.path.join(args.output_dir, f"encryption-audit-{stamp}.md")
    with open(json_path, "w", encoding="utf-8") as fh:
        fh.write(json_text)
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(md_text)
    print(f"Reports saved: {json_path}, {md_path}")

    levels = {"high": {"HIGH"}, "medium": {"HIGH", "MEDIUM"}, "never": set()}[args.fail_on]
    if any(f["severity"] in levels for f in findings):
        sys.exit(2)


if __name__ == "__main__":
    main()
