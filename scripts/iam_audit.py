#!/usr/bin/env python3
"""
IAM audit for the Cloud Security Lab (Project 2).

Read only. Checks an AWS account's IAM setup against least privilege and the
CIS AWS Foundations Benchmark, then writes a JSON and Markdown report.

Usage:
    python scripts/iam_audit.py
    python scripts/iam_audit.py --role-arn arn:aws:iam::123456789012:role/cloud-security-lab-security-auditor
    python scripts/iam_audit.py --redact --fail-on high
"""

import argparse
import csv
import datetime as dt
import io
import json
import os
import re
import sys
import time
import urllib.parse

import boto3
from botocore.exceptions import ClientError

SEVERITIES = ["HIGH", "MEDIUM", "LOW", "INFO"]

# IAM actions that let someone give themselves more access. If any of these
# are allowed on every resource with no condition, that's privilege escalation.
ESCALATION_ACTIONS = {
    "iam:passrole",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:attachgrouppolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:putgrouppolicy",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
    "iam:updateassumerolepolicy",
    "iam:addusertogroup",
}

# Service wildcards that are worse than the rest.
SENSITIVE_SERVICES = {"iam", "sts", "kms", "organizations", "cloudtrail", "config"}


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------
def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def load_doc(doc):
    """boto3 normally decodes policy documents, but not always."""
    if isinstance(doc, str):
        return json.loads(urllib.parse.unquote(doc))
    return doc


def parse_time(value):
    if not value or value in ("N/A", "no_information", "not_supported"):
        return None
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def days_since(when, now):
    return None if when is None else (now - when).days


# -----------------------------------------------------------------------------
# Policy analysis
# -----------------------------------------------------------------------------
def analyse_policy(doc):
    """Return a list of (severity, problem) for one identity policy document."""
    problems = []
    for stmt in as_list(load_doc(doc).get("Statement")):
        if stmt.get("Effect") != "Allow":
            continue

        resources = as_list(stmt.get("Resource")) or ["*"]
        all_resources = "*" in resources
        has_condition = bool(stmt.get("Condition"))

        if "NotAction" in stmt:
            problems.append(("MEDIUM", "Allow with NotAction grants everything except a short list"))
            continue

        actions = [a.lower() for a in as_list(stmt.get("Action"))]

        if "*" in actions and all_resources:
            problems.append(("HIGH", "Full admin: Action \"*\" on Resource \"*\""))
            continue

        for action in actions:
            if action.endswith(":*") and all_resources:
                service = action.split(":")[0]
                sev = "HIGH" if service in SENSITIVE_SERVICES else "MEDIUM"
                problems.append((sev, f"Service wildcard {action} on every resource"))

        if all_resources and not has_condition:
            risky = sorted(a for a in actions if a in ESCALATION_ACTIONS)
            if risky:
                problems.append(("HIGH", "Privilege escalation possible: " + ", ".join(risky) + " on every resource"))

    return problems


def analyse_trust(doc, account_id):
    """Return a list of (severity, problem) for a role trust policy."""
    problems = []
    for stmt in as_list(load_doc(doc).get("Statement")):
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal", {})
        conditions = json.dumps(stmt.get("Condition", {})).lower()

        if principal == "*":
            aws_principals = ["*"]
        else:
            aws_principals = as_list(principal.get("AWS")) if isinstance(principal, dict) else []

        for p in aws_principals:
            if p == "*":
                if conditions in ("{}", "null"):
                    problems.append(("HIGH", "Any AWS account in the world can assume this role"))
                else:
                    problems.append(("MEDIUM", "Wildcard principal, only limited by conditions"))
                continue

            match = re.search(r"(\d{12})", p)
            other_account = match.group(1) if match else p
            if other_account != account_id and "sts:externalid" not in conditions:
                problems.append(("MEDIUM", f"Trusts another account ({other_account}) with no ExternalId"))

        if aws_principals and "*" not in aws_principals and "multifactorauthpresent" not in conditions:
            if all(re.search(account_id, p) for p in aws_principals):
                problems.append(("LOW", "Role can be assumed without MFA"))
    return problems


# -----------------------------------------------------------------------------
# The audit
# -----------------------------------------------------------------------------
class IamAudit:
    def __init__(self, session, key_max_age, unused_days):
        self.iam = session.client("iam")
        self.session = session
        self.key_max_age = key_max_age
        self.unused_days = unused_days
        self.now = dt.datetime.now(dt.timezone.utc)
        self.findings = []
        self.account_id = session.client("sts").get_caller_identity()["Account"]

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
            ("root account", self.check_root),
            ("password policy", self.check_password_policy),
            ("users and credentials", self.check_users),
            ("policies and roles", self.check_authorization_details),
            ("access analyzer", self.check_access_analyzer),
        ]
        for name, step in steps:
            print(f"  checking {name}...")
            try:
                step()
            except ClientError as e:
                self.add("INFO", "Audit error", name, f"Could not run this check: {e.response['Error']['Code']}")
            except Exception as e:  # keep going so one bad check doesn't lose the whole report
                self.add("INFO", "Audit error", name, f"Check crashed: {type(e).__name__}: {e}")
        order = {s: i for i, s in enumerate(SEVERITIES)}
        self.findings.sort(key=lambda f: (order[f["severity"]], f["check"], f["resource"]))
        return self.findings

    # --- credential report --------------------------------------------------
    def credential_report(self):
        if hasattr(self, "_cred_report"):
            return self._cred_report
        for _ in range(20):
            state = self.iam.generate_credential_report()["State"]
            if state == "COMPLETE":
                break
            time.sleep(2)
        content = self.iam.get_credential_report()["Content"]
        if isinstance(content, bytes):
            content = content.decode("utf-8")
        self._cred_report = list(csv.DictReader(io.StringIO(content)))
        return self._cred_report

    # --- checks -------------------------------------------------------------
    def check_root(self):
        summary = self.iam.get_account_summary()["SummaryMap"]
        if summary.get("AccountMFAEnabled", 0) != 1:
            self.add("HIGH", "Root MFA", "root", "Root user has no MFA", "1.5")
        if summary.get("AccountAccessKeysPresent", 0) != 0:
            self.add("HIGH", "Root access keys", "root", "Root user has access keys", "1.4")

        root = next((r for r in self.credential_report() if r["user"] == "<root_account>"), None)
        if root:
            last = parse_time(root.get("password_last_used"))
            age = days_since(last, self.now)
            if age is not None and age < 7:
                self.add("LOW", "Root usage", "root",
                         f"Root user signed in {age} day(s) ago. Use it only for tasks that need it", "1.7")

    def check_password_policy(self):
        try:
            pol = self.iam.get_account_password_policy()["PasswordPolicy"]
        except ClientError as e:
            if e.response["Error"]["Code"] == "NoSuchEntity":
                self.add("MEDIUM", "Password policy", "account", "No account password policy set", "1.8")
                return
            raise
        if pol.get("MinimumPasswordLength", 0) < 14:
            self.add("MEDIUM", "Password policy", "account",
                     f"Minimum length is {pol.get('MinimumPasswordLength')}, should be 14+", "1.8")
        if pol.get("PasswordReusePrevention", 0) < 24:
            self.add("LOW", "Password policy", "account",
                     f"Reuse prevention is {pol.get('PasswordReusePrevention', 0)}, should be 24", "1.9")

    def check_users(self):
        for row in self.credential_report():
            user = row["user"]
            if user == "<root_account>":
                continue

            has_password = row.get("password_enabled") == "true"
            if has_password and row.get("mfa_active") != "true":
                self.add("HIGH", "User MFA", user, "Console password but no MFA", "1.10")

            if has_password:
                last_login = parse_time(row.get("password_last_used"))
                idle = days_since(last_login, self.now)
                if last_login is None:
                    created = parse_time(row.get("user_creation_time"))
                    if days_since(created, self.now) and days_since(created, self.now) > self.unused_days:
                        self.add("LOW", "Unused password", user, "Console password has never been used", "1.12")
                elif idle > self.unused_days:
                    self.add("LOW", "Unused password", user, f"No console sign in for {idle} days", "1.12")

            active_keys = 0
            for n in ("1", "2"):
                if row.get(f"access_key_{n}_active") != "true":
                    continue
                active_keys += 1
                rotated = parse_time(row.get(f"access_key_{n}_last_rotated"))
                used = parse_time(row.get(f"access_key_{n}_last_used_date"))
                age = days_since(rotated, self.now)

                self.add("LOW", "Long lived access key", f"{user} (key {n})",
                         "Active access key. Prefer short lived credentials (aws login / IAM Identity Center)")
                if age is not None and age > self.key_max_age:
                    self.add("MEDIUM", "Old access key", f"{user} (key {n})",
                             f"Key is {age} days old, rotate every {self.key_max_age}", "1.14")
                if used is None and age is not None and age > self.unused_days:
                    self.add("MEDIUM", "Unused access key", f"{user} (key {n})",
                             f"Key has never been used and is {age} days old", "1.12")
                elif used is not None and days_since(used, self.now) > self.unused_days:
                    self.add("MEDIUM", "Unused access key", f"{user} (key {n})",
                             f"Key not used for {days_since(used, self.now)} days", "1.12")
            if active_keys > 1:
                self.add("LOW", "Multiple access keys", user, "More than one active access key", "1.13")

    def check_authorization_details(self):
        paginator = self.iam.get_paginator("get_account_authorization_details")
        users, roles, groups, policies = [], [], [], []
        for page in paginator.paginate():
            users += page.get("UserDetailList", [])
            roles += page.get("RoleDetailList", [])
            groups += page.get("GroupDetailList", [])
            policies += page.get("Policies", [])

        # Users: policies should come from groups, not be attached directly.
        for u in users:
            name = u["UserName"]
            inline = u.get("UserPolicyList", [])
            attached = u.get("AttachedManagedPolicies", [])
            if inline or attached:
                names = [p["PolicyName"] for p in inline + attached]
                self.add("MEDIUM", "Policy attached to user", name,
                         "Permissions attached directly instead of through a group: " + ", ".join(names), "1.15")
            for p in attached:
                if p["PolicyName"] == "AdministratorAccess":
                    self.add("INFO", "Admin user", name, "Has AdministratorAccess")
            for p in inline:
                for sev, problem in analyse_policy(p["PolicyDocument"]):
                    self.add(sev, "Over broad inline policy", f"{name} / {p['PolicyName']}", problem)

        for g in groups:
            for p in g.get("GroupPolicyList", []):
                for sev, problem in analyse_policy(p["PolicyDocument"]):
                    self.add(sev, "Over broad inline policy", f"group {g['GroupName']} / {p['PolicyName']}", problem)

        # Customer managed policies (only the version in use).
        for pol in policies:
            if ":aws:policy/" in pol["Arn"]:
                continue
            # A permissions boundary only caps what a role can do, it never grants
            # anything. An Allow * ceiling with denies on top is the normal pattern,
            # so don't flag policies that are only ever used as boundaries.
            used_as_boundary = pol.get("PermissionsBoundaryUsageCount", 0)
            if used_as_boundary and not pol.get("AttachmentCount", 0):
                self.add("INFO", "Permissions boundary", pol.get("PolicyName") or pol["Arn"].split("/")[-1],
                         f"Used as a permissions boundary on {used_as_boundary} identities (not checked as a grant)")
                continue
            default = next((v for v in pol.get("PolicyVersionList", []) if v.get("IsDefaultVersion")), None)
            if not default:
                continue
            problems = analyse_policy(default["Document"])
            for sev, problem in problems:
                attached = pol.get("AttachmentCount", 0)
                note = "" if attached else " (not attached to anything)"
                name = pol.get("PolicyName") or pol["Arn"].split("/")[-1]
                self.add(sev, "Over broad managed policy", name, problem + note)

        # Roles.
        for r in roles:
            name = r["RoleName"]
            if r.get("Path", "").startswith("/aws-service-role/"):
                continue

            for sev, problem in analyse_trust(r["AssumeRolePolicyDocument"], self.account_id):
                self.add(sev, "Risky trust policy", name, problem)

            for p in r.get("RolePolicyList", []):
                for sev, problem in analyse_policy(p["PolicyDocument"]):
                    self.add(sev, "Over broad inline policy", f"{name} / {p['PolicyName']}", problem)

            for p in r.get("AttachedManagedPolicies", []):
                if p["PolicyName"] == "AdministratorAccess":
                    self.add("MEDIUM", "Admin role", name, "Role has AdministratorAccess")

            if not r.get("PermissionsBoundary"):
                self.add("INFO", "No permissions boundary", name, "Role has no permissions boundary")

            created = parse_time(r.get("CreateDate"))
            last_used = parse_time((r.get("RoleLastUsed") or {}).get("LastUsedDate"))
            if days_since(created, self.now) is not None and days_since(created, self.now) > self.unused_days:
                if last_used is None:
                    self.add("LOW", "Unused role", name, "Role has never been used")
                elif days_since(last_used, self.now) > self.unused_days:
                    self.add("LOW", "Unused role", name, f"Role not used for {days_since(last_used, self.now)} days")

    def check_access_analyzer(self):
        aa = self.session.client("accessanalyzer")
        analyzers = [a for a in aa.list_analyzers().get("analyzers", []) if a.get("status") == "ACTIVE"]
        if not analyzers:
            self.add("MEDIUM", "Access Analyzer", self.session.region_name,
                     "No active IAM Access Analyzer in this region", "1.20")
            return
        for analyzer in analyzers:
            paginator = aa.get_paginator("list_findings")
            pages = paginator.paginate(analyzerArn=analyzer["arn"], filter={"status": {"eq": ["ACTIVE"]}})
            for page in pages:
                for f in page.get("findings", []):
                    who = f.get("principal", {})
                    who = ", ".join(f"{k}={v}" for k, v in who.items()) or "external principal"
                    self.add("HIGH", "External access", f.get("resource", "?"),
                             f"Access Analyzer: {f.get('resourceType')} reachable by {who}")


# -----------------------------------------------------------------------------
# Output
# -----------------------------------------------------------------------------
def redact(text, account_id):
    return text.replace(account_id, "<account-id>")


def to_markdown(findings, account_id, generated):
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    lines = [
        "# IAM audit report",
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
    parser = argparse.ArgumentParser(description="Read only IAM audit (Cloud Security Lab, Project 2)")
    parser.add_argument("--profile", help="AWS CLI profile to use")
    parser.add_argument("--region", default="ap-southeast-2")
    parser.add_argument("--role-arn", help="Assume this role first (the security auditor role)")
    parser.add_argument("--key-max-age", type=int, default=90, help="Max access key age in days")
    parser.add_argument("--unused-days", type=int, default=45, help="Days before a credential counts as unused")
    parser.add_argument("--output-dir", default="reports")
    parser.add_argument("--redact", action="store_true", help="Hide the account ID in the saved reports")
    parser.add_argument("--fail-on", choices=["high", "medium", "never"], default="never",
                        help="Exit with code 2 if findings at this level or above exist (for CI)")
    args = parser.parse_args()

    session = boto3.Session(profile_name=args.profile, region_name=args.region)

    if args.role_arn:
        creds = session.client("sts").assume_role(
            RoleArn=args.role_arn, RoleSessionName="iam-audit", DurationSeconds=3600
        )["Credentials"]
        session = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=args.region,
        )

    identity = session.client("sts").get_caller_identity()
    print(f"Running IAM audit as {identity['Arn']}")

    audit = IamAudit(session, args.key_max_age, args.unused_days)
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

    json_path = os.path.join(args.output_dir, f"iam-audit-{stamp}.json")
    md_path = os.path.join(args.output_dir, f"iam-audit-{stamp}.md")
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
