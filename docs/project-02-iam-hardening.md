# Project 2: IAM hardening and policy audit

Second project in my cloud security lab. Project 1 locked down the network. This one locks down who can do what in the account, and adds a Python script that audits IAM and reports anything risky.

The idea was least privilege everywhere: every role only gets what it needs, there's a hard ceiling on top of that in case a policy is too generous, and there's a way to prove it all instead of just saying it. To test the audit properly I also seeded some deliberately bad IAM into the account so there was something real to find.

## Architecture

![architecture](../diagrams/project-02-iam-architecture.png)

* **Password policy**: 14+ characters, all character types, can't reuse the last 24 (CIS 1.8 and 1.9). No forced expiry, since NIST now says that makes passwords weaker.
* **IAM Access Analyzer**: account level, flags anything that can be reached from outside the account. Free.
* **Permissions boundary**: a ceiling on every role in the lab. Even if a role's own policy is too broad, it can't go past this.
* **Security auditor role**: read only (SecurityAudit). Only my admin user can assume it, only with MFA, for 1 hour max. The audit script runs as this role.
* **App role and instance profile**: for the app servers from Project 1. Can read its own config from Parameter Store, write to its own log group, and be reached through Session Manager. No SSH keys needed.
* **Seeded misconfigurations**: a user with full admin as an inline policy, a policy with service wildcards and `iam:PassRole` on everything, and a role any AWS account can try to assume. None of them can actually be used (no password, no keys, deny-all policy on the role).
* **`scripts/iam_audit.py`**: read only boto3 script that checks the account and saves a JSON and Markdown report.

## Tools

Terraform, AWS CLI, IAM, IAM Access Analyzer, STS, Systems Manager Parameter Store, CloudWatch Logs, Python, boto3

## Security decisions

* **The boundary does the heavy lifting.** It keeps every lab role in Sydney, stops them creating users, access keys or passwords, stops them creating a new role without the same boundary (a common way to escalate), stops them removing or editing the boundary, and stops them switching off CloudTrail, Config, GuardDuty, flow logs or Access Analyzer.
* **No long lived credentials.** I use `aws login` for temporary credentials instead of access keys, and the boundary blocks any lab role from creating new ones.
* **The auditor can only be assumed by me, with MFA.** The trust policy names my user exactly instead of trusting the whole account.
* **App role scoped to its own resources.** Parameter Store access is limited to `/cloud-security-lab/app/*` and logging to its own log group. Trust is limited to EC2 in my own account (`aws:SourceAccount`).
* **The audit script is read only.** It can't change anything, so it's safe to run any time and later in CI.

## What the audit checks

| Area | Checks |
|---|---|
| Root | MFA on, no access keys, recent root sign in |
| Password policy | exists, length 14+, reuse prevention 24 |
| Users | console access without MFA, old or unused access keys, more than one key, policies attached directly instead of through groups |
| Policies | full admin (`*` on `*`), service wildcards like `s3:*`, `NotAction` allows, privilege escalation actions like `iam:PassRole` on every resource |
| Roles | trust open to anyone, trust to other accounts without an ExternalId, no MFA on assume, unused roles, missing permissions boundary |
| Access Analyzer | analyzer exists, any active external access findings |

Each finding gets a severity and a CIS reference where there is one. `--redact` hides the account ID in saved reports, and `--fail-on high` exits with an error code so it can block a CI pipeline (Project 6).

A redacted sample report is in [reports/sample](../reports/sample).

## Running it

```powershell
aws login
aws configure export-credentials --format powershell | Invoke-Expression
pip install -r scripts\requirements.txt
terraform init
terraform apply -target="module.iam"

$role = (terraform output -json iam | ConvertFrom-Json).auditor_role_arn
python scripts\iam_audit.py --role-arn $role
```

`-target` deploys just the IAM part so I don't pay for the NAT gateway from Project 1 when I don't need it. Then `terraform destroy` at the end.

## Screenshots

Before deploying, the audit found no password policy and no Access Analyzer:

![baseline](images/project-02/01-baseline-audit.png)

Plan came out at 17 resources:

![plan](images/project-02/02-plan.png)

Password policy in the console:

![password policy](images/project-02/04-password-policy.png)

Auditor role trust policy. Only my user, only with MFA:

![trust policy](images/project-02/05-auditor-trust-policy.png)

The boundary is attached to all 3 lab roles:

![boundary attached](images/project-02/07-boundary-attached.png)

Access Analyzer flagged the open trust role on its own:

![access analyzer](images/project-02/08-access-analyzer-finding.png)

Audit run as the auditor role. Everything it flags HIGH is a seeded misconfiguration, so the real account setup is clean:

![audit](images/project-02/09-audit-as-auditor-role.png)

More in [images/project-02](images/project-02).

## Proving the boundary works

The auditor role has SecurityAudit, which allows `ec2:DescribeInstances` in any region. So I assumed the role and ran the same command twice. In Sydney it worked. In us-east-1 it was blocked, and AWS said exactly why:

![boundary test](images/project-02/10b-boundary-test-us-east-1-denied.png)

> explicit deny in a permissions boundary

Same role, same permission, different region. The only thing stopping it is the boundary.

## Something I didn't expect

**My own audit flagged my own security control.** The first run as the auditor role marked the permissions boundary as HIGH, "full admin, not attached to anything". The boundary does start with `Allow *` on `*`, because a boundary is a ceiling, not a grant. It never gives anything on its own, and the denies under it do the real work. It also wasn't "not attached". AWS counts boundary use separately from normal policy attachments. I changed the script to recognise policies used only as boundaries and report them as INFO instead.

![false positive](images/project-02/troubleshooting/t1-boundary-false-positive.png)

**The console's summary view made the boundary look worse than it is.** It showed "Explicit deny (487 of 497 services)", which reads like it blocks almost everything. That's the region deny, and it only applies outside Sydney. The summary doesn't show conditions. The JSON does:

![summary view](images/project-02/06a-boundary-summary-view.png)
![json](images/project-02/06b-boundary-json-region-deny.png)

**Access Analyzer and my script agreed.** Both independently flagged the open trust role, which was a good check that the script's trust policy logic was right.

## Problems I ran into

**Expired credentials again.** Same as Project 1. Old exported credentials were still loaded in PowerShell, so the CLI and boto3 kept using them and failed with "refreshed credentials are still expired". Clearing the `AWS_*` environment variables, running `aws login` again and re-exporting fixed it.

![expired credentials](images/project-02/troubleshooting/t2-expired-credentials.png)

**I wasn't sure the MFA condition would work with `aws login`.** I put it in expecting I might have to turn it off. It worked: the `aws login` session counts as an MFA session, so the auditor role assumed fine.

**Pasting several commands at once joined them into one line** and the script got the next command as arguments. Running them one at a time fixed it.

## What I learned

Least privilege isn't just writing small policies. It's layers: the role's own policy, a boundary that caps it no matter what, trust policies that control who can even get in, and something that checks all of it. Building the audit taught me what risky IAM actually looks like (wildcards, PassRole, open trust) and why each one matters. The false positive taught me that a security tool has to understand context, or people start ignoring it.

## What I'd do next

* Move my own admin access to IAM Identity Center so there are no IAM users left at all
* Run the audit on a schedule with Lambda and send HIGH findings to SNS (Project 4)
* Add the audit to the CI pipeline with `--fail-on high` (Project 6)
* Turn on Access Analyzer's unused access findings (paid) to find permissions roles never use
* Use AWS Organizations SCPs as an account wide ceiling instead of per role boundaries (Project 8)
