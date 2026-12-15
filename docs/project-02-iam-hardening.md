# Project 2: IAM hardening and policy audit

Second project in my cloud security lab. Project 1 was the network. This one is about who can do what in the account. I set up IAM with least privilege using Terraform, then wrote a Python script that audits the account and reports anything risky.

To test the script properly I also added some deliberately bad IAM to the account, so it had real problems to find.

## Architecture

![architecture](../diagrams/project-02-iam-architecture.png)

* Password policy: at least 14 characters, needs upper and lower case, numbers and symbols, and can't reuse the last 24 passwords (CIS 1.8 and 1.9). I didn't set an expiry because NIST now recommends against forcing password changes.
* IAM Access Analyzer for the account. It flags anything that can be reached from outside the account. It's free.
* A permissions boundary on every role in the lab. It sets the most a role can ever do, even if its own policy gives it more.
* A security auditor role. Read only (SecurityAudit). Only my admin user can assume it, only with MFA, for an hour at most. The audit script runs as this role.
* An app role for the app servers from Project 1. It can read its own settings from Parameter Store, write to its own log group, and be reached through Session Manager so there's no need for SSH keys.
* Deliberately bad IAM for testing: a user with full admin, a policy with wildcards and `iam:PassRole` on everything, and a role that any AWS account can try to assume. None of them can actually be used. The user has no password or keys, and the role has a policy that denies everything.
* `scripts/iam_audit.py`, a read only Python script that checks the account and saves a report in JSON and Markdown.

## Tools

Terraform, AWS CLI, IAM, IAM Access Analyzer, STS, Systems Manager Parameter Store, CloudWatch Logs, Python, boto3

## Security decisions

* The permissions boundary keeps every lab role in the Sydney region. It also stops them creating users, access keys or passwords, creating new roles without the boundary on them, removing or changing the boundary, and turning off CloudTrail, Config, GuardDuty, flow logs or Access Analyzer.
* No long lived access keys. I use `aws login` to get temporary credentials instead.
* The auditor role trusts my user by name, not the whole account, and needs MFA.
* The app role can only touch its own Parameter Store path (`/cloud-security-lab/app/*`) and its own log group, and only EC2 in my account can use it.
* The audit script only reads, so it can't break anything.

## What the audit checks

| Area | Checks |
|---|---|
| Root | MFA on, no access keys, recent root sign in |
| Password policy | exists, at least 14 characters, reuse prevention 24 |
| Users | console access without MFA, old or unused access keys, more than one key, policies attached to the user instead of a group |
| Policies | full admin (`*` on `*`), wildcards like `s3:*`, `NotAction`, actions that let someone give themselves more access like `iam:PassRole` on everything |
| Roles | trust open to anyone, trust to another account without an ExternalId, no MFA needed, unused roles, no permissions boundary |
| Access Analyzer | analyzer exists, any active findings |

Each finding has a severity and a CIS reference where there is one. `--redact` hides the account ID in the saved report, and `--fail-on high` makes the script exit with an error, which I'll use in the CI pipeline in Project 6.

There's a redacted sample report in [reports/sample](../reports/sample).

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

I used `-target` to deploy only the IAM part, so the NAT gateway from Project 1 wasn't running and costing money. Then `terraform destroy` when I'm done.

## Screenshots

Before deploying, the audit found no password policy and no Access Analyzer:

![baseline](images/project-02/01-baseline-audit.png)

Plan came out at 17 resources:

![plan](images/project-02/02-plan.png)

Password policy:

![password policy](images/project-02/04-password-policy.png)

Auditor role trust policy, only my user and only with MFA:

![trust policy](images/project-02/05-auditor-trust-policy.png)

The boundary attached to all 3 lab roles:

![boundary attached](images/project-02/07-boundary-attached.png)

Access Analyzer found the open role:

![access analyzer](images/project-02/08-access-analyzer-finding.png)

Audit run as the auditor role. All the HIGH findings are the deliberately bad IAM, so the rest of the account is fine:

![audit](images/project-02/09-audit-as-auditor-role.png)

More in [images/project-02](images/project-02).

## Testing the boundary

The auditor role is allowed to list EC2 instances in any region. To check the boundary was actually doing something, I assumed the role and tried it in Sydney and then in us-east-1. Sydney worked. us-east-1 was blocked, and the error said it was because of an explicit deny in the permissions boundary.

![boundary test](images/project-02/10b-boundary-test-us-east-1-denied.png)

## Something I didn't expect

The first time I ran the audit as the auditor role, it flagged my own permissions boundary as HIGH, saying it was full admin and not attached to anything. The boundary does start with `Allow *` on `*`, but that's how boundaries work. A boundary only sets a limit, it doesn't give any access by itself, and the deny rules below it are what matter. It also was attached, but AWS counts boundaries separately from normal attachments, so the script thought it wasn't. I changed the script so policies only used as boundaries show up as INFO instead.

![false positive](images/project-02/troubleshooting/t1-boundary-false-positive.png)

The console made the boundary look strange too. The summary view said "Explicit deny (487 of 497 services)", like it blocked nearly everything. That's the region rule, which only applies outside Sydney, but the summary view doesn't show conditions. I had to switch to the JSON view to see it properly.

![summary view](images/project-02/06a-boundary-summary-view.png)
![json](images/project-02/06b-boundary-json-region-deny.png)

## Problems I ran into

**Expired credentials again.** Same thing as Project 1. Old credentials were still loaded in PowerShell and kept getting used, so I got "refreshed credentials are still expired". I cleared them, ran `aws login` again and exported new ones.

![expired credentials](images/project-02/troubleshooting/t2-expired-credentials.png)

**Not sure MFA would work with `aws login`.** I wasn't sure an `aws login` session would count as MFA for the auditor role. It did, so I didn't need to turn the MFA condition off.

**Pasting commands.** When I pasted a few commands at once they got joined onto one line and the script failed. Running them one at a time fixed it.

## What I learned

The thing that stuck with me most was my own audit flagging my permissions boundary. I didn't really get the difference between a policy that gives access and a boundary that limits it until the script got it wrong and I had to work out why. I also learned what risky IAM looks like, like wildcards, `iam:PassRole` on everything, and roles anyone can assume, and how to check for it with Python. Testing the boundary in another region and seeing AWS block it was the moment it made sense.

## What I'd do next

* Move my admin access to IAM Identity Center so there are no IAM users at all
* Run the audit on a schedule with Lambda and send HIGH findings to SNS (Project 4)
* Add the audit to the CI pipeline with `--fail-on high` (Project 6)
* Turn on Access Analyzer's unused access findings to find permissions that never get used (this one costs money)
* Use AWS Organizations SCPs as a limit across the whole account instead of on each role (Project 8)
