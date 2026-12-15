# Project 2: IAM hardening and policy audit, setup and deploy steps

What gets built:

* Account password policy (14+ characters, no reuse of last 24, CIS 1.8 and 1.9)
* IAM Access Analyzer for the account (free)
* A permissions boundary that caps every role in the lab: stay in Sydney, no new users or access keys, can't remove the boundary, can't switch off logging
* `security-auditor` role: read only, only `sam-admin` can assume it, only with MFA, 1 hour max
* `app` role and instance profile for the app tier: reads only its own Parameter Store values, writes only its own log group, uses Session Manager instead of SSH
* Seeded misconfigurations: a user with full admin inline, a wildcard policy, and a role anyone in AWS can try to assume. None of them can actually be used (no password, no keys, deny-all policy). They're there so the audit has something real to catch.
* `scripts/iam_audit.py`: a read only boto3 script that checks the account and writes a JSON and Markdown report

Everything here is free. The only thing that costs money is still Project 1's NAT gateway.

## Step 0: Install Python and boto3

```powershell
winget install Python.Python.3.12
```

Close and reopen PowerShell, then:

```powershell
cd C:\Projects\cloud-security-lab
python --version
pip install -r scripts\requirements.txt
```

## Step 1: Log in

```powershell
aws login
aws configure export-credentials --format powershell | Invoke-Expression
aws sts get-caller-identity
```

Should show `user/sam-admin`.

## Step 2: Run the audit BEFORE deploying (baseline)

```powershell
python scripts\iam_audit.py
```

This runs as you, since the auditor role doesn't exist yet. Expect it to flag things like:

* No password policy
* No Access Analyzer
* `sam-admin` has AdministratorAccess attached straight to the user (CIS 1.15)
* An active access key on `sam-admin` if you still have the one from Project 1 Step 4

Screenshot: the baseline output. This is your "before" picture.

## Step 3: Deploy

```powershell
terraform init
terraform fmt -recursive
terraform validate
terraform plan
```

The plan should add 17 IAM resources (plus Project 1's 29 if the VPC is torn down).

Tip: to save money you can deploy only the IAM part and leave the NAT gateway off:

```powershell
terraform apply -target="module.iam"
```

Otherwise just `terraform apply`. Type `yes`. IAM is quick, under a minute.

Screenshots: plan summary, apply complete with the `iam` outputs.

## Step 4: Check it in the console

* **IAM > Account settings**: password policy
* **IAM > Roles**: `cloud-security-lab-security-auditor`, `cloud-security-lab-app`, `cloud-security-lab-audit-target-open-trust`. Open each and check the **Permissions boundary** section shows `cloud-security-lab-permissions-boundary`
* Open the auditor role > **Trust relationships**: only `sam-admin`, with the MFA condition
* **IAM > Policies** > `cloud-security-lab-permissions-boundary` > JSON tab
* **IAM > Access Analyzer**: after a few minutes there should be an Active finding for the open trust role. That's AWS's own tool agreeing with your script.

Screenshots: auditor trust policy, boundary JSON, Access Analyzer finding.

## Step 5: Run the audit as the auditor role

```powershell
$role = (terraform output -json iam | ConvertFrom-Json).auditor_role_arn
python scripts\iam_audit.py --role-arn $role
```

The seeded misconfigurations should show up as HIGH findings, plus the Access Analyzer one.

**If AssumeRole gives AccessDenied:** the MFA condition is probably the cause. Your `aws login` session may not be flagged as an MFA session. Check by running it without the condition:

```powershell
terraform apply -target="module.iam" -var="require_mfa_to_assume=false"
```

If that fixes it, you've found out how `aws login` handles MFA context. Write it up either way, it's a good "problems I ran into" item.

Screenshot: audit output run as the auditor role (the first line shows which identity it ran as).

## Step 6: Prove the boundary works

Assume the auditor role in your shell and try to read EC2 in another region. SecurityAudit allows `ec2:DescribeInstances`, so the only thing that can stop it is the boundary.

```powershell
$c = (aws sts assume-role --role-arn $role --role-session-name boundary-test | ConvertFrom-Json).Credentials
$env:AWS_ACCESS_KEY_ID     = $c.AccessKeyId
$env:AWS_SECRET_ACCESS_KEY = $c.SecretAccessKey
$env:AWS_SESSION_TOKEN     = $c.SessionToken

aws sts get-caller-identity
aws ec2 describe-instances --region ap-southeast-2 --max-items 1
aws ec2 describe-instances --region us-east-1 --max-items 1
```

Sydney works. us-east-1 should fail with AccessDenied and mention the permissions boundary.

Then go back to your own login:

```powershell
Remove-Item Env:AWS_ACCESS_KEY_ID, Env:AWS_SECRET_ACCESS_KEY, Env:AWS_SESSION_TOKEN
aws configure export-credentials --format powershell | Invoke-Expression
```

Screenshot: the us-east-1 AccessDenied message.

## Step 7: Fix the real findings

These are about your actual account, not the seeded ones:

1. **Access key on sam-admin**: you use `aws login` now, so you don't need it. IAM > Users > sam-admin > Security credentials > Access keys > **Deactivate**, then **Delete**.
2. **AdministratorAccess attached to your user directly**: do this one in the console, not Terraform, so `terraform destroy` can never lock you out.
   1. IAM > User groups > **Create group** named `admins`, attach **AdministratorAccess**, add `sam-admin`.
   2. Check you can still do things (`aws sts get-caller-identity`, open IAM in the console).
   3. Only then go to sam-admin > Permissions and remove the directly attached AdministratorAccess.
3. **Root MFA**: should already be on from Project 1. If the audit says otherwise, fix that first.

Run the audit again. Only the seeded findings should be left.

Screenshot: the "after" run.

## Step 8: Save a sample report for GitHub

Reports go in `reports/`, which is gitignored because they contain your account ID. Save a cleaned copy for the repo:

```powershell
python scripts\iam_audit.py --role-arn $role --redact --output-dir reports\sample
```

Check the file in `reports\sample\` shows `<account-id>` instead of your number before you commit it.

## Step 9: Tear it down

```powershell
terraform destroy
```

This also deletes the password policy, so the account goes back to AWS defaults until you apply again. The `admins` group and key cleanup from Step 7 stay, since Terraform doesn't manage them.

## Diagram

`diagrams/project-02-iam-architecture.drawio`. Open it in draw.io, tidy anything you want, then **File > Export as > PNG** and save it as `diagrams/project-02-iam-architecture.png`.

## Notes for your writeup (fill in as you go)

- Baseline findings vs after:
- Did the MFA condition work with `aws login`?
- What Access Analyzer caught vs what the script caught:
- Errors you hit and how you fixed them:
- What surprised you:
- What you'd improve:
