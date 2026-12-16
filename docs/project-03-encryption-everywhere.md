# Project 3: Encryption everywhere

Third project in my cloud security lab. Project 1 was the network and Project 2 was who can do what. This one makes sure data is encrypted when it's stored and when it's moving: on disk, in S3, in the database, in the logs, and between the user and the app.

I used my own KMS keys instead of the default AWS ones, so I control the keys and every use of them can be logged. Like Project 2, I also wrote a Python script that checks the account and reports anything that isn't encrypted properly.

## Architecture

![architecture](../diagrams/project-03-encryption-architecture.png)

* Two KMS keys that I manage, both rotating once a year. One for data (S3, EBS, RDS, secrets, app config) and one for logs. Keeping them separate means access to one doesn't give access to the other.
* EBS encryption turned on by default for the region, so every new disk gets encrypted with my data key even if someone forgets to ask.
* An S3 bucket encrypted with the data key, with a bucket policy that blocks plain HTTP, anything older than TLS 1.2, and uploads that ask for weaker encryption or a different key.
* App config stored in Parameter Store as an encrypted SecureString.
* An app server in a private subnet with an encrypted disk. When it starts, it uses the app role from Project 2 to decrypt its config, then serves a small status page.
* A load balancer that only accepts HTTPS with TLS 1.2 or 1.3. I don't have a domain, so the certificate is self signed and imported into ACM.
* A Postgres database with encrypted storage and SSL forced on every connection. The master password is generated straight into Secrets Manager, so nobody ever sees it.
* Project 1's flow logs and Project 2's app logs now encrypted with the logs key.
* A deliberately bad bucket for testing, using the default AWS encryption and no HTTPS-only rule.
* `scripts/encryption_audit.py`, a read only Python script that checks for anything not encrypted properly.

## Tools

Terraform, AWS CLI, KMS, EBS, S3, RDS (Postgres), Secrets Manager, Systems Manager Parameter Store, ACM, Application Load Balancer, CloudWatch Logs, Python, boto3

## Security decisions

* My own KMS keys instead of the AWS managed ones, with automatic yearly rotation (CIS 3.6).
* The app role can only use the data key through S3 and Parameter Store (`kms:ViaService`). It can't call KMS directly to decrypt anything else.
* The CloudWatch Logs service can only use the logs key for log groups in my account and region.
* The load balancer uses `ELBSecurityPolicy-TLS13-1-2-2021-06`, which only allows TLS 1.2 and 1.3. Port 80 isn't open at all, so there's no plain HTTP listener to get wrong.
* The app server only allows IMDSv2, which protects the instance's credentials from a common attack (SSRF).
* The database isn't public, and IAM database authentication is turned on for later.
* The KMS keys have a 7 day deletion window, so if I destroy something by mistake the keys can be recovered.

## What the audit checks

| Area | Checks |
|---|---|
| KMS | rotation on for my keys, keys waiting to be deleted |
| EBS | default encryption on, unencrypted volumes or snapshots, volumes using the AWS managed key |
| S3 | default encryption and which key, bucket key, HTTPS-only policy, Block Public Access |
| RDS | storage encrypted and which key, public access, SSL forced |
| Load balancers | HTTP listeners that don't redirect, TLS policies that still allow TLS 1.0 or 1.1 |
| CloudWatch Logs | log groups without a KMS key |

Same options as the IAM audit: `--role-arn` runs it as the auditor role, `--redact` hides the account ID, and `--fail-on high` exits with an error for CI later. There's a redacted sample report in [reports/sample](../reports/sample).

## Running it

```powershell
aws login
aws configure export-credentials --format powershell | Invoke-Expression
terraform init -upgrade
terraform apply

$role = (terraform output -json iam | ConvertFrom-Json).auditor_role_arn
python scripts\encryption_audit.py --role-arn $role
```

This one needs the whole lab up (75 resources), and the database and NAT gateway make it take about 10 minutes either way. `terraform destroy` when I'm done.

## Screenshots

Plan came out at 75 resources for the whole lab:

![plan](images/project-03/01-plan.png)

Both KMS keys, with yearly rotation on:

![kms keys](images/project-03/03a-kms-keys.png)
![rotation](images/project-03/03b-kms-rotation.png)

EBS encryption on by default with my data key:

![ebs default](images/project-03/04-ebs-default-encryption.png)

The app server's disk, encrypted with the data key:

![volume](images/project-03/05-app-volume-encrypted.png)

S3 bucket using SSE-KMS with my key and a bucket key. AWS also blocks customer provided keys (SSE-C) on new buckets now, which I didn't set:

![s3 encryption](images/project-03/06-s3-default-encryption.png)

Database storage encrypted with the data key:

![rds](images/project-03/08-rds-encryption.png)

More in [images/project-03](images/project-03).

## Testing it

**The whole chain working.** The status page came back over HTTPS and said it decrypted its config. That one request used all three projects: it came in through the HTTPS load balancer (Project 3) to a server in a private subnet (Project 1), which used its least privilege role (Project 2) to decrypt the config with my KMS key.

![status page](images/project-03/09-https-status-page.png)

**TLS 1.3.** Windows curl doesn't show the TLS version, so I checked it with PowerShell instead. It connected with TLS 1.3.

![tls13](images/project-03/10-tls13.png)

**No plain HTTP.** Connecting on port 80 just timed out, because it isn't open.

![http timeout](images/project-03/11-http-timeout.png)

**S3 encrypts uploads automatically.** I uploaded a file without asking for any encryption, and it came out encrypted with my key.

![upload](images/project-03/12-s3-upload-encrypted.png)

**S3 blocks the wrong kinds of requests.** An upload asking for the weaker SSE-S3 encryption was denied, and so was a request over plain HTTP. My admin user has full access and still got blocked, because an explicit deny in a bucket policy beats any allow.

![denied](images/project-03/13-s3-weak-encryption-and-http-denied.png)

**The audit.** It only flagged the deliberately bad bucket. Everything real passed.

![audit](images/project-03/14-encryption-audit.png)

## Something I didn't expect

My first version of the bucket policy blocked every normal upload, even though the file would have been encrypted anyway.

![blocked](images/project-03/troubleshooting/t1-policy-blocked-normal-upload.png)

The rule was meant to say "if an upload asks for a type of encryption, it has to be KMS". I used `StringNotEqualsIfExists`, which I thought meant "only check this if the header is there". It actually works the other way. If the header isn't there, the condition counts as true, so the deny applied to every upload that didn't mention encryption at all. That's most uploads. The fix was to check the header exists first with a `Null` condition, and only deny if it exists and has the wrong value.

![fix](images/project-03/troubleshooting/t2-policy-fix-plan.png)

The lesson for me was that a security rule that's too strict is still broken. If this was a real company, people would have started looking for ways around it.

## Problems I ran into

**Terraform kept wanting to change the database settings.** After the fix, `terraform plan` still showed a change to the database parameter group every time. I had told Terraform to apply `rds.force_ssl` straight away, but AWS stores it as "pending reboot", so they kept disagreeing. Nothing was actually wrong, because the database was created with SSL forced from the start. I changed the code to match what AWS stores, and after that `terraform plan` said no changes.

![drift](images/project-03/troubleshooting/t3-force-ssl-drift.png)
![no changes](images/project-03/15-no-drift.png)

**Expired credentials, again.** The credentials I export for Terraform only last a short time, and once they're loaded in PowerShell the AWS CLI keeps using them after they expire. I worked out that plain `aws` commands don't need the export at all, because they can use my `aws login` session, which refreshes itself. I only need the export for Terraform and the Python scripts.

![expired](images/project-03/troubleshooting/t4-expired-credentials.png)

**Forgot `terraform init`.** I ran `terraform validate` before `terraform init -upgrade`, so Terraform didn't know about the new module yet.

![init](images/project-03/troubleshooting/t5-module-not-installed.png)

## What I learned

Before this I thought encryption was mostly ticking a box when creating something. Doing it properly meant thinking about who can use each key and through which service, and that matters more than whether something is encrypted. The bucket policy mistake taught me to test the normal path as well as the blocked path. I'd only planned to test that the bad uploads got denied, and if the normal upload hadn't failed first I might not have noticed.

## What I'd do next

* Encrypt the traffic between the load balancer and the app server as well, so it's encrypted the whole way
* Get a real domain and use a proper ACM certificate instead of a self signed one
* Split the key policy so the people who manage keys can't also use them to decrypt data
* Turn on load balancer access logs (these need SSE-S3, not KMS, which is a gotcha)
* Alert when anyone uses or tries to delete a KMS key (Project 4)
