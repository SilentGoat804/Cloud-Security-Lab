# Project 3: Encryption everywhere, setup and deploy steps

What gets built (on top of Projects 1 and 2):

* 2 customer managed KMS keys with yearly rotation: `data` (S3, EBS, RDS, secrets) and `logs` (CloudWatch Logs)
* EBS encryption on by default for the whole region, using the data key
* S3 bucket encrypted with the data key, with a policy that blocks plain HTTP, anything older than TLS 1.2, and uploads that try to use a different key
* App config stored as an encrypted SecureString in Parameter Store
* App server (t3.micro) in a private subnet on an encrypted disk. It decrypts its config with the Project 2 app role and serves a status page
* Load balancer with HTTPS only (TLS 1.2 and 1.3), using a self signed certificate imported into ACM
* Postgres database (db.t4g.micro) with encrypted storage, SSL forced on every connection, and the master password generated into Secrets Manager (nobody ever sees it)
* Project 1's flow logs and Project 2's app logs now encrypted with the logs key
* A seeded bad bucket (default encryption, no HTTPS-only policy) for the audit to find
* `scripts/encryption_audit.py`: same idea as the IAM audit, for encryption

**Cost:** this needs the whole lab up, so the NAT gateway, load balancer, database and KMS keys all run. It comes out of your free tier credits. Destroy at the end of every session.

## Step 1: Log in

Run one line at a time:

```powershell
cd C:\Projects\cloud-security-lab
```
```powershell
aws login
```
```powershell
aws configure export-credentials --format powershell | Invoke-Expression
```

## Step 2: Deploy

There's a new provider (tls, for the certificate), so init with `-upgrade`:

```powershell
terraform init -upgrade
```
```powershell
terraform validate
```
```powershell
terraform plan
```

The plan should add **75** resources: 29 VPC + 17 IAM + 29 encryption. No `-target` this time, everything goes up.

```powershell
terraform apply
```

Type `yes`. This one takes a while: the NAT gateway and the database are the slow parts, around 10 to 15 minutes in total.

If it fails with **"Invalid IAM Instance Profile"**, that's AWS being slow to make the new instance profile available. Just run `terraform apply` again and it'll carry on from where it stopped. Screenshot the error first, it's a good one for the writeup.

Screenshots: plan summary, apply complete with outputs.

## Step 3: Check it in the console

* **KMS > Customer managed keys**: `cloud-security-lab-data` and `cloud-security-lab-logs`. Open one > **Key rotation** tab shows it's on.
* **EC2 > Settings > Data protection and security**: EBS encryption "Always encrypt new EBS volumes" with the data key.
* **EC2 > Instances** > `cloud-security-lab-app` > **Storage** tab: the volume shows Encrypted, with the data key.
* **S3** > `cloud-security-lab-data-...` > **Properties**: default encryption SSE-KMS with the data key, bucket key on. **Permissions** tab: the bucket policy.
* **RDS > Databases** > `cloud-security-lab-db` > **Configuration**: Encryption enabled, with the data key.
* **Secrets Manager**: an `rds!db-...` secret, encrypted with the data key.
* **CloudWatch > Log groups**: the flow logs group now shows a KMS key.

## Step 4: Test it

Get the outputs:

```powershell
$out = terraform output -json encryption | ConvertFrom-Json
```
```powershell
$out.alb_url
```

**The website over HTTPS.** Give the app server about 3 minutes after apply to start. Then:

```powershell
curl.exe -k $out.alb_url
```

`-k` skips the certificate check, because it's self signed. You should get the status page, and it should say **Config ... OK**. That means the app role decrypted the SecureString using the KMS key.

You can also open the URL in a browser. You'll get a certificate warning, click through it.

**Which TLS version it used:**

```powershell
curl.exe -kv $out.alb_url 2>&1 | Select-String "TLS"
```

**Plain HTTP doesn't work at all** (port 80 isn't even open, so this just times out after 10 seconds):

```powershell
curl.exe -m 10 ("http://" + $out.alb_url.Substring(8))
```

**S3 encrypts uploads with your key:**

```powershell
"hello" | Out-File test.txt
```
```powershell
aws s3 cp test.txt "s3://$($out.bucket_name)/test.txt"
```
```powershell
aws s3api head-object --bucket $out.bucket_name --key test.txt
```

Look for `"ServerSideEncryption": "aws:kms"` and the data key's ARN.

**S3 blocks uploads that ask for weaker encryption:**

```powershell
aws s3 cp test.txt "s3://$($out.bucket_name)/test2.txt" --sse AES256
```

Should fail with AccessDenied.

**S3 blocks plain HTTP:**

```powershell
aws s3 ls "s3://$($out.bucket_name)" --endpoint-url http://s3.ap-southeast-2.amazonaws.com
```

Should fail with AccessDenied, because of the `DenyInsecureTransport` rule.

Screenshots: each of these.

## Step 5: Run the encryption audit

```powershell
$role = (terraform output -json iam | ConvertFrom-Json).auditor_role_arn
```
```powershell
python scripts\encryption_audit.py --role-arn $role
```

It should flag the seeded bucket (`cloud-security-lab-audit-target-...`) for using the default AWS key and having no HTTPS-only policy. Anything else it finds is real, so send it to me.

Then save a redacted copy for GitHub:

```powershell
python scripts\encryption_audit.py --role-arn $role --redact --output-dir reports\sample
```

## Step 6: Tear it down

```powershell
Remove-Item test.txt
```
```powershell
terraform destroy
```

Type `yes`. Takes around 10 minutes (the database again).

Notes:
* The KMS keys don't disappear straight away. They go into "Pending deletion" for 7 days, then AWS deletes them. That's normal, and a safety net in case something still needed them.
* Destroy also turns EBS default encryption back off.

## Notes for your writeup (fill in as you go)

- Errors you hit and how you fixed them:
- What surprised you:
- What you'd improve:
