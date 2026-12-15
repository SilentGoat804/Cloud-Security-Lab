# Project 1: Secure VPC, setup and deploy steps

## Step 0: Install the tools (Windows)

Open PowerShell and run these one at a time:

```powershell
winget install Amazon.AWSCLI
winget install Hashicorp.Terraform
winget install Git.Git
winget install Microsoft.VisualStudioCode
```

Close and reopen PowerShell, then check they all work:

```powershell
aws --version
terraform -version
git --version
```

Links if you want them:
- AWS CLI: https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html
- Terraform: https://developer.hashicorp.com/terraform/install
- Git: https://git-scm.com/downloads
- VS Code: https://code.visualstudio.com
- draw.io (for diagrams): https://app.diagrams.net

## Step 1: AWS account

1. Sign up at https://aws.amazon.com/free/ if you haven't already.
2. Sign in as the **root user** (the email you signed up with).

## Step 2: Lock down the root user

1. Top right, click your account name > **Security credentials**.
2. Under **Multi-factor authentication (MFA)**, click **Assign MFA device**.
3. Pick **Authenticator app** and scan the QR code with Google Authenticator, Microsoft Authenticator or similar.
4. Never create access keys for root.

Screenshot: MFA assigned on root (blur the account ID).

## Step 3: Set up budget alerts

1. Search **Billing and Cost Management** in the top search bar, or go to https://console.aws.amazon.com/billing/home#/budgets
2. Click **Create budget**.
3. Choose **Use a template (simplified)** > **Monthly cost budget**.
4. Budget name: `lab-monthly`. Amount: `25` (USD).
5. Email recipients: your email.
6. Click **Create budget**.

This emails you at 85% and 100% of actual spend, and when AWS forecasts you'll go over.

Optional second budget: create another with the **Zero spend budget** template. It emails you the moment anything costs a cent, which is handy for spotting things you forgot to destroy.

Also turn on free tier alerts:
1. Billing and Cost Management > **Billing preferences**.
2. Edit **Alert preferences** and tick **Receive AWS Free Tier alerts**.

Screenshot: the budget list.

## Step 4: Create an admin user for daily use (not root)

1. Search **IAM** > **Users** > **Create user**.
2. Name: `sam-admin`. Tick **Provide user access to the AWS Management Console**, set a password.
3. Permissions: **Attach policies directly** > tick **AdministratorAccess**.
4. Create the user, then open it > **Security credentials** > **Assign MFA device** (same as Step 2).
5. Still in Security credentials, **Create access key** > choose **Command Line Interface (CLI)** > tick the box > create.
6. Copy the Access key ID and Secret access key somewhere safe for the next step. You won't see the secret again.

Sign out of root and use `sam-admin` from now on.

Note: long-lived access keys aren't best practice. Project 2 (IAM hardening) replaces them with something safer, which makes a good point for the writeup.

## Step 5: Connect the CLI

```powershell
aws configure
```

- Access key ID: paste it
- Secret access key: paste it
- Default region: `ap-southeast-2`
- Output format: `json`

Check it worked:

```powershell
aws sts get-caller-identity
```

You should see your account ID and `user/sam-admin`.

## Step 6: Deploy the VPC

Unzip the project somewhere like `C:\Projects\cloud-security-lab`, then in PowerShell:

```powershell
cd C:\Projects\cloud-security-lab
terraform init
terraform fmt -recursive
terraform validate
terraform plan
```

Read the plan. It should say 29 resources to add. Then:

```powershell
terraform apply
```

Type `yes`. It takes 2 to 4 minutes (the NAT gateway is the slow part).

Screenshots: `terraform plan` summary, `terraform apply` complete with outputs.

## Step 7: Check it in the console

- **VPC > Your VPCs**: `cloud-security-lab-vpc`
- **Subnets**: 2 public, 2 private, spread across 2 AZs
- **Route tables**: public goes to the internet gateway, private goes to the NAT gateway
- **Security groups**: open each one and check the rules match the chain ALB > App > DB
- **Default security group**: no inbound or outbound rules
- **CloudWatch > Log groups**: `/aws/vpc/cloud-security-lab/flow-logs` (logs show up after a few minutes)

Screenshots: subnets list, each security group's rules, the empty default SG, flow log entries.

## Step 8: Tear it down

```powershell
terraform destroy
```

Type `yes`. Do this at the end of every session. The NAT gateway costs money every hour it exists. Run `terraform apply` again next time and it all comes back exactly the same.

## Notes for your writeup (fill in as you go)

- Errors you hit and how you fixed them:
- What surprised you:
- What you'd improve:
