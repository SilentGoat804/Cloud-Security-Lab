# Cloud Security Lab

Hands on AWS security projects, all built with Terraform. Each project builds on the one before it, so by the end one `terraform apply` brings up the whole lab: network, IAM, encryption, detection and automatic remediation.

I tear it down after each session to keep costs low and rebuild it when I need it.

## Projects

| # | Project | Status |
|---|---|---|
| 1 | [Secure VPC](docs/project-01-secure-vpc.md) | Done |
| 2 | [IAM hardening and policy audit](docs/project-02-iam-hardening.md) | Done |
| 3 | Encryption everywhere | Next |
| 4 | CloudTrail detection pipeline | Planned |
| 5 | Automated remediation | Planned |
| 6 | CI/CD security pipeline | Planned |

## Highlight so far

Within an hour of deploying Project 1, the VPC flow logs caught an internet scanner probing the NAT gateway on port 554, looking for exposed security cameras. [Details here](docs/project-01-secure-vpc.md#something-i-didnt-expect).

Project 2's audit script flagged the lab's own permissions boundary as "full admin" on its first run. A boundary is a ceiling, not a grant, so I taught the script the difference. [Details here](docs/project-02-iam-hardening.md#something-i-didnt-expect).

![Project 1 architecture](diagrams/project-01-vpc-architecture.png)

## Layout

```
main.tf, variables.tf, outputs.tf, versions.tf   root config
modules/vpc/                                     Project 1
modules/iam/                                     Project 2
scripts/                                         audit scripts (iam_audit.py)
reports/sample/                                  redacted sample audit report
diagrams/                                        architecture diagrams
docs/                                            writeups and screenshots
```

## Running it

```powershell
aws login
aws configure export-credentials --format powershell | Invoke-Expression
terraform init
terraform apply
terraform destroy
```
