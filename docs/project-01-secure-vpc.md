# Project 1: Secure VPC

First project in my cloud security lab. It's a three tier network in AWS (Sydney region) built with Terraform. Everything else in the lab (IAM, encryption, detection, automatic remediation) gets built on top of this.

The idea was to build a network where nothing is open by accident. Every way in is on purpose, each tier only trusts the one in front of it, and all the traffic gets logged. Those logs caught a real internet scanner probing the network within an hour of it going live (details below).

## Architecture

![architecture](../diagrams/project-01-vpc-architecture.png)

* VPC `10.0.0.0/16` spread over 2 AZs
* 2 public subnets (`10.0.0.0/24`, `10.0.1.0/24`) for the load balancer and NAT gateway
* 2 private subnets (`10.0.10.0/24`, `10.0.11.0/24`) for app servers and databases
* 1 NAT gateway so the private subnets can get updates without being reachable from the internet. I only used one to keep costs down.
* 3 security groups chained together: internet > ALB (443 only) > app > db
* Default security group with every rule removed
* VPC flow logs going to CloudWatch, kept for 30 days

## Tools

Terraform, AWS CLI, VPC, subnets, route tables, internet gateway, NAT gateway, security groups, flow logs, CloudWatch Logs, IAM

## Security decisions

* The app and database subnets have no route in from the internet.
* The security groups reference each other instead of IP ranges. Only things in the app security group can reach the database on 5432, even if the servers change IPs. The database security group has no outbound rules at all.
* Subnets don't give out public IPs automatically, even the public ones.
* The default security group has no rules (CIS AWS Foundations 5.4), so if anything ends up in it by mistake it can't talk to anything.
* The flow log IAM role can only write to its own log group, and only this account can use it.

## Running it

```powershell
aws login
aws configure export-credentials --format powershell | Invoke-Expression
terraform init
terraform plan
terraform apply
```

Then `terraform destroy` when I'm done for the day, because the NAT gateway costs money every hour it's running.

## Screenshots

Plan came out at 29 resources:

![plan](images/project-01/02-plan.png)

Applied:

![apply](images/project-01/03-apply.png)

Subnets across both AZs, public pair on one route table and private pair on the other:

![subnets](images/project-01/05-subnets.png)

Private route table sends internet traffic through the NAT. The public one goes straight to the internet gateway:

![private route table](images/project-01/06a-private-route-table.png)
![public route table](images/project-01/06b-public-route-table.png)

Database security group. One inbound rule from the app security group, zero outbound:

![db security group](images/project-01/07-db-security-group.png)

Default security group with no rules:

![default security group](images/project-01/08-default-security-group.png)

More in [images/project-01](images/project-01).

## Something I didn't expect

Within an hour of the NAT gateway getting a public IP, the flow logs picked up `43.131.61.101` hitting it on port 554. That's RTSP, which is used by security cameras, so it was a bot scanning for exposed cameras.

![scanner](images/project-01/09c-flow-log-scanner-probe.png)

I assumed it would show as REJECT but it said ACCEPT. After looking into it, NAT gateways don't have security groups and the default network ACL lets everything in, so the packets reached the interface. But it was only 3 packets and 120 bytes with no reply, so it was 3 connection attempts that went nowhere. A NAT gateway only lets traffic back in for connections that started inside the VPC.

## Problems I ran into

**Terraform couldn't find my credentials.** I used `aws login` so I wouldn't need long lived access keys, but the Terraform provider couldn't read those credentials. I got around it by exporting the temporary credentials into PowerShell with `aws configure export-credentials`.

**The NAT gateway timed out.** Terraform only waits 10 minutes for a NAT gateway and AWS took longer than that on my new account. Terraform marked it as failed (tainted) but the console showed it as Available a few minutes later. I ran `terraform untaint` so it kept the one that already existed instead of deleting it and making a new one, then `terraform apply` added the last route.

![timeout](images/project-01/troubleshooting/t1-nat-gateway-timeout.png)

**The credentials kept expiring.** The exported credentials only last a short time. When I tried to export them again it still failed, because the old expired ones were still loaded in the session and the CLI kept using them. I had to clear them out first.

## What I learned

What surprised me most was the scanner showing up within an hour of the VPC going live. I didn't expect anything to find it that fast. The hardest part was finding my way around AWS, because I'd never used it before. Working out where things like route tables, security groups and flow logs live in the console took a while, but checking each part of the build against what Terraform made helped it click.Today I learnt how to use AWS, and how a network is put together in it: public and private subnets, how traffic gets in and out, and how to see what's actually hitting it.

## What I'd do next

* Add network ACLs on the public subnets as a second layer, making sure return traffic on high ports still works or the NAT breaks
* Encrypt the flow logs with my own KMS key (Project 3)
* Turn on VPC Block Public Access
* Get rid of the default VPC AWS makes in every account
* One NAT gateway per AZ if this was production
* Build alerts on the flow logs for scanning like the one above (Project 4)
