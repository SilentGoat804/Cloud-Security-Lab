data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account_id    = data.aws_caller_identity.current.account_id
  partition     = data.aws_partition.current.partition
  region        = data.aws_region.current.name
  boundary_name = "${var.name}-permissions-boundary"
  boundary_arn  = "arn:${local.partition}:iam::${local.account_id}:policy/${local.boundary_name}"
  admin_arn     = "arn:${local.partition}:iam::${local.account_id}:user/${var.trusted_admin_user}"
}

# -----------------------------------------------------------------------------
# 1. Account password policy (CIS AWS Foundations 1.8 and 1.9)
# No expiry on purpose: current NIST guidance says forced rotation makes
# passwords weaker, and CIS v3 dropped the expiry check.
# -----------------------------------------------------------------------------
resource "aws_iam_account_password_policy" "this" {
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  password_reuse_prevention      = 24
}

# -----------------------------------------------------------------------------
# 2. IAM Access Analyzer (account level, free)
# Flags anything in the account that can be reached from outside it.
# -----------------------------------------------------------------------------
resource "aws_accessanalyzer_analyzer" "account" {
  analyzer_name = "${var.name}-analyzer"
  type          = "ACCOUNT"
}

# -----------------------------------------------------------------------------
# 3. Permissions boundary
# The ceiling for every role this lab creates. Even if a role's own policy
# is too generous, it can never go past what this allows.
# -----------------------------------------------------------------------------
data "aws_iam_policy_document" "boundary" {
  statement {
    sid       = "AllowUpToRolePolicy"
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }

  # Stay in the lab's region. Global services are left out because their
  # API calls go to us-east-1.
  statement {
    sid    = "DenyOtherRegions"
    effect = "Deny"
    not_actions = [
      "iam:*",
      "sts:*",
      "organizations:*",
      "account:*",
      "support:*",
      "budgets:*",
      "ce:*",
      "health:*",
      "cloudfront:*",
      "route53:*",
      "waf:*",
      "s3:ListAllMyBuckets",
      "ec2:DescribeRegions",
    ]
    resources = ["*"]

    condition {
      test     = "StringNotEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  # No new long lived credentials.
  statement {
    sid    = "DenyLongLivedCredentials"
    effect = "Deny"
    actions = [
      "iam:CreateUser",
      "iam:CreateAccessKey",
      "iam:CreateLoginProfile",
      "iam:UpdateLoginProfile",
    ]
    resources = ["*"]
  }

  # Can't create a role without this boundary on it (blocks the
  # "make a new unbounded role and use that" escalation path).
  statement {
    sid    = "DenyRolesWithoutBoundary"
    effect = "Deny"
    actions = [
      "iam:CreateRole",
      "iam:PutRolePermissionsBoundary",
    ]
    resources = ["*"]

    condition {
      test     = "StringNotEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.boundary_arn]
    }
  }

  # Can't remove or edit the boundary itself.
  statement {
    sid    = "ProtectBoundary"
    effect = "Deny"
    actions = [
      "iam:DeleteRolePermissionsBoundary",
      "iam:DeleteUserPermissionsBoundary",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "ProtectBoundaryPolicy"
    effect = "Deny"
    actions = [
      "iam:CreatePolicyVersion",
      "iam:DeletePolicy",
      "iam:DeletePolicyVersion",
      "iam:SetDefaultPolicyVersion",
    ]
    resources = [local.boundary_arn]
  }

  # Can't switch off the security tooling built in later projects.
  statement {
    sid    = "ProtectSecurityTooling"
    effect = "Deny"
    actions = [
      "cloudtrail:StopLogging",
      "cloudtrail:DeleteTrail",
      "cloudtrail:UpdateTrail",
      "config:StopConfigurationRecorder",
      "config:DeleteConfigurationRecorder",
      "config:DeleteDeliveryChannel",
      "guardduty:DeleteDetector",
      "guardduty:UpdateDetector",
      "access-analyzer:DeleteAnalyzer",
      "ec2:DeleteFlowLogs",
      "logs:DeleteLogGroup",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "boundary" {
  name        = local.boundary_name
  description = "Ceiling for every role in the cloud security lab"
  policy      = data.aws_iam_policy_document.boundary.json
}

# -----------------------------------------------------------------------------
# 4. Security auditor role
# Read only. Only my admin user can assume it, only with MFA, for 1 hour.
# The audit script runs as this role.
# -----------------------------------------------------------------------------
data "aws_iam_policy_document" "auditor_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [local.admin_arn]
    }

    dynamic "condition" {
      for_each = var.require_mfa_to_assume ? [1] : []
      content {
        test     = "Bool"
        variable = "aws:MultiFactorAuthPresent"
        values   = ["true"]
      }
    }
  }
}

resource "aws_iam_role" "auditor" {
  name                 = "${var.name}-security-auditor"
  description          = "Read only role used by scripts/iam_audit.py"
  assume_role_policy   = data.aws_iam_policy_document.auditor_trust.json
  max_session_duration = 3600
  permissions_boundary = aws_iam_policy.boundary.arn
}

resource "aws_iam_role_policy_attachment" "auditor_security_audit" {
  role       = aws_iam_role.auditor.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/SecurityAudit"
}

# SecurityAudit covers most of this already. Spelling it out means the
# script keeps working even if AWS changes the managed policy.
data "aws_iam_policy_document" "auditor_extra" {
  statement {
    sid    = "AuditScriptNeeds"
    effect = "Allow"
    actions = [
      "iam:GenerateCredentialReport",
      "iam:GetCredentialReport",
      "iam:GetAccountSummary",
      "iam:GetAccountPasswordPolicy",
      "iam:GetAccountAuthorizationDetails",
      "access-analyzer:ListAnalyzers",
      "access-analyzer:ListFindings",
    ]
    resources = ["*"]
  }

  # For scripts/encryption_audit.py (Project 3). All read only.
  statement {
    sid    = "EncryptionAuditNeeds"
    effect = "Allow"
    actions = [
      "kms:ListKeys",
      "kms:ListAliases",
      "kms:DescribeKey",
      "kms:GetKeyRotationStatus",
      "ec2:GetEbsEncryptionByDefault",
      "ec2:GetEbsDefaultKmsKeyId",
      "ec2:DescribeVolumes",
      "ec2:DescribeSnapshots",
      "s3:ListAllMyBuckets",
      "s3:GetBucketLocation",
      "s3:GetEncryptionConfiguration",
      "s3:GetBucketPolicy",
      "s3:GetBucketPublicAccessBlock",
      "rds:DescribeDBInstances",
      "rds:DescribeDBParameters",
      "elasticloadbalancing:DescribeLoadBalancers",
      "elasticloadbalancing:DescribeListeners",
      "logs:DescribeLogGroups",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "auditor_extra" {
  name   = "audit-script-permissions"
  role   = aws_iam_role.auditor.id
  policy = data.aws_iam_policy_document.auditor_extra.json
}

# -----------------------------------------------------------------------------
# 5. App server role (least privilege workload role)
# For the app tier from Project 1. It can read its own config from
# Parameter Store, write to its own log group, and be reached through
# Session Manager instead of SSH. Nothing else.
# -----------------------------------------------------------------------------
data "aws_iam_policy_document" "app_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "app" {
  name                 = "${var.name}-app"
  description          = "Least privilege role for the app servers"
  assume_role_policy   = data.aws_iam_policy_document.app_trust.json
  permissions_boundary = aws_iam_policy.boundary.arn
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/${var.name}/app"
  retention_in_days = var.app_log_retention_days
  kms_key_id        = var.app_log_kms_key_arn
}

data "aws_iam_policy_document" "app" {
  statement {
    sid    = "ReadOwnConfig"
    effect = "Allow"
    actions = [
      "ssm:GetParameter",
      "ssm:GetParameters",
      "ssm:GetParametersByPath",
    ]
    resources = [
      "arn:${local.partition}:ssm:${local.region}:${local.account_id}:parameter/${var.name}/app/*",
    ]
  }

  statement {
    sid    = "WriteOwnLogs"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["${aws_cloudwatch_log_group.app.arn}:*"]
  }
}

resource "aws_iam_role_policy" "app" {
  name   = "app-least-privilege"
  role   = aws_iam_role.app.id
  policy = data.aws_iam_policy_document.app.json
}

resource "aws_iam_role_policy_attachment" "app_ssm" {
  role       = aws_iam_role.app.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "app" {
  name = "${var.name}-app"
  role = aws_iam_role.app.name
}

# -----------------------------------------------------------------------------
# 6. Seeded misconfigurations (audit targets)
# Deliberately bad IAM so the audit script and Access Analyzer have
# something real to catch. None of it can actually be used:
#  - the user has no password and no access keys
#  - the open role has a deny-all policy and the boundary on it
# Turn off with create_audit_targets = false.
# -----------------------------------------------------------------------------
resource "aws_iam_user" "audit_target" {
  count         = var.create_audit_targets ? 1 : 0
  name          = "${var.name}-audit-target-user"
  force_destroy = true

  tags = {
    Purpose = "Deliberate misconfiguration for the IAM audit"
  }
}

# Full admin as an inline policy, attached straight to a user.
resource "aws_iam_user_policy" "audit_target_admin" {
  count = var.create_audit_targets ? 1 : 0
  name  = "too-much-access"
  user  = aws_iam_user.audit_target[0].name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

# Service wildcards and the classic PassRole escalation.
resource "aws_iam_policy" "audit_target_wildcards" {
  count       = var.create_audit_targets ? 1 : 0
  name        = "${var.name}-audit-target-wildcards"
  description = "Deliberately over broad policy for the IAM audit"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:*", "ec2:*"]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = ["iam:PassRole", "iam:AttachRolePolicy"]
        Resource = "*"
      },
    ]
  })
}

resource "aws_iam_user_policy_attachment" "audit_target_wildcards" {
  count      = var.create_audit_targets ? 1 : 0
  user       = aws_iam_user.audit_target[0].name
  policy_arn = aws_iam_policy.audit_target_wildcards[0].arn
}

# A role any AWS account in the world is allowed to try to assume.
resource "aws_iam_role" "audit_target_open_trust" {
  count                = var.create_audit_targets ? 1 : 0
  name                 = "${var.name}-audit-target-open-trust"
  description          = "Deliberately open trust policy. Has a deny-all policy so it is useless."
  permissions_boundary = aws_iam_policy.boundary.arn

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = "*" }
    }]
  })
}

resource "aws_iam_role_policy" "audit_target_deny_all" {
  count = var.create_audit_targets ? 1 : 0
  name  = "deny-everything"
  role  = aws_iam_role.audit_target_open_trust[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Deny"
      Action   = "*"
      Resource = "*"
    }]
  })
}
