data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.name
  root_arn   = "arn:${local.partition}:iam::${local.account_id}:root"
  param_name = "/${var.name}/app/message"
}

# -----------------------------------------------------------------------------
# 1. KMS keys
# Two customer managed keys, both with yearly automatic rotation:
#  - data: S3, EBS, RDS, Secrets Manager, Parameter Store
#  - logs: CloudWatch log groups (flow logs, app logs)
# Keeping logs separate means access to the data key doesn't give access
# to the logs, and the other way round.
# -----------------------------------------------------------------------------
data "aws_iam_policy_document" "data_key" {
  # Standard first statement. Lets IAM policies in this account control
  # access to the key, so the key can't become unmanageable.
  statement {
    sid       = "EnableIamPolicies"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = [local.root_arn]
    }
  }
}

resource "aws_kms_key" "data" {
  description             = "${var.name} data key (S3, EBS, RDS, secrets)"
  enable_key_rotation     = true
  deletion_window_in_days = 7
  policy                  = data.aws_iam_policy_document.data_key.json
}

resource "aws_kms_alias" "data" {
  name          = "alias/${var.name}-data"
  target_key_id = aws_kms_key.data.key_id
}

data "aws_iam_policy_document" "logs_key" {
  statement {
    sid       = "EnableIamPolicies"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = [local.root_arn]
    }
  }

  # CloudWatch Logs can use the key, but only for log groups in this
  # account and region.
  statement {
    sid    = "AllowCloudWatchLogs"
    effect = "Allow"
    actions = [
      "kms:Encrypt*",
      "kms:Decrypt*",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:Describe*",
    ]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["logs.${local.region}.amazonaws.com"]
    }

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:*"]
    }
  }
}

resource "aws_kms_key" "logs" {
  description             = "${var.name} logs key (CloudWatch Logs)"
  enable_key_rotation     = true
  deletion_window_in_days = 7
  policy                  = data.aws_iam_policy_document.logs_key.json
}

resource "aws_kms_alias" "logs" {
  name          = "alias/${var.name}-logs"
  target_key_id = aws_kms_key.logs.key_id
}

# -----------------------------------------------------------------------------
# 2. EBS encryption by default (CIS 2.2.1)
# Every new volume in this region gets encrypted with the data key, even
# if whoever creates it forgets to ask. Destroying this turns it back off.
# -----------------------------------------------------------------------------
resource "aws_ebs_encryption_by_default" "this" {
  enabled = true
}

resource "aws_ebs_default_kms_key" "this" {
  key_arn = aws_kms_key.data.arn
}

# -----------------------------------------------------------------------------
# 3. S3 bucket with SSE-KMS
# -----------------------------------------------------------------------------
resource "aws_s3_bucket" "data" {
  bucket        = "${var.name}-data-${local.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "data" {
  bucket = aws_s3_bucket.data.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id
  versioning_configuration {
    status = "Enabled"
  }
}

# Bucket keys cut the number of KMS calls (and the cost) a lot.
resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.data.arn
    }
    bucket_key_enabled = true
  }
}

data "aws_iam_policy_document" "data_bucket" {
  # CIS 2.1.1: nothing over plain HTTP.
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  # Nothing older than TLS 1.2.
  statement {
    sid       = "DenyOldTls"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "NumericLessThan"
      variable = "s3:TlsVersion"
      values   = ["1.2"]
    }
  }

  # Uploads can leave encryption to the bucket default, but if they ask
  # for something, it has to be KMS...
  # Both conditions must match: the header is there (Null = false) AND it
  # isn't aws:kms. An upload with no header at all is allowed and gets the
  # bucket default. (StringNotEqualsIfExists looks right here but is wrong:
  # it treats a missing header as a match, so it denies every normal upload.)
  statement {
    sid       = "DenyNonKmsUploads"
    effect    = "Deny"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.data.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Null"
      variable = "s3:x-amz-server-side-encryption"
      values   = ["false"]
    }

    condition {
      test     = "StringNotEquals"
      variable = "s3:x-amz-server-side-encryption"
      values   = ["aws:kms"]
    }
  }

  # ...with this key, not some other one.
  statement {
    sid       = "DenyOtherKmsKeys"
    effect    = "Deny"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.data.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Null"
      variable = "s3:x-amz-server-side-encryption-aws-kms-key-id"
      values   = ["false"]
    }

    condition {
      test     = "StringNotEquals"
      variable = "s3:x-amz-server-side-encryption-aws-kms-key-id"
      values   = [aws_kms_key.data.arn]
    }
  }
}

resource "aws_s3_bucket_policy" "data" {
  bucket = aws_s3_bucket.data.id
  policy = data.aws_iam_policy_document.data_bucket.json

  depends_on = [aws_s3_bucket_public_access_block.data]
}

resource "aws_s3_object" "welcome" {
  bucket  = aws_s3_bucket.data.id
  key     = "app/welcome.txt"
  content = "This object is encrypted with the lab's own KMS key."

  depends_on = [aws_s3_bucket_server_side_encryption_configuration.data]
}

# -----------------------------------------------------------------------------
# 4. App config as an encrypted SecureString
# -----------------------------------------------------------------------------
resource "aws_ssm_parameter" "app_message" {
  name   = local.param_name
  type   = "SecureString"
  key_id = aws_kms_key.data.arn
  value  = "Config decrypted with the lab data key"
}

# Let the app role (Project 2) use the data key, but only through S3 and
# Parameter Store. It can't call KMS directly to decrypt anything else.
data "aws_iam_policy_document" "app_data" {
  statement {
    sid       = "ReadAppObjects"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.data.arn}/app/*"]
  }

  statement {
    sid       = "DecryptViaS3AndSsmOnly"
    effect    = "Allow"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.data.arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values = [
        "s3.${local.region}.amazonaws.com",
        "ssm.${local.region}.amazonaws.com",
      ]
    }
  }
}

resource "aws_iam_role_policy" "app_data" {
  name   = "app-encrypted-data"
  role   = var.app_role_name
  policy = data.aws_iam_policy_document.app_data.json
}

# -----------------------------------------------------------------------------
# 5. App server on an encrypted disk
# Private subnet, no public IP, IMDSv2 only, reached through the ALB.
# It serves a small page saying whether it could decrypt its config.
# -----------------------------------------------------------------------------
data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_instance" "app" {
  ami                    = data.aws_ssm_parameter.al2023.value
  instance_type          = var.instance_type
  subnet_id              = var.private_subnet_ids[0]
  vpc_security_group_ids = [var.app_sg_id]
  iam_instance_profile   = var.app_instance_profile_name

  user_data = templatefile("${path.module}/user_data.sh.tftpl", {
    param_name = local.param_name
    region     = local.region
    app_port   = var.app_port
  })

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }

  root_block_device {
    encrypted   = true
    kms_key_id  = aws_kms_key.data.arn
    volume_type = "gp3"
  }

  tags = {
    Name = "${var.name}-app"
  }

  depends_on = [aws_iam_role_policy.app_data, aws_ssm_parameter.app_message]
}

# -----------------------------------------------------------------------------
# 6. Load balancer with TLS
# No domain, so the certificate is self signed and imported into ACM.
# Browsers will warn, but the connection is still encrypted.
# Only 443 is open (Project 1's security group), so there's no plain HTTP
# listener at all.
# -----------------------------------------------------------------------------
resource "tls_private_key" "alb" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "alb" {
  private_key_pem       = tls_private_key.alb.private_key_pem
  validity_period_hours = 720

  subject {
    common_name  = "${var.name}.internal"
    organization = "Cloud Security Lab"
  }

  allowed_uses = [
    "key_encipherment",
    "digital_signature",
    "server_auth",
  ]
}

resource "aws_acm_certificate" "alb" {
  private_key      = tls_private_key.alb.private_key_pem
  certificate_body = tls_self_signed_cert.alb.cert_pem
}

resource "aws_lb" "app" {
  name                       = "${var.name}-alb"
  load_balancer_type         = "application"
  internal                   = false
  security_groups            = [var.alb_sg_id]
  subnets                    = var.public_subnet_ids
  drop_invalid_header_fields = true
}

resource "aws_lb_target_group" "app" {
  name     = "${var.name}-app"
  port     = var.app_port
  protocol = "HTTP"
  vpc_id   = var.vpc_id

  health_check {
    path    = "/"
    matcher = "200"
  }
}

resource "aws_lb_target_group_attachment" "app" {
  target_group_arn = aws_lb_target_group.app.arn
  target_id        = aws_instance.app.id
  port             = var.app_port
}

# TLS 1.3 and 1.2 only, forward secrecy ciphers only.
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.app.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = aws_acm_certificate.alb.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

# -----------------------------------------------------------------------------
# 7. Encrypted database
# Postgres in the private subnets, storage and backups encrypted with the
# data key, master password generated and kept in Secrets Manager (also
# encrypted with the data key), and SSL forced on every connection.
# -----------------------------------------------------------------------------
resource "aws_db_subnet_group" "this" {
  name       = "${var.name}-db"
  subnet_ids = var.private_subnet_ids
}

resource "aws_db_parameter_group" "this" {
  name   = "${var.name}-postgres16"
  family = "postgres16"

  # AWS records this one as pending-reboot. Saying so here stops Terraform
  # trying to change it on every apply. It's already live, because the
  # database was created with this parameter group.
  parameter {
    name         = "rds.force_ssl"
    value        = "1"
    apply_method = "pending-reboot"
  }
}

resource "aws_db_instance" "this" {
  identifier     = "${var.name}-db"
  engine         = "postgres"
  engine_version = "16"
  instance_class = var.db_instance_class

  allocated_storage = 20
  storage_type      = "gp3"
  storage_encrypted = true
  kms_key_id        = aws_kms_key.data.arn

  username                      = "labadmin"
  manage_master_user_password   = true
  master_user_secret_kms_key_id = aws_kms_key.data.arn

  db_subnet_group_name   = aws_db_subnet_group.this.name
  vpc_security_group_ids = [var.db_sg_id]
  parameter_group_name   = aws_db_parameter_group.this.name
  publicly_accessible    = false
  multi_az               = false
  port                   = var.db_port

  iam_database_authentication_enabled = true
  backup_retention_period             = 1
  copy_tags_to_snapshot               = true
  auto_minor_version_upgrade          = true
  apply_immediately                   = true
  skip_final_snapshot                 = true
  deletion_protection                 = false
}

# -----------------------------------------------------------------------------
# 8. Seeded misconfiguration (audit target)
# A bucket using the default AWS managed encryption (SSE-S3) with no
# HTTPS-only policy. Not public, nothing in it, but the encryption audit
# should flag it.
# -----------------------------------------------------------------------------
resource "aws_s3_bucket" "audit_target" {
  count         = var.create_audit_targets ? 1 : 0
  bucket        = "${var.name}-audit-target-${local.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "audit_target" {
  count                   = var.create_audit_targets ? 1 : 0
  bucket                  = aws_s3_bucket.audit_target[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_target" {
  count  = var.create_audit_targets ? 1 : 0
  bucket = aws_s3_bucket.audit_target[0].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
