data "aws_caller_identity" "current" {}

# 1. AWS KMS CMK in Mumbai (ap-south-1) for tenant pseudonymization & envelope encryption
data "aws_iam_policy_document" "kms_policy" {
  statement {
    sid    = "EnableRootKeyAdministration"
    effect = "Allow"

    principals {
      type = "AWS"
      identifiers = length(var.aws_kms_admin_arns) > 0 ? var.aws_kms_admin_arns : [
        "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
      ]
    }

    actions   = ["kms:*"]
    resources = ["*"]
  }

  statement {
    sid    = "AllowPrivacyCoreEnvelopeCryptoOnly"
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.privacy_core_control_plane.arn]
    }

    actions = [
      "kms:GenerateDataKey",
      "kms:GenerateDataKeyWithoutPlaintext",
      "kms:Decrypt",
      "kms:DescribeKey",
    ]
    resources = ["*"]
  }
}

resource "aws_kms_key" "tenant_envelope" {
  description             = "India-resident (ap-south-1) CMK for privacy-core tenant envelope encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  multi_region            = false
  policy                  = data.aws_iam_policy_document.kms_policy.json
}

resource "aws_kms_alias" "tenant_envelope" {
  name          = "alias/${local.name_prefix}-tenant-envelope"
  target_key_id = aws_kms_key.tenant_envelope.key_id
}

# 2. AWS S3 WORM Audit Archive in Mumbai (ap-south-1) with Object Lock
resource "aws_s3_bucket" "worm_audit_archive" {
  bucket              = "${local.name_prefix}-audit-worm-${data.aws_caller_identity.current.account_id}"
  object_lock_enabled = true
  force_destroy       = false
}

resource "aws_s3_bucket_public_access_block" "worm_audit_archive" {
  bucket = aws_s3_bucket.worm_audit_archive.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "worm_audit_archive" {
  bucket = aws_s3_bucket.worm_audit_archive.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "worm_audit_archive" {
  bucket = aws_s3_bucket.worm_audit_archive.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.tenant_envelope.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_object_lock_configuration" "worm_audit_archive" {
  bucket = aws_s3_bucket.worm_audit_archive.id

  rule {
    default_retention {
      mode = var.environment == "prod" ? "COMPLIANCE" : "GOVERNANCE"
      days = var.worm_audit_retention_days
    }
  }
}

# 3. AWS SES v2 in Mumbai (ap-south-1) for verification & compliance alerts
resource "aws_sesv2_configuration_set" "transactional" {
  configuration_set_name = "${local.name_prefix}-transactional"

  delivery_options {
    tls_policy = "REQUIRE"
  }

  reputation_options {
    reputation_metrics_enabled = true
  }
}

resource "aws_sesv2_email_identity" "domain" {
  email_identity         = var.ses_sender_domain
  configuration_set_name = aws_sesv2_configuration_set.transactional.configuration_set_name
}

# 4. Least-Privilege IAM Role for privacy-core (doc-worker NEVER receives AWS credentials)
data "aws_iam_policy_document" "privacy_core_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }
}

resource "aws_iam_role" "privacy_core_control_plane" {
  name               = "${local.name_prefix}-privacy-core-role"
  assume_role_policy = data.aws_iam_policy_document.privacy_core_assume_role.json
}

data "aws_iam_policy_document" "privacy_core_permissions" {
  statement {
    sid    = "WormAuditPutOnly"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:GetObject",
      "s3:ListBucket",
    ]
    resources = [
      aws_s3_bucket.worm_audit_archive.arn,
      "${aws_s3_bucket.worm_audit_archive.arn}/*",
    ]
  }

  statement {
    sid       = "SesTransactionalSend"
    effect    = "Allow"
    actions   = ["ses:SendEmail", "ses:SendRawEmail"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "privacy_core_permissions" {
  name   = "${local.name_prefix}-privacy-core-policy"
  role   = aws_iam_role.privacy_core_control_plane.id
  policy = data.aws_iam_policy_document.privacy_core_permissions.json
}
