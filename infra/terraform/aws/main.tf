terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "environment" {
  type    = string
  default = "prod"
}

variable "audit_retention_days" {
  type    = number
  default = 2555 # 7 years
}

resource "aws_s3_bucket" "invoices" {
  bucket = "ledgerguard-invoices-${var.environment}"
}

resource "aws_s3_bucket" "artifacts" {
  bucket = "ledgerguard-artifacts-${var.environment}"
}

resource "aws_s3_bucket_lifecycle_configuration" "artifacts_ttl" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    id     = "staging-ttl-30d"
    status = "Enabled"
    filter {
      prefix = "staging/"
    }
    expiration {
      days = 30
    }
  }
}

resource "aws_s3_bucket" "audit" {
  bucket              = "ledgerguard-audit-${var.environment}"
  object_lock_enabled = true
}

resource "aws_s3_bucket_object_lock_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.audit_retention_days
    }
  }
}

resource "aws_s3_bucket_public_access_block" "audit" {
  bucket                  = aws_s3_bucket.audit.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_sqs_queue" "dlq" {
  name                      = "ledgerguard-dlq"
  message_retention_seconds = 1209600
}

resource "aws_sqs_queue" "jobs" {
  name                       = "ledgerguard-jobs"
  visibility_timeout_seconds = 60
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dlq.arn
    maxReceiveCount     = 3
  })
}

resource "aws_secretsmanager_secret" "jwt_signing_key" {
  name = "ledgerguard/jwt-signing-key"
}

resource "aws_secretsmanager_secret" "audit_encryption_key" {
  name = "ledgerguard/audit-encryption-key"
}

output "jobs_queue_url" {
  value = aws_sqs_queue.jobs.url
}
