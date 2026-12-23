terraform {
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

variable "project_id" {
  type = string
}

variable "region" {
  type    = string
  default = "us-central1"
}

resource "google_storage_bucket" "invoices" {
  name                        = "ledgerguard-invoices-${var.project_id}"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
}

resource "google_storage_bucket" "artifacts" {
  name                        = "ledgerguard-artifacts-${var.project_id}"
  location                    = var.region
  uniform_bucket_level_access = true
  lifecycle_rule {
    action {
      type = "Delete"
    }
    condition {
      age            = 30
      matches_prefix = ["staging/"]
    }
  }
}

resource "google_storage_bucket" "audit" {
  name                        = "ledgerguard-audit-${var.project_id}"
  location                    = var.region
  uniform_bucket_level_access = true
  retention_policy {
    retention_period = 220752000 # 7 years in seconds
    is_locked        = true
  }
}

resource "google_pubsub_topic" "jobs" {
  name = "ledgerguard-jobs"
}

resource "google_pubsub_topic" "dlq" {
  name = "ledgerguard-dlq"
}

resource "google_pubsub_subscription" "jobs" {
  name                 = "ledgerguard-jobs-sub"
  topic                = google_pubsub_topic.jobs.name
  ack_deadline_seconds = 60
  dead_letter_policy {
    dead_letter_topic     = google_pubsub_topic.dlq.id
    max_delivery_attempts = 5
  }
}

resource "google_secret_manager_secret" "jwt_signing_key" {
  secret_id = "ledgerguard-jwt-signing-key"
  replication {
    auto {}
  }
}

resource "google_secret_manager_secret" "audit_encryption_key" {
  secret_id = "ledgerguard-audit-encryption-key"
  replication {
    auto {}
  }
}
