terraform {
  required_version = ">= 1.6"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

variable "environment" {
  type    = string
  default = "prod"
}

variable "location" {
  type    = string
  default = "eastus"
}

resource "azurerm_resource_group" "ledgerguard" {
  name     = "ledgerguard-${var.environment}"
  location = var.location
}

resource "azurerm_storage_account" "ledgerguard" {
  name                     = "ledgerguard${var.environment}"
  resource_group_name      = azurerm_resource_group.ledgerguard.name
  location                 = azurerm_resource_group.ledgerguard.location
  account_tier             = "Standard"
  account_replication_type = "ZRS"
  min_tls_version          = "TLS1_2"
}

resource "azurerm_storage_container" "invoices" {
  name                  = "ledgerguard-invoices"
  storage_account_name  = azurerm_storage_account.ledgerguard.name
  container_access_type = "private"
}

resource "azurerm_storage_container" "artifacts" {
  name                  = "ledgerguard-artifacts"
  storage_account_name  = azurerm_storage_account.ledgerguard.name
  container_access_type = "private"
}

resource "azurerm_storage_container" "audit" {
  name                  = "ledgerguard-audit"
  storage_account_name  = azurerm_storage_account.ledgerguard.name
  container_access_type = "private"
}

resource "azurerm_storage_management_policy" "staging_ttl" {
  storage_account_id = azurerm_storage_account.ledgerguard.id
  rule {
    name    = "staging-ttl-30d"
    enabled = true
    filters {
      prefix_match = ["ledgerguard-artifacts/staging/"]
      blob_types   = ["blockBlob"]
    }
    actions {
      base_blob {
        delete_after_days_since_modification_greater_than = 30
      }
    }
  }
}

resource "azurerm_storage_queue" "jobs" {
  name                 = "ledgerguard-jobs"
  storage_account_name = azurerm_storage_account.ledgerguard.name
}

resource "azurerm_storage_queue" "dlq" {
  name                 = "ledgerguard-dlq"
  storage_account_name = azurerm_storage_account.ledgerguard.name
}

resource "azurerm_key_vault" "ledgerguard" {
  name                = "ledgerguard-${var.environment}-kv"
  location            = azurerm_resource_group.ledgerguard.location
  resource_group_name = azurerm_resource_group.ledgerguard.name
  tenant_id           = "00000000-0000-0000-0000-000000000000"
  sku_name            = "standard"
  purge_protection_enabled = true
}
