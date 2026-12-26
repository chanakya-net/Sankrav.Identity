variable "enable_product_vault_audit" {
  type        = bool
  description = "Disable only on a first bootstrap when neither product vault exists."
  default     = true
}

# Keep access records separate from workload storage, platform backups and state.
resource "azurerm_storage_account" "vault_audit" {
  name                            = "stsankravplatformaudit"
  resource_group_name             = azurerm_resource_group.platform.name
  location                        = azurerm_resource_group.platform.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  access_tier                     = "Hot"
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
  shared_access_key_enabled       = false

  network_rules {
    default_action = "Deny"
    bypass         = ["AzureServices"]
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "azurerm_storage_management_policy" "vault_audit" {
  storage_account_id = azurerm_storage_account.vault_audit.id
  rule {
    name    = "expire-vault-audit"
    enabled = true
    filters {
      prefix_match = ["insights-logs-auditevent/"]
      blob_types   = ["appendBlob", "blockBlob"]
    }
    actions {
      base_blob {
        delete_after_days_since_creation_greater_than = 30
      }
    }
  }
}

resource "azurerm_monitor_diagnostic_setting" "vault_audit" {
  for_each = merge({ platform = azurerm_key_vault.platform.id }, var.enable_product_vault_audit ? {
    messaging = "/subscriptions/${var.subscription_id}/resourceGroups/Sankrav-dev-Messaging/providers/Microsoft.KeyVault/vaults/kv-sankrav-msg-dev"
    retail    = "/subscriptions/${var.subscription_id}/resourceGroups/Sankrav-dev-Retail/providers/Microsoft.KeyVault/vaults/kv-sankrav-retail-dev"
  } : {})

  name               = "platform-vault-audit"
  target_resource_id = each.value
  storage_account_id = azurerm_storage_account.vault_audit.id
  enabled_log {
    category = "AuditEvent"
  }

  depends_on = [azurerm_storage_management_policy.vault_audit]
}
