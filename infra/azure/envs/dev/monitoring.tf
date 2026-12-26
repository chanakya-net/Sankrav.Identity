# Shows who used the signing keys and secrets. The bootstrap root owns the storage, so the deploy identity cannot read or change it.
resource "azurerm_monitor_diagnostic_setting" "vault_audit" {
  name               = "identity-vault-audit"
  target_resource_id = module.key_vault.id
  storage_account_id = "${data.azurerm_resource_group.identity.id}/providers/Microsoft.Storage/storageAccounts/${var.audit_storage_account_name}"

  enabled_log {
    category = "AuditEvent"
  }
}

resource "azurerm_monitor_diagnostic_setting" "product_vault_audit" {
  for_each = azurerm_key_vault.products

  name               = "identity-vault-audit"
  target_resource_id = each.value.id
  storage_account_id = azurerm_monitor_diagnostic_setting.vault_audit.storage_account_id

  enabled_log {
    category = "AuditEvent"
  }
}

resource "azurerm_monitor_action_group" "operators" {
  name                = "ag-sankrav-identity-dev"
  resource_group_name = data.azurerm_resource_group.identity.name
  short_name          = "identity-dev"

  email_receiver {
    name                    = "operators"
    email_address           = var.alert_email
    use_common_alert_schema = true
  }
}

resource "azurerm_consumption_budget_resource_group" "identity" {
  name              = "budget-sankrav-identity-dev"
  resource_group_id = data.azurerm_resource_group.identity.id
  amount            = var.monthly_budget
  time_grain        = "Monthly"

  time_period {
    start_date = var.budget_start_date
  }

  dynamic "notification" {
    for_each = { actual = { type = "Actual", threshold = 80 }, forecast = { type = "Forecasted", threshold = 100 } }

    content {
      operator       = "GreaterThan"
      threshold      = notification.value.threshold
      threshold_type = notification.value.type
      contact_emails = [var.alert_email]
    }
  }

  lifecycle {
    ignore_changes = [time_period]
  }
}
