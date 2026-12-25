terraform {
  required_version = ">= 1.13.10"

  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.81" }
  }
}

provider "azurerm" {
  features {}
  subscription_id                 = var.subscription_id
  resource_provider_registrations = "none"
  storage_use_azuread             = true
}

data "azurerm_client_config" "current" {}

resource "azurerm_resource_group" "platform" {
  name     = var.resource_group_name
  location = var.location

  lifecycle {
    prevent_destroy = true
  }
}

# Stops deletion through Azure itself. The pipeline may add locks but cannot remove them.
resource "azurerm_management_lock" "keep" {
  for_each = {
    backup = azurerm_storage_account.backup.id
    oidc   = azurerm_storage_account.oidc.id
    state  = azurerm_storage_account.state.id
    vault  = azurerm_key_vault.platform.id
  }

  name       = "keep-${each.key}"
  scope      = each.value
  lock_level = "CanNotDelete"
}

# The credit belongs to the subscription, so these budgets cover all of it. Only the owner can create them.
resource "azurerm_consumption_budget_subscription" "credit" {
  for_each = { early = 8000, late = 10500 }

  name            = "budget-sankrav-credit-${each.key}"
  subscription_id = "/subscriptions/${var.subscription_id}"
  amount          = each.value
  time_grain      = "Monthly"

  time_period {
    start_date = var.budget_start_date
  }

  dynamic "notification" {
    for_each = toset(["Actual", "Forecasted"])

    content {
      operator       = "GreaterThanOrEqualTo"
      threshold      = 100
      threshold_type = notification.value
      contact_emails = [var.alert_email]
    }
  }

  lifecycle {
    ignore_changes = [time_period]
  }
}
