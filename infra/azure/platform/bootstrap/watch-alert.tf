# GitHub cannot report that it stopped running watch-platform.yml, so Azure does. The backup account gets about 100 signed-in requests
# a day from the VM, and at least 48 more from the workflow when no run is skipped. If either one stops, the sum falls below the limit.
resource "azurerm_monitor_action_group" "owner" {
  name                = "ag-platform-watch-dev"
  resource_group_name = azurerm_resource_group.platform.name
  short_name          = "watch-dev"

  email_receiver {
    name                    = "owner"
    email_address           = var.alert_email
    use_common_alert_schema = true
  }
}

resource "azurerm_monitor_metric_alert" "watch" {
  name                = "platform-dev-watch"
  resource_group_name = azurerm_resource_group.platform.name
  scopes              = ["${azurerm_storage_account.backup.id}/blobServices/default"]
  description         = "Watch Platform Dev has not run for most of the last day, or the VM has reported nothing. Look at both."
  severity            = 1
  frequency           = "PT1H"
  window_size         = "P1D"

  criteria {
    metric_namespace = "Microsoft.Storage/storageAccounts/blobServices"
    metric_name      = "Transactions"
    aggregation      = "Total"
    operator         = "LessThan"
    threshold        = 115

    # Strangers can send requests too, but they cannot sign in.
    dimension {
      name     = "Authentication"
      operator = "Include"
      values   = ["OAuth"]
    }
  }

  action {
    action_group_id = azurerm_monitor_action_group.owner.id
  }
}
