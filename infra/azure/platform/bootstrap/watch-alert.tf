# GitHub cannot report that it stopped running watch-platform.yml, so Azure does. Each run downloads the VM's report once, which makes
# 48 downloads a day. The VM itself only downloads from this account when it recovers, so its own requests cannot hide a silent workflow.
# A silent VM makes the workflow fail.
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
  description         = "Watch Platform Dev has read the VM's report fewer than 12 times in the last day. Look at its runs on GitHub."
  severity            = 1
  frequency           = "PT1H"
  window_size         = "P1D"

  criteria {
    metric_namespace = "Microsoft.Storage/storageAccounts/blobServices"
    metric_name      = "Transactions"
    aggregation      = "Total"
    operator         = "LessThan"
    threshold        = 12

    # Strangers can send requests too, but they cannot sign in.
    dimension {
      name     = "Authentication"
      operator = "Include"
      values   = ["OAuth"]
    }

    dimension {
      name     = "ApiName"
      operator = "Include"
      values   = ["GetBlob"]
    }

    dimension {
      name     = "ResponseType"
      operator = "Include"
      values   = ["Success"]
    }
  }

  action {
    action_group_id = azurerm_monitor_action_group.owner.id
  }
}
