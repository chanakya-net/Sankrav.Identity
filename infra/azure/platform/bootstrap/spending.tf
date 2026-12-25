# Every morning at about 08:30 in India the owner gets an email with the month's costs, per day and per Azure service.
resource "azurerm_subscription_cost_management_view" "daily" {
  name            = "sankrav-daily-spending"
  display_name    = "Sankrav daily spending"
  subscription_id = "/subscriptions/${var.subscription_id}"
  chart_type      = "StackedColumn"
  accumulated     = false
  report_type     = "Usage"
  timeframe       = "MonthToDate"

  dataset {
    granularity = "Daily"

    aggregation {
      name        = "totalCost"
      column_name = "Cost"
    }

    grouping {
      type = "Dimension"
      name = "ServiceName"
    }
  }

  # Azure wants exactly three for a chart.
  dynamic "pivot" {
    for_each = ["ServiceName", "ResourceGroupName", "ResourceId"]

    content {
      type = "Dimension"
      name = pivot.value
    }
  }
}

resource "azurerm_cost_management_scheduled_action" "daily" {
  name                 = "sankrav-daily-spending"
  display_name         = "Sankrav daily spending"
  view_id              = azurerm_subscription_cost_management_view.daily.id
  email_address_sender = var.alert_email
  email_addresses      = [var.alert_email]
  email_subject        = "Sankrav: Azure costs this month"
  message              = "Costs per day and per service. Look for a service that was free before, such as the databases."
  frequency            = "Daily"
  hour_of_day          = 3
  start_date           = "2026-12-26T00:00:00Z"
  # Azure allows one year at most. Move both dates before it ends, or the emails stop.
  end_date = "2027-12-25T00:00:00Z"
}
