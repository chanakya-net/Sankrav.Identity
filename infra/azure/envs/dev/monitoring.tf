locals {
  running_apps = merge(
    { for app in azurerm_container_app.host : "host" => app.id },
    { for app in azurerm_container_app.worker : "worker" => app.id },
  )

  log_alerts = var.enable_log_alerts ? {
    signing-keys = {
      app         = local.app_names.host
      description = "Host cannot use a signing key, or is serving an older or partial key set."
      phrases = [
        "Signing key unavailable:",
        "retaining non-denied",
        "Skipping unreadable non-active signing key",
        "retaining verified JWKS set",
        "serving partial JWKS set",
      ]
    }
    event-delivery = {
      app         = local.app_names.worker
      description = "Worker is late, failing or blocked when delivering events."
      phrases = [
        "Delivery setting refresh failed",
        "Event outbox lag alert",
        "Event outbox quarantine alert",
        "Event delivery escalated",
        "signing_key_unavailable",
        "issuer_unconfigured",
      ]
    }
  } : {}
}

resource "azurerm_log_analytics_workspace" "identity" {
  name                = "log-sankrav-identity-dev"
  resource_group_name = data.azurerm_resource_group.identity.name
  location            = var.location
  sku                 = "PerGB2018"
  retention_in_days   = 30
  daily_quota_gb      = 0.5
}

resource "azurerm_monitor_diagnostic_setting" "audit" {
  for_each = {
    postgres = { id = module.database.id, log = "PostgreSQLLogs" }
    vault    = { id = module.key_vault.id, log = "AuditEvent" }
  }

  name                       = "identity-${each.key}-logs"
  target_resource_id         = each.value.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.identity.id

  enabled_log {
    category = each.value.log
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

resource "azurerm_monitor_metric_alert" "restarts" {
  for_each = local.running_apps

  name                = "identity-dev-${each.key}-restarts"
  resource_group_name = data.azurerm_resource_group.identity.name
  scopes              = [each.value]
  description         = "The app restarted. Check its health, memory and startup dependencies."
  severity            = 2
  frequency           = "PT5M"
  window_size         = "PT15M"

  criteria {
    metric_namespace = "Microsoft.App/containerApps"
    metric_name      = "RestartCount"
    aggregation      = "Total"
    operator         = "GreaterThan"
    threshold        = 0
  }

  action {
    action_group_id = azurerm_monitor_action_group.operators.id
  }
}

# Azure creates the log table with the first log line, so these stay off until the apps have run.
resource "azurerm_monitor_scheduled_query_rules_alert_v2" "logs" {
  for_each = local.log_alerts

  name                 = "identity-dev-${each.key}"
  resource_group_name  = data.azurerm_resource_group.identity.name
  location             = var.location
  scopes               = [azurerm_log_analytics_workspace.identity.id]
  description          = each.value.description
  severity             = 1
  evaluation_frequency = "PT15M"
  window_duration      = "PT15M"

  criteria {
    query                   = <<-KQL
      ContainerAppConsoleLogs_CL
      | where ContainerAppName_s == "${each.value.app}"
      | where Log_s has_any (${join(", ", formatlist("%q", each.value.phrases))})
    KQL
    time_aggregation_method = "Count"
    operator                = "GreaterThan"
    threshold               = 0

    failing_periods {
      minimum_failing_periods_to_trigger_alert = 1
      number_of_evaluation_periods             = 1
    }
  }

  action {
    action_groups = [azurerm_monitor_action_group.operators.id]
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
