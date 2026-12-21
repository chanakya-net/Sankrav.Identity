resource "azurerm_postgresql_flexible_server_configuration" "require_tls" {
  name      = "require_secure_transport"
  server_id = azurerm_postgresql_flexible_server.identity.id
  value     = "ON"
}

resource "azurerm_monitor_diagnostic_setting" "platform" {
  for_each = {
    vault    = azurerm_key_vault.identity.id
    postgres = azurerm_postgresql_flexible_server.identity.id
  }
  name                       = "identity-${each.key}-diagnostics"
  target_resource_id         = each.value
  log_analytics_workspace_id = azurerm_log_analytics_workspace.identity.id
  enabled_log {
    category = each.key == "vault" ? "AuditEvent" : "PostgreSQLLogs"
  }
  enabled_metric {
    category = "AllMetrics"
  }
}

resource "azurerm_monitor_diagnostic_setting" "product" {
  for_each                   = local.product_readers
  name                       = "identity-product-${each.key}-diagnostics"
  target_resource_id         = azurerm_key_vault.product[each.key].id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.identity.id
  enabled_log {
    category = "AuditEvent"
  }
  enabled_metric {
    category = "AllMetrics"
  }
}

variable "monitor_action_group_id" {
  type        = string
  description = "Existing Azure Monitor action group receiving restart and signing-key incidents."
}

resource "azurerm_monitor_metric_alert" "restarts" {
  for_each = {
    host   = azurerm_container_app.host.id
    worker = azurerm_container_app.worker.id
  }
  name                = "identity-${var.environment}-${each.key}-restarts"
  resource_group_name = azurerm_resource_group.identity.name
  scopes              = [each.value]
  description         = "Check revision health, memory pressure and startup dependencies."
  severity            = 2
  frequency           = "PT1M"
  window_size         = "PT5M"
  criteria {
    metric_namespace = "Microsoft.App/containerApps"
    metric_name      = "RestartCount"
    aggregation      = "Total"
    operator         = "GreaterThan"
    threshold        = 0
  }
  action {
    action_group_id = var.monitor_action_group_id
  }
}

resource "azurerm_monitor_scheduled_query_rules_alert_v2" "signing_key_degraded" {
  count                 = var.enable_signing_key_log_alert ? 1 : 0
  name                  = "identity-${var.environment}-host-signing-key-degraded"
  resource_group_name   = azurerm_resource_group.identity.name
  location              = azurerm_resource_group.identity.location
  scopes                = [azurerm_log_analytics_workspace.identity.id]
  description           = "Alerts when Host loses signing keys, retains a fallback key set, serves a partial JWKS set, or skips an unreadable key."
  severity              = 1
  evaluation_frequency  = "PT1M"
  window_duration       = "PT5M"
  skip_query_validation = true

  criteria {
    query                   = <<-KQL
      ContainerAppConsoleLogs_CL
      | where ContainerAppName_s == "${azurerm_container_app.host.name}"
      | where Log_s has_any ("Signing key unavailable:", "retaining non-denied", "Skipping unreadable non-active signing key", "retaining verified JWKS set", "serving partial JWKS set")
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
    action_groups = [var.monitor_action_group_id]
  }
}

resource "azurerm_monitor_scheduled_query_rules_alert_v2" "event_delivery_degraded" {
  count                 = var.enable_signing_key_log_alert ? 1 : 0
  name                  = "identity-${var.environment}-worker-event-delivery-degraded"
  resource_group_name   = azurerm_resource_group.identity.name
  location              = azurerm_resource_group.identity.location
  scopes                = [azurerm_log_analytics_workspace.identity.id]
  description           = "Alerts when Worker reports a delivery setting refresh failure, event outbox lag, quarantined events, repeated failure escalation, or missing signing/issuer config."
  severity              = 1
  evaluation_frequency  = "PT1M"
  window_duration       = "PT5M"
  skip_query_validation = true

  criteria {
    query                   = <<-KQL
      ContainerAppConsoleLogs_CL
      | where ContainerAppName_s == "${azurerm_container_app.worker.name}"
      | where Log_s has_any ("Delivery setting refresh failed", "Event outbox lag alert", "Event outbox quarantine alert", "Event delivery escalated", "signing_key_unavailable", "issuer_unconfigured")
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
    action_groups = [var.monitor_action_group_id]
  }
}

resource "azurerm_monitor_scheduled_query_rules_alert_v2" "operational_sample" {
  count                 = var.enable_signing_key_log_alert && var.operational_observer_name != null ? 1 : 0
  name                  = "identity-${var.environment}-operational-sample"
  resource_group_name   = azurerm_resource_group.identity.name
  location              = azurerm_resource_group.identity.location
  scopes                = [azurerm_log_analytics_workspace.identity.id]
  description           = "Inspect the independent collector, proof limiter, audit checkpoint, SMS usage and sign-in probes. Freeze affected writes on integrity failure."
  severity              = 1
  evaluation_frequency  = "PT1M"
  window_duration       = "PT10M"
  skip_query_validation = true

  criteria {
    query                   = <<-KQL
      ContainerAppConsoleLogs_CL
      | where ContainerAppName_s == "${var.operational_observer_name}"
      | summarize failures=countif(Log_s startswith "SankravIdentityOperationalAlarm "),
                  heartbeat=maxif(TimeGenerated, Log_s startswith "SankravIdentityObservationOK")
      | where failures > 0 or isnull(heartbeat) or heartbeat < ago(5m)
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
    action_groups = [var.monitor_action_group_id]
  }
}
