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

variable "monitor_action_group_id" {
  type        = string
  description = "Existing Azure Monitor action group receiving restart incidents."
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
