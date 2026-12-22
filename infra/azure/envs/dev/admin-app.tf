# The operators' console. Public in Dev, and protected by a password and an authenticator code.
resource "azurerm_container_app" "admin" {
  count = local.images.admin == null ? 0 : 1

  name                         = local.app_names.admin
  container_app_environment_id = azurerm_container_app_environment.identity.id
  resource_group_name          = data.azurerm_resource_group.identity.name
  revision_mode                = "Single"
  workload_profile_name        = "Consumption"

  identity {
    type         = "UserAssigned"
    identity_ids = [for name in ["admin", "operator-auth"] : azurerm_user_assigned_identity.app[name].id]
  }

  ingress {
    external_enabled           = true
    allow_insecure_connections = false
    target_port                = 8080
    transport                  = "auto"

    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  template {
    # Sleeps when nobody uses it, so it costs almost nothing. The next visit waits while it starts.
    min_replicas = 0
    max_replicas = 1

    container {
      name   = "admin"
      image  = local.images.admin
      cpu    = 0.25
      memory = "0.5Gi"

      dynamic "env" {
        for_each = local.admin_settings

        content {
          name  = env.key
          value = env.value
        }
      }

      startup_probe {
        transport               = "TCP"
        port                    = 8080
        interval_seconds        = 5
        timeout                 = 5
        failure_count_threshold = 30
      }

      liveness_probe {
        transport               = "TCP"
        port                    = 8080
        interval_seconds        = 10
        timeout                 = 5
        failure_count_threshold = 3
      }

      # Stays unready until two active operators exist.
      readiness_probe {
        transport               = "HTTP"
        path                    = "/health/ready"
        port                    = 8080
        interval_seconds        = 10
        timeout                 = 5
        failure_count_threshold = 3

        header {
          name  = "Host"
          value = local.admin_host_name
        }
      }
    }
  }

  lifecycle {
    precondition {
      condition     = var.admin_database_ready
      error_message = "Create Admin's database roles and tables first, then set admin_database_ready."
    }
  }

  depends_on = [module.database, module.key_vault]
}
