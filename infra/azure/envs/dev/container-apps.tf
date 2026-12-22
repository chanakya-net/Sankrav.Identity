resource "azurerm_container_app_environment" "identity" {
  # Without a logs destination Azure only streams console output live. The apps send their logs to the OTLP provider.
  name                = "cae-sankrav-identity-dev"
  resource_group_name = data.azurerm_resource_group.identity.name
  location            = var.location

  workload_profile {
    name                  = "Consumption"
    workload_profile_type = "Consumption"
  }

  lifecycle {
    # Replacing the environment changes the free hostname, which is also the token issuer.
    prevent_destroy = true
  }
}

resource "azurerm_container_app" "host" {
  count = local.images.host == null ? 0 : 1

  name                         = local.app_names.host
  container_app_environment_id = azurerm_container_app_environment.identity.id
  resource_group_name          = data.azurerm_resource_group.identity.name
  revision_mode                = "Single"
  workload_profile_name        = "Consumption"

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.app["host"].id]
  }

  secret {
    name                = local.telemetry_secret_name
    identity            = azurerm_user_assigned_identity.app["host"].id
    key_vault_secret_id = "${module.key_vault.uri}secrets/${local.telemetry_secret_name}"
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
    min_replicas = 1
    max_replicas = 1

    container {
      name   = "host"
      image  = local.images.host
      cpu    = 0.25
      memory = "0.5Gi"

      dynamic "env" {
        for_each = local.host_settings

        content {
          name  = env.key
          value = env.value
        }
      }

      dynamic "env" {
        for_each = local.telemetry_secret_settings

        content {
          name        = env.key
          secret_name = env.value
        }
      }

      # Probes must send a hostname that AllowedHosts accepts.
      startup_probe {
        transport               = "HTTP"
        path                    = "/health/live"
        port                    = 8080
        interval_seconds        = 10
        timeout                 = 5
        failure_count_threshold = 30

        header {
          name  = "Host"
          value = local.host_name
        }
      }

      liveness_probe {
        transport               = "HTTP"
        path                    = "/health/live"
        port                    = 8080
        interval_seconds        = 10
        timeout                 = 5
        failure_count_threshold = 3

        header {
          name  = "Host"
          value = local.host_name
        }
      }

      readiness_probe {
        transport               = "HTTP"
        path                    = "/health/ready"
        port                    = 8080
        interval_seconds        = 10
        timeout                 = 5
        failure_count_threshold = 3

        header {
          name  = "Host"
          value = local.host_name
        }
      }
    }
  }

  depends_on = [module.database, module.key_vault]
}

resource "azurerm_container_app" "worker" {
  count = local.images.worker == null ? 0 : 1

  name                         = local.app_names.worker
  container_app_environment_id = azurerm_container_app_environment.identity.id
  resource_group_name          = data.azurerm_resource_group.identity.name
  revision_mode                = "Single"
  workload_profile_name        = "Consumption"

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.app["worker"].id]
  }

  dynamic "secret" {
    for_each = toset(concat(local.smtp_secret_names, [local.telemetry_secret_name]))

    content {
      name                = secret.value
      identity            = azurerm_user_assigned_identity.app["worker"].id
      key_vault_secret_id = "${module.key_vault.uri}secrets/${secret.value}"
    }
  }

  template {
    # Worker polls for messages, so nothing would wake it from zero copies.
    min_replicas = 1
    max_replicas = 1

    volume {
      name         = "smtp"
      storage_type = "Secret"
    }

    container {
      name   = "worker"
      image  = local.images.worker
      cpu    = 0.25
      memory = "0.5Gi"

      dynamic "env" {
        for_each = local.worker_settings

        content {
          name  = env.key
          value = env.value
        }
      }

      dynamic "env" {
        for_each = local.worker_secret_settings

        content {
          name        = env.key
          secret_name = env.value
        }
      }

      volume_mounts {
        name = "smtp"
        path = local.smtp_mount_path
      }

      startup_probe {
        transport               = "HTTP"
        path                    = "/health/live"
        port                    = 8081
        interval_seconds        = 10
        timeout                 = 5
        failure_count_threshold = 30

        header {
          name  = "Host"
          value = "localhost"
        }
      }

      liveness_probe {
        transport               = "HTTP"
        path                    = "/health/live"
        port                    = 8081
        interval_seconds        = 10
        timeout                 = 5
        failure_count_threshold = 3

        header {
          name  = "Host"
          value = "localhost"
        }
      }

      readiness_probe {
        transport               = "HTTP"
        path                    = "/health/ready"
        port                    = 8081
        interval_seconds        = 10
        timeout                 = 5
        failure_count_threshold = 3

        header {
          name  = "Host"
          value = "localhost"
        }
      }
    }
  }

  depends_on = [module.database, module.key_vault]
}
