locals {
  # The switches job lists by default. An operator supplies other arguments when starting it.
  job_arguments = { migrate = ["deploy"], switches = ["list-switches"] }
}

resource "azurerm_container_app_job" "migrations" {
  for_each = { for job, arguments in local.job_arguments : job => arguments if local.images[job] != null }

  name                         = local.job_names[each.key]
  container_app_environment_id = azurerm_container_app_environment.identity.id
  resource_group_name          = data.azurerm_resource_group.identity.name
  location                     = var.location
  workload_profile_name        = "Consumption"
  replica_retry_limit          = 0
  replica_timeout_in_seconds   = 1800

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.app["migrator"].id]
  }

  manual_trigger_config {
    parallelism              = 1
    replica_completion_count = 1
  }

  template {
    container {
      name   = "migrations"
      image  = local.images[each.key]
      cpu    = 0.25
      memory = "0.5Gi"
      args   = each.value

      dynamic "env" {
        for_each = local.job_settings

        content {
          name  = env.key
          value = env.value
        }
      }
    }
  }

  depends_on = [module.database]
}
