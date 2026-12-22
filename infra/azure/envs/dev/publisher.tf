# Publisher connects products after two operators approve them, and creates the secrets that a product shares with Identity.
locals {
  # One vault per reader, so Host cannot read the secrets that Worker uses, and Publisher never touches the main vault.
  product_vaults = var.publisher_enabled ? var.product_key_vault_names : {}

  product_vault_access = {
    for grant in flatten([
      for vault in keys(local.product_vaults) : [
        { vault = vault, app = vault, role = "Key Vault Secrets User" },
        { vault = vault, app = "publisher", role = "Key Vault Secrets Officer" },
      ]
    ]) : "${grant.app}/${grant.vault}" => grant
  }

  publisher_host_name = "${local.app_names.publisher}.${azurerm_container_app_environment.identity.default_domain}"

  publisher_settings = var.publisher_enabled ? merge(local.common_settings.publisher, local.proxy_settings, {
    AllowedHosts                 = local.publisher_host_name
    ConnectionStrings__Publisher = local.database_connections.publisher
    IdentityPlatform__IssuerUri  = local.issuer
    Publishing__Enabled          = "true"
    # Must equal Admin's environment name in lower case.
    Publishing__Environment = "production"
    Publishing__Zone        = var.product_zone
    Publishing__HostVault   = azurerm_key_vault.products["host"].vault_uri
    Publishing__WorkerVault = azurerm_key_vault.products["worker"].vault_uri
    # Dev has no private network, so products use public addresses that can change. Operators approve the exact ones.
    Publishing__AllowPublicReceivers = "true"
    Publishing__PublicNetwork        = "0.0.0.0/0"
    Publishing__ReceiverNetwork      = "0.0.0.0/0"
    }, var.rehearsal_certificate == null ? {} : {
    Publishing__RehearsalCertificate = var.rehearsal_certificate
    # Address of the test copy that scripts/rehearsal starts. It exists only on the machine that runs the tests.
    Publishing__RehearsalIssuer = "https://accounts.sankrav.test:8443"
  }) : {}
}

resource "azurerm_key_vault" "products" {
  for_each = local.product_vaults

  name                          = each.value
  resource_group_name           = data.azurerm_resource_group.identity.name
  location                      = var.location
  tenant_id                     = data.azurerm_client_config.current.tenant_id
  sku_name                      = "standard"
  rbac_authorization_enabled    = true
  soft_delete_retention_days    = 90
  purge_protection_enabled      = true
  public_network_access_enabled = true

  lifecycle {
    prevent_destroy = true
  }
}

resource "azurerm_role_assignment" "product_vaults" {
  for_each = local.product_vault_access

  scope                = azurerm_key_vault.products[each.value.vault].id
  role_definition_name = each.value.role
  principal_id         = azurerm_user_assigned_identity.app[each.value.app].principal_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_container_app" "publisher" {
  count = local.images.publisher == null ? 0 : 1

  name                         = local.app_names.publisher
  container_app_environment_id = azurerm_container_app_environment.identity.id
  resource_group_name          = data.azurerm_resource_group.identity.name
  revision_mode                = "Single"
  workload_profile_name        = "Consumption"

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.app["publisher"].id]
  }

  ingress {
    external_enabled           = true
    allow_insecure_connections = false
    # Azure asks every caller for a certificate and passes it on. Publisher then accepts only the approved ones.
    client_certificate_mode = "require"
    target_port             = 8080
    transport               = "auto"

    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  template {
    # Publisher looks for approved work every second, so nothing would wake it from zero copies.
    min_replicas = 1
    max_replicas = 1

    container {
      name   = "publisher"
      image  = local.images.publisher
      cpu    = 0.25
      memory = "0.5Gi"

      dynamic "env" {
        for_each = local.publisher_settings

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

      # Stays unready until its database grants and two operators exist.
      readiness_probe {
        transport               = "HTTP"
        path                    = "/health/ready"
        port                    = 8080
        interval_seconds        = 10
        timeout                 = 5
        failure_count_threshold = 3

        header {
          name  = "Host"
          value = local.publisher_host_name
        }
      }
    }
  }

  lifecycle {
    precondition {
      condition     = var.publisher_database_ready && length(var.trusted_proxy_cidrs) > 0
      error_message = "Set publisher_database_ready after creating Publisher's database role, and set trusted_proxy_cidrs."
    }
  }

  depends_on = [module.database, azurerm_role_assignment.product_vaults]
}
