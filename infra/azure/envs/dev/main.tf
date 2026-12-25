data "azurerm_client_config" "current" {}

data "azurerm_resource_group" "identity" {
  name = var.resource_group_name
}

# Hyderabad, as in IntelliBill. Container Apps is not offered there, so everything else stays in Central India.
module "database" {
  source = "../../modules/database"

  server_name          = var.postgres_server_name
  database_name        = "sankrav_identity"
  resource_group_name  = data.azurerm_resource_group.identity.name
  location             = var.postgres_location
  tenant_id            = data.azurerm_client_config.current.tenant_id
  administrator        = var.database_administrator
  allowed_ip_addresses = setunion(var.container_apps_outbound_ips, [var.cluster_ip_address])
  allow_all_azure      = var.allow_all_azure_to_database
}

module "key_vault" {
  source = "../../modules/key-vault"

  name                = var.key_vault_name
  resource_group_name = data.azurerm_resource_group.identity.name
  location            = var.location
  tenant_id           = data.azurerm_client_config.current.tenant_id

  access = {
    admin = {
      principal_id = azurerm_user_assigned_identity.app["admin"].principal_id
      keys         = [var.admin_login_key_id]
      secrets      = []
    }
    host = {
      principal_id = azurerm_user_assigned_identity.app["host"].principal_id
      keys         = setunion([var.key_ids.signing], var.additional_signing_key_ids)
      secrets = [
        "account-delivery-v1",
        "account-mfa-v1",
        "account-proof-v1",
        "identity--dp-master-key--${var.key_ids.data_protection}",
        "identity--encryption-key--${var.key_ids.encryption}",
        "identity--health-probe",
        local.telemetry_secret_name,
      ]
    }
    worker = {
      principal_id = azurerm_user_assigned_identity.app["worker"].principal_id
      keys         = var.event_key_ids
      secrets      = concat(["account-delivery-v1", "identity--health-probe", local.telemetry_secret_name], local.smtp_secret_names)
    }
  }
}
