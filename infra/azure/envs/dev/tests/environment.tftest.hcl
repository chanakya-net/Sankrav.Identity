# Runs offline: the mocked provider never contacts Azure.
mock_provider "azurerm" {
  mock_data "azurerm_client_config" {
    defaults = { tenant_id = "33333333-3333-3333-3333-333333333333" }
  }

  mock_data "azurerm_resource_group" {
    defaults = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test" }
  }

  mock_resource "azurerm_user_assigned_identity" {
    defaults = {
      id           = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test/providers/Microsoft.ManagedIdentity/userAssignedIdentities/app"
      client_id    = "44444444-4444-4444-4444-444444444444"
      principal_id = "11111111-1111-1111-1111-111111111111"
    }
  }

  mock_resource "azurerm_key_vault" {
    defaults = {
      id        = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test/providers/Microsoft.KeyVault/vaults/kv-test"
      vault_uri = "https://kv-test.vault.azure.net/"
    }
  }

  mock_resource "azurerm_postgresql_flexible_server" {
    defaults = {
      id   = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test/providers/Microsoft.DBforPostgreSQL/flexibleServers/test"
      fqdn = "test.postgres.database.azure.com"
    }
  }
}

variables {
  subscription_id        = "00000000-0000-0000-0000-000000000000"
  alert_email            = "alerts@example.com"
  monthly_budget         = 80
  database_administrator = { object_id = "55555555-5555-5555-5555-555555555555", principal_name = "administrator@example.com" }
}

run "every_login_has_its_own_identity" {
  command = plan

  assert {
    condition = (
      toset(keys(azurerm_user_assigned_identity.app)) == toset(["admin", "host", "migrator", "operator-auth", "publisher", "worker"])
      && toset(keys(local.database_logins)) == toset(keys(azurerm_user_assigned_identity.app))
      && length(distinct(values(local.database_logins))) == 6
    )
    error_message = "Every app on the cluster signs in to PostgreSQL with its own Azure identity."
  }
}

run "only_the_cluster_reaches_the_database" {
  command = plan

  assert {
    condition = (
      toset(keys(module.database.allowed_ip_addresses)) == toset(["20.207.103.206"])
    )
    error_message = "The VM is the only address that may connect."
  }
}

run "product_secrets_stay_apart" {
  command = plan

  assert {
    condition = { for key, grant in azurerm_role_assignment.product_vaults : key => grant.role_definition_name } == {
      "host/host"        = "Key Vault Secrets User"
      "worker/worker"    = "Key Vault Secrets User"
      "publisher/host"   = "Key Vault Secrets Officer"
      "publisher/worker" = "Key Vault Secrets Officer"
    }
    error_message = "Host and Worker may only read their own product vault. Only Publisher may write."
  }
}

run "vault_access_log_goes_to_the_audit_storage" {
  command = plan

  assert {
    condition = (
      endswith(azurerm_monitor_diagnostic_setting.vault_audit.storage_account_id, "/storageAccounts/${var.audit_storage_account_name}")
      && one(azurerm_monitor_diagnostic_setting.vault_audit.enabled_log).category == "AuditEvent"
      && toset(keys(azurerm_monitor_diagnostic_setting.product_vault_audit)) == toset(["host", "worker"])
    )
    error_message = "Use of the signing keys and product secrets must stay on record."
  }
}
