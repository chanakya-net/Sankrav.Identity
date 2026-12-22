terraform {
  required_version = ">= 1.13.10"

  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.81" }
  }
}

locals {
  # One role assignment per app and item, so an app can read nothing else in the vault.
  grants = merge(flatten([
    for app, access in var.access : [
      { for name in access.secrets : "${app}/secrets/${name}" => { app = app, item = "secrets/${name}", role = "Key Vault Secrets User" } },
      { for name in access.keys : "${app}/keys/${name}" => { app = app, item = "keys/${name}", role = "Key Vault Crypto User" } },
    ]
  ])...)
}

resource "azurerm_key_vault" "main" {
  name                          = var.name
  resource_group_name           = var.resource_group_name
  location                      = var.location
  tenant_id                     = var.tenant_id
  sku_name                      = "standard"
  rbac_authorization_enabled    = true
  soft_delete_retention_days    = 90
  purge_protection_enabled      = true
  public_network_access_enabled = true

  lifecycle {
    prevent_destroy = true
  }
}

# OpenTofu knows only names. The setup script creates the keys and secret values.
resource "azurerm_role_assignment" "app" {
  for_each = local.grants

  scope                = "${azurerm_key_vault.main.id}/${each.value.item}"
  role_definition_name = each.value.role
  principal_id         = var.access[each.value.app].principal_id
  principal_type       = "ServicePrincipal"
}
