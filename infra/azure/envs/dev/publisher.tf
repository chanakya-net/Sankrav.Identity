# Publisher connects products after two operators approve them, and creates the secrets that a product shares with Identity.
locals {
  # One vault per reader, so Host cannot read the secrets that Worker uses, and Publisher never touches the main vault.
  product_vault_access = {
    for grant in flatten([
      for vault in keys(var.product_key_vault_names) : [
        { vault = vault, app = vault, role = "Key Vault Secrets User" },
        { vault = vault, app = "publisher", role = "Key Vault Secrets Officer" },
      ]
    ]) : "${grant.app}/${grant.vault}" => grant
  }
}

resource "azurerm_key_vault" "products" {
  for_each = var.product_key_vault_names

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
