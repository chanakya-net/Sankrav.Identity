# Dedicated product stores contain no platform keys, operator factors or DB credentials.
# Reader boundaries are fixed. Per-client workload access is resolved by the binding API.
locals {
  product_readers = {
    host   = azurerm_user_assigned_identity.host.principal_id
    worker = azurerm_user_assigned_identity.worker.principal_id
  }
}

resource "azurerm_user_assigned_identity" "publisher" {
  name                = "uami-sankrav-identity-publisher-${var.environment}"
  location            = azurerm_resource_group.identity.location
  resource_group_name = azurerm_resource_group.identity.name
  tags                = var.tags
}

resource "azurerm_key_vault" "product" {
  for_each                      = local.product_readers
  name                          = "sk-id-${each.key}-${var.environment}"
  location                      = azurerm_resource_group.identity.location
  resource_group_name           = azurerm_resource_group.identity.name
  tenant_id                     = var.tenant_id
  sku_name                      = "standard"
  rbac_authorization_enabled    = true
  purge_protection_enabled      = true
  soft_delete_retention_days    = 90
  public_network_access_enabled = false
  tags                          = var.tags
  network_acls {
    default_action = "Deny"
    bypass         = "None"
  }
}

resource "azurerm_private_endpoint" "product" {
  for_each            = local.product_readers
  name                = "pe-kv-id-${each.key}-${var.environment}"
  location            = azurerm_resource_group.identity.location
  resource_group_name = azurerm_resource_group.identity.name
  subnet_id           = azurerm_subnet.private_endpoints.id
  tags                = var.tags
  private_service_connection {
    name                           = "psc-id-${each.key}"
    private_connection_resource_id = azurerm_key_vault.product[each.key].id
    subresource_names              = ["vault"]
    is_manual_connection           = false
  }
  private_dns_zone_group {
    name                 = "kv-dns-zone-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.key_vault.id]
  }
}

resource "azurerm_role_assignment" "product_reader" {
  for_each             = local.product_readers
  scope                = azurerm_key_vault.product[each.key].id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = each.value
}

resource "azurerm_role_assignment" "product_broker" {
  for_each             = local.product_readers
  scope                = azurerm_key_vault.product[each.key].id
  role_definition_name = "Key Vault Secrets Officer"
  principal_id         = azurerm_user_assigned_identity.publisher.principal_id
}

output "publishing_authority" {
  value = {
    identity     = azurerm_user_assigned_identity.publisher.id
    client_id    = azurerm_user_assigned_identity.publisher.client_id
    host_vault   = azurerm_key_vault.product["host"].vault_uri
    worker_vault = azurerm_key_vault.product["worker"].vault_uri
  }
}
