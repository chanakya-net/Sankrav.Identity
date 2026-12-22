terraform {
  required_version = ">= 1.13.10"

  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.81" }
  }
}

resource "azurerm_postgresql_flexible_server" "main" {
  name                = var.server_name
  resource_group_name = var.resource_group_name
  location            = var.location
  version             = "17"

  sku_name          = var.sku
  storage_mb        = 32768
  storage_tier      = "P4"
  auto_grow_enabled = false

  backup_retention_days         = 7
  geo_redundant_backup_enabled  = false
  public_network_access_enabled = true

  authentication {
    active_directory_auth_enabled = true
    password_auth_enabled         = false
    tenant_id                     = var.tenant_id
  }

  lifecycle {
    prevent_destroy = true

    # Azure picks the zone. Storage can grow by hand but never shrink.
    ignore_changes = [storage_mb, zone]
  }
}

# With passwords off, losing this administrator would lock everyone out.
resource "azurerm_postgresql_flexible_server_active_directory_administrator" "main" {
  server_name         = azurerm_postgresql_flexible_server.main.name
  resource_group_name = var.resource_group_name
  tenant_id           = var.tenant_id
  object_id           = var.administrator.object_id
  principal_name      = var.administrator.principal_name
  principal_type      = "User"

  lifecycle {
    # Azure can return a shortened name. The object ID identifies the administrator.
    ignore_changes = [principal_name]
  }
}

resource "azurerm_postgresql_flexible_server_database" "main" {
  name      = var.database_name
  server_id = azurerm_postgresql_flexible_server.main.id
  collation = "en_US.utf8"
  charset   = "utf8"

  lifecycle {
    prevent_destroy = true
  }
}

resource "azurerm_postgresql_flexible_server_firewall_rule" "allowed" {
  for_each = var.allowed_ip_addresses

  name             = "allow-${replace(each.value, ".", "-")}"
  server_id        = azurerm_postgresql_flexible_server.main.id
  start_ip_address = each.value
  end_ip_address   = each.value
}

resource "azurerm_postgresql_flexible_server_firewall_rule" "all_azure" {
  count = var.allow_all_azure ? 1 : 0

  # Azure reads 0.0.0.0 as "any address inside Azure", not as the whole internet.
  name             = "allow-all-azure"
  server_id        = azurerm_postgresql_flexible_server.main.id
  start_ip_address = "0.0.0.0"
  end_ip_address   = "0.0.0.0"
}

resource "azurerm_postgresql_flexible_server_configuration" "main" {
  for_each = {
    "connection_throttle.enable" = "on"
    log_connections              = "on"
    log_disconnections           = "on"
    require_secure_transport     = "ON"
    ssl_min_protocol_version     = "TLSv1.2"
  }

  name      = each.key
  server_id = azurerm_postgresql_flexible_server.main.id
  value     = each.value
}
