# What the cluster must keep when its VM is replaced. The owner manages it here, so the pipeline needs no storage, vault or
# role assignment rights.

resource "azurerm_key_vault" "platform" {
  name                          = var.key_vault_name
  resource_group_name           = azurerm_resource_group.platform.name
  location                      = azurerm_resource_group.platform.location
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

resource "azurerm_storage_account" "backup" {
  name                            = var.backup_storage_account_name
  resource_group_name             = azurerm_resource_group.platform.name
  location                        = azurerm_resource_group.platform.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_2"
  shared_access_key_enabled       = false
  allow_nested_items_to_be_public = false

  blob_properties {
    # The VM can overwrite a backup but not delete one. This leaves a week to bring an old one back.
    delete_retention_policy {
      days = 7
    }
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "azurerm_storage_container" "backup" {
  name                  = var.cluster_name
  storage_account_id    = azurerm_storage_account.backup.id
  container_access_type = "private"
}

# The products' encrypted files. A new cluster after a leak keeps this container, so that files from before the leak can return.
resource "azurerm_storage_container" "files" {
  name                  = "files"
  storage_account_id    = azurerm_storage_account.backup.id
  container_access_type = "private"
}

# One small file from the VM: how full its disks are, when it last saved and what does not run. watch-platform.yml reads it.
resource "azurerm_storage_container" "status" {
  name                  = "status"
  storage_account_id    = azurerm_storage_account.backup.id
  container_access_type = "private"
}

resource "azurerm_storage_management_policy" "backup" {
  storage_account_id = azurerm_storage_account.backup.id

  rule {
    name    = "expire-backups"
    enabled = true

    filters {
      blob_types = ["blockBlob"]
    }

    actions {
      base_blob {
        delete_after_days_since_creation_greater_than = 14
      }
    }
  }
}

# Public on purpose, and used for nothing else: Azure reads the cluster's sign-in document and public keys here.
# The address is part of every trust rule for an app identity, so this account name can never change.
resource "azurerm_storage_account" "oidc" {
  name                            = var.oidc_storage_account_name
  resource_group_name             = azurerm_resource_group.platform.name
  location                        = azurerm_resource_group.platform.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_2"
  shared_access_key_enabled       = false
  allow_nested_items_to_be_public = true

  blob_properties {
    delete_retention_policy {
      days = 30
    }
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "azurerm_storage_container" "oidc" {
  name                  = var.cluster_name
  storage_account_id    = azurerm_storage_account.oidc.id
  container_access_type = "blob"

  lifecycle {
    prevent_destroy = true
  }
}
