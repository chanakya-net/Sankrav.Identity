# Narrower than Contributor: no storage, vault, role assignment or federation access, and locks can be added but not removed.
resource "azurerm_role_definition" "deployer" {
  name        = "Sankrav Platform Dev Deployer"
  scope       = azurerm_resource_group.platform.id
  description = "Manage the platform VM, its disks, network, DNS zone and alerts."

  permissions {
    actions = [
      "Microsoft.Authorization/locks/read",
      "Microsoft.Authorization/locks/write",
      "Microsoft.Compute/disks/*",
      "Microsoft.Compute/virtualMachines/*",
      "Microsoft.Insights/actionGroups/*",
      "Microsoft.Insights/metricAlerts/*",
      "Microsoft.ManagedIdentity/userAssignedIdentities/read",
      "Microsoft.Network/dnsZones/*",
      "Microsoft.Network/networkInterfaces/*",
      "Microsoft.Network/networkSecurityGroups/*",
      "Microsoft.Network/publicIPAddresses/*",
      "Microsoft.Network/virtualNetworks/*",
      "Microsoft.Resources/subscriptions/resourceGroups/read",
    ]
  }

  assignable_scopes = [azurerm_resource_group.platform.id]
}

resource "azurerm_role_assignment" "deploy_resources" {
  scope              = azurerm_resource_group.platform.id
  role_definition_id = azurerm_role_definition.deployer.role_definition_resource_id
  principal_id       = azurerm_user_assigned_identity.github["deploy"].principal_id
  principal_type     = "ServicePrincipal"
}

# Lets the pipeline attach this one identity to the VM.
resource "azurerm_role_assignment" "deploy_vm_identity" {
  scope                = azurerm_user_assigned_identity.vm.id
  role_definition_name = "Managed Identity Operator"
  principal_id         = azurerm_user_assigned_identity.github["deploy"].principal_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_role_assignment" "plan_reader" {
  scope                = azurerm_resource_group.platform.id
  role_definition_name = "Reader"
  principal_id         = azurerm_user_assigned_identity.github["plan"].principal_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_role_assignment" "state" {
  for_each = {
    plan_reads_state    = { identity = "plan", container = "dev", role = "Storage Blob Data Reader" }
    plan_saves_plans    = { identity = "plan", container = "plans", role = "Storage Blob Data Contributor" }
    deploy_writes_state = { identity = "deploy", container = "dev", role = "Storage Blob Data Contributor" }
    deploy_reads_plans  = { identity = "deploy", container = "plans", role = "Storage Blob Data Reader" }
  }

  scope                = azurerm_storage_container.state[each.value.container].id
  role_definition_name = each.value.role
  principal_id         = azurerm_user_assigned_identity.github[each.value.identity].principal_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_role_assignment" "watch_status" {
  scope                = azurerm_storage_container.status.id
  role_definition_name = "Storage Blob Data Reader"
  principal_id         = azurerm_user_assigned_identity.github["plan"].principal_id
  principal_type       = "ServicePrincipal"
}

# The storage account refuses account keys, and the Owner role alone cannot read or write blobs.
resource "azurerm_role_assignment" "owner_state" {
  scope                = azurerm_storage_account.state.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = var.owner_object_id
  principal_type       = "User"
}

# The built-in roles that can write would also let the VM delete its recovery data.
resource "azurerm_role_definition" "vm_secrets" {
  name        = "Sankrav Platform Dev VM Secrets"
  scope       = azurerm_resource_group.platform.id
  description = "Read and save secrets. No listing, deletion or purge."

  permissions {
    data_actions = [
      "Microsoft.KeyVault/vaults/secrets/getSecret/action",
      "Microsoft.KeyVault/vaults/secrets/setSecret/action",
    ]
  }

  assignable_scopes = [azurerm_resource_group.platform.id]
}

resource "azurerm_role_definition" "vm_blobs" {
  name        = "Sankrav Platform Dev VM Blobs"
  scope       = azurerm_resource_group.platform.id
  description = "List, read and write blobs. No deletion."

  permissions {
    data_actions = [
      "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
      "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write",
    ]
  }

  assignable_scopes = [azurerm_resource_group.platform.id]
}

locals {
  vm_secrets_role = azurerm_role_definition.vm_secrets.role_definition_resource_id
  vm_blobs_role   = azurerm_role_definition.vm_blobs.role_definition_resource_id
}

# The VM reaches only its own three secrets, its backups, its status and the public sign-in document.
resource "azurerm_role_assignment" "vm" {
  for_each = {
    backup      = { scope = azurerm_storage_container.backup.id, role = local.vm_blobs_role }
    status      = { scope = azurerm_storage_container.status.id, role = local.vm_blobs_role }
    credentials = { scope = "${azurerm_key_vault.platform.id}/secrets/${var.cluster_name}-credentials", role = local.vm_secrets_role }
    kubeconfig  = { scope = "${azurerm_key_vault.platform.id}/secrets/${var.cluster_name}-owner-kubeconfig", role = local.vm_secrets_role }
    files       = { scope = azurerm_storage_container.files.id, role = local.vm_blobs_role }
    files_key   = { scope = "${azurerm_key_vault.platform.id}/secrets/files-key", role = local.vm_secrets_role }
    oidc        = { scope = azurerm_storage_container.oidc.id, role = local.vm_blobs_role }
  }

  scope              = each.value.scope
  role_definition_id = each.value.role
  principal_id       = azurerm_user_assigned_identity.vm.principal_id
  principal_type     = "ServicePrincipal"
}
