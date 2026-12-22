locals {
  # Built-in role IDs are the same in every Azure tenant.
  assignable_role_ids = join(", ", [
    "4633458b-17de-408a-b874-0445c86b69e6", # Key Vault Secrets User
    "12338af0-0e69-4776-bea7-57ae8d297424", # Key Vault Crypto User
  ])

  # The deploy identity may hand out or remove only these two roles, and only for application identities.
  role_assignment_condition = join(" AND ", [
    join("", [
      "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR (",
      "@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ",
      "ForAnyOfAnyValues:GuidEquals {${local.assignable_role_ids}} AND ",
      "@Request[Microsoft.Authorization/roleAssignments:PrincipalType] ",
      "ForAnyOfAnyValues:StringEqualsIgnoreCase {'ServicePrincipal'}))",
    ]),
    join("", [
      "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'})) OR (",
      "@Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ",
      "ForAnyOfAnyValues:GuidEquals {${local.assignable_role_ids}}))",
    ]),
  ])
}

# Narrower than Contributor: no storage access, so the pipeline cannot reach the bootstrap state through account keys,
# and no way to change which GitHub jobs an identity trusts.
resource "azurerm_role_definition" "deployer" {
  name        = "Sankrav Identity Dev Deployer"
  scope       = azurerm_resource_group.identity.id
  description = "Manage the Identity Dev apps, database, vault, app identities and monitoring. No storage or federation access."

  permissions {
    actions = [
      "Microsoft.App/*",
      "Microsoft.Consumption/budgets/*",
      "Microsoft.DBforPostgreSQL/flexibleServers/*",
      "Microsoft.Insights/*",
      "Microsoft.KeyVault/vaults/*",
      "Microsoft.ManagedIdentity/userAssignedIdentities/*",
      "Microsoft.OperationalInsights/workspaces/*",
      "Microsoft.Resources/deployments/*",
      "Microsoft.Resources/subscriptions/resourceGroups/read",
    ]
    not_actions = [
      "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/delete",
      "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write",
    ]
  }

  assignable_scopes = [azurerm_resource_group.identity.id]
}

resource "azurerm_role_assignment" "deploy_resources" {
  scope              = azurerm_resource_group.identity.id
  role_definition_id = azurerm_role_definition.deployer.role_definition_resource_id
  principal_id       = azurerm_user_assigned_identity.github["deploy"].principal_id
}

resource "azurerm_role_assignment" "deploy_vault_access" {
  scope                = azurerm_resource_group.identity.id
  role_definition_name = "Role Based Access Control Administrator"
  principal_id         = azurerm_user_assigned_identity.github["deploy"].principal_id
  condition_version    = "2.0"
  condition            = local.role_assignment_condition
}

resource "azurerm_role_assignment" "plan_reader" {
  scope                = azurerm_resource_group.identity.id
  role_definition_name = "Reader"
  principal_id         = azurerm_user_assigned_identity.github["plan"].principal_id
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
}

# The storage account refuses account keys, and the Owner role alone cannot read or write blobs.
resource "azurerm_role_assignment" "owner_state" {
  scope                = azurerm_storage_account.state.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = var.owner_object_id
  principal_type       = "User"
}
