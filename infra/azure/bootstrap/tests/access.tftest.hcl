# Runs offline: the mocked provider never contacts Azure.
mock_provider "azurerm" {
  mock_resource "azurerm_resource_group" {
    defaults = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test" }
  }

  mock_resource "azurerm_storage_account" {
    defaults = {
      id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test/providers/Microsoft.Storage/storageAccounts/state"
    }
  }

  mock_resource "azurerm_storage_container" {
    defaults = {
      id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test/providers/Microsoft.Storage/storageAccounts/state/blobServices/default/containers/c"
    }
  }

  mock_resource "azurerm_user_assigned_identity" {
    defaults = {
      id           = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test/providers/Microsoft.ManagedIdentity/userAssignedIdentities/github"
      principal_id = "11111111-1111-1111-1111-111111111111"
    }
  }

  mock_data "azurerm_user_assigned_identity" {
    defaults = {
      id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test/providers/Microsoft.ManagedIdentity/userAssignedIdentities/app"
    }
  }

  mock_data "azurerm_key_vault" {
    defaults = {
      id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test/providers/Microsoft.KeyVault/vaults/test"
    }
  }

  mock_resource "azurerm_role_definition" {
    defaults = {
      role_definition_resource_id = "/subscriptions/00000000-0000-0000-0000-000000000000/providers/Microsoft.Authorization/roleDefinitions/22222222-2222-2222-2222-222222222222"
    }
  }
}

variables {
  subscription_id            = "00000000-0000-0000-0000-000000000000"
  state_storage_account_name = "stidentitytest"
  owner_object_id            = "55555555-5555-5555-5555-555555555555"
}

run "github_trust_is_limited_to_main_and_the_approved_environment" {
  command = plan

  assert {
    condition = { for name, trust in azurerm_federated_identity_credential.github : name => trust.subject } == {
      plan   = "${var.github_subject_prefix}:ref:refs/heads/main"
      deploy = "${var.github_subject_prefix}:environment:dev"
    }
    error_message = "Only main may plan and only the approved dev environment may deploy."
  }
}

run "deploy_identity_cannot_widen_its_own_access" {
  command = plan

  assert {
    condition = alltrue([
      for action in azurerm_role_definition.deployer.permissions[0].actions :
      action != "*" && !startswith(action, "Microsoft.Storage/") && !startswith(action, "Microsoft.Authorization/")
    ])
    error_message = "The deployer role must not cover storage, role assignments or everything."
  }

  assert {
    condition = contains(
      azurerm_role_definition.deployer.permissions[0].not_actions,
      "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write",
    )
    error_message = "The deployer role must not change which GitHub jobs are trusted."
  }

  assert {
    condition = (
      strcontains(azurerm_role_assignment.deploy_vault_access.condition, "4633458b-17de-408a-b874-0445c86b69e6")
      && strcontains(azurerm_role_assignment.deploy_vault_access.condition, "12338af0-0e69-4776-bea7-57ae8d297424")
      && strcontains(azurerm_role_assignment.deploy_vault_access.condition, "ServicePrincipal")
    )
    error_message = "Role assignments must stay limited to the two vault roles for application identities."
  }
}

run "vault_access_log_is_private_and_expires" {
  command = plan

  assert {
    condition = (
      !azurerm_storage_account.audit.allow_nested_items_to_be_public
      && azurerm_storage_account.audit.name != azurerm_storage_account.state.name
      && azurerm_storage_management_policy.audit.rule[0].actions[0].base_blob[0].delete_after_days_since_creation_greater_than == 90
    )
    error_message = "The vault access log must be private, separate from the state and removed after 90 days."
  }
}

run "state_storage_uses_identities_only" {
  command = plan

  assert {
    condition     = !azurerm_storage_account.state.shared_access_key_enabled && !azurerm_storage_account.state.allow_nested_items_to_be_public
    error_message = "State storage must refuse account keys and public access."
  }
}

run "each_cluster_account_gets_only_its_own_identity" {
  command = plan

  assert {
    condition = { for name, trust in azurerm_federated_identity_credential.cluster : name => trust.subject } == {
      admin         = "system:serviceaccount:identity:admin"
      host          = "system:serviceaccount:identity:host"
      migrator      = "system:serviceaccount:identity-ops:migrate"
      operator-auth = "system:serviceaccount:identity:admin"
      publisher     = "system:serviceaccount:identity:publisher"
      secrets       = "system:serviceaccount:identity:secret-sync"
      worker        = "system:serviceaccount:identity:worker"
    }
    error_message = "Only the named service account may use each identity, and the migrator only outside the product's own namespace."
  }

  assert {
    condition = alltrue([
      for name, access in azurerm_role_assignment.cluster_secrets :
      access.role_definition_name == "Key Vault Secrets User" && (name == "otlp-headers" || startswith(name, "dotplus-smtp-"))
    ])
    error_message = "The cluster may copy only the named secrets, and none of the keys."
  }
}
