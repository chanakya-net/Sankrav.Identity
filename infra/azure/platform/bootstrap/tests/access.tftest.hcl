# Runs offline: the mocked provider never contacts Azure.
mock_provider "azurerm" {
  mock_resource "azurerm_resource_group" {
    defaults = { id = "/subscriptions/test/resourceGroups/test" }
  }

  mock_resource "azurerm_storage_account" {
    defaults = {
      id = "/subscriptions/test/resourceGroups/test/providers/Microsoft.Storage/storageAccounts/test"
    }
  }

  mock_resource "azurerm_storage_container" {
    defaults = {
      id = "/subscriptions/test/resourceGroups/t/providers/Microsoft.Storage/storageAccounts/t/blobServices/default/containers/c"
    }
  }

  mock_resource "azurerm_monitor_action_group" {
    defaults = {
      id = "/subscriptions/test/resourceGroups/test/providers/Microsoft.Insights/actionGroups/test"
    }
  }

  mock_resource "azurerm_key_vault" {
    defaults = {
      id = "/subscriptions/test/resourceGroups/test/providers/Microsoft.KeyVault/vaults/test"
    }
  }

  mock_resource "azurerm_user_assigned_identity" {
    defaults = {
      id           = "/subscriptions/test/resourceGroups/test/providers/Microsoft.ManagedIdentity/userAssignedIdentities/test"
      principal_id = "11111111-1111-1111-1111-111111111111"
    }
  }

  mock_resource "azurerm_role_definition" {
    defaults = {
      role_definition_resource_id = "/subscriptions/test/providers/Microsoft.Authorization/roleDefinitions/22222222-2222-2222-2222-222222222222"
    }
  }

  mock_data "azurerm_resources" {
    defaults = {
      resources = [{
        name = "acme.sankrav.com"
        id   = "/subscriptions/test/resourceGroups/test/providers/Microsoft.Network/dnsZones/acme.sankrav.com"

        location            = "global"
        resource_group_name = "test"
        tags                = {}
        type                = "Microsoft.Network/dnsZones"
      }]
    }
  }

  mock_data "azurerm_client_config" {
    defaults = { tenant_id = "33333333-3333-3333-3333-333333333333" }
  }
}

variables {
  subscription_id   = "00000000-0000-0000-0000-000000000000"
  owner_object_id   = "55555555-5555-5555-5555-555555555555"
  alert_email       = "alerts@example.com"
  budget_start_date = "2026-12-01T00:00:00Z"
}

run "github_trust_is_limited_to_main_and_the_approved_environment" {
  command = plan

  assert {
    condition = { for name, trust in azurerm_federated_identity_credential.github : name => trust.subject } == {
      plan   = "${var.github_subject_prefix}:ref:refs/heads/main"
      deploy = "${var.github_subject_prefix}:environment:dev-platform"
    }
    error_message = "Only main may plan and only the approved dev-platform environment may deploy."
  }
}

run "deploy_identity_cannot_widen_its_own_access" {
  command = plan

  assert {
    condition = alltrue([
      for action in azurerm_role_definition.deployer.permissions[0].actions :
      action != "*" && !startswith(action, "Microsoft.Storage/") && !startswith(action, "Microsoft.KeyVault/") && (
        !startswith(action, "Microsoft.Authorization/")
        || contains(["Microsoft.Authorization/locks/read", "Microsoft.Authorization/locks/write"], action)
      )
    ])
    error_message = "The deployer role must not cover storage, vaults, role assignments or the removal of locks."
  }
}

run "only_the_sign_in_document_is_public" {
  command = plan

  assert {
    condition = (
      !azurerm_storage_account.state.allow_nested_items_to_be_public
      && !azurerm_storage_account.backup.allow_nested_items_to_be_public
      && azurerm_storage_container.oidc.container_access_type == "blob"
      && !anytrue([for account in [azurerm_storage_account.state, azurerm_storage_account.backup, azurerm_storage_account.oidc] :
      account.shared_access_key_enabled])
    )
    error_message = "Only the sign-in container may be public, and no account may accept keys."
  }
}

run "vm_cannot_delete_its_recovery_data" {
  command = plan

  assert {
    condition = alltrue([
      for action in concat(
        tolist(azurerm_role_definition.vm_secrets.permissions[0].data_actions),
        tolist(azurerm_role_definition.vm_blobs.permissions[0].data_actions),
      ) : can(regex("/(getSecret/action|setSecret/action|blobs/read|blobs/write)$", action))
    ])
    error_message = "The VM may only read and write its secrets and blobs."
  }
}

run "cert_manager_can_only_write_checks_in_the_acme_zone" {
  command = plan

  assert {
    condition     = azurerm_federated_identity_credential.cert_manager.subject == "system:serviceaccount:platform:cert-manager"
    error_message = "Only cert-manager's own service account may use this identity."
  }

  assert {
    condition = alltrue([
      for action in azurerm_role_definition.dns_checks.permissions[0].actions : startswith(action, "Microsoft.Network/dnsZones/TXT/")
    ])
    error_message = "cert-manager may only change TXT records."
  }

  assert {
    condition = [for assignment in azurerm_role_assignment.cert_manager_zone : assignment.scope] == [
      data.azurerm_resources.acme_zone.resources[0].id
    ]
    error_message = "cert-manager may only change the acme.sankrav.com zone."
  }
}

run "after_a_leak_the_vm_reaches_nothing_of_the_old_cluster" {
  command = plan

  variables {
    cluster_name = "k3s-2"
  }

  assert {
    condition = (
      azurerm_storage_container.backup.name == "k3s-2"
      && azurerm_storage_container.oidc.name == "k3s-2"
      && endswith(azurerm_federated_identity_credential.cert_manager.issuer, "/k3s-2")
      && alltrue([for secret in ["credentials", "kubeconfig"] : strcontains(azurerm_role_assignment.vm[secret].scope, "/secrets/k3s-2-")])
    )
    error_message = "A new cluster name must change every address, secret and backup that the VM uses."
  }
}

run "a_stopped_watch_raises_an_alarm" {
  command = plan

  assert {
    condition = (
      azurerm_monitor_metric_alert.watch.criteria[0].operator == "LessThan"
      && azurerm_monitor_metric_alert.watch.criteria[0].threshold == 12
      && { for dimension in azurerm_monitor_metric_alert.watch.criteria[0].dimension : dimension.name => join(",", dimension.values) } == {
        ApiName        = "GetBlob"
        Authentication = "OAuth"
        ResponseType   = "Success"
      }
    )
    error_message = "Only successful signed-in downloads may count, or other requests could hide that the watch stopped."
  }
}

run "vault_events_have_separate_restricted_storage" {
  command = plan

  assert {
    condition = (
      !azurerm_storage_account.vault_audit.allow_nested_items_to_be_public
      && !azurerm_storage_account.vault_audit.shared_access_key_enabled
      && one(azurerm_storage_account.vault_audit.network_rules).default_action == "Deny"
      && one(azurerm_storage_account.vault_audit.network_rules).bypass == toset(["AzureServices"])
      && length(one(azurerm_storage_account.vault_audit.network_rules).ip_rules) == 0
      && length(one(azurerm_storage_account.vault_audit.network_rules).virtual_network_subnet_ids) == 0
      && length(azurerm_monitor_diagnostic_setting.vault_audit) == 3
      && alltrue([for setting in azurerm_monitor_diagnostic_setting.vault_audit : one(setting.enabled_log).category == "AuditEvent"])
      && one(one(one(azurerm_storage_management_policy.vault_audit.rule).actions).base_blob).delete_after_days_since_creation_greater_than == 30
    )
    error_message = "Archive the three vault audit streams for 30 days with no anonymous or shared key access."
  }
}

run "bootstrap_before_product_vaults" {
  command = plan
  variables {
    enable_product_vault_audit = false
  }
  assert {
    condition     = keys(azurerm_monitor_diagnostic_setting.vault_audit) == ["platform"]
    error_message = "The platform vault must be logged even before products exist."
  }
}
