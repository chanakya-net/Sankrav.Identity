mock_provider "azurerm" {
  mock_resource "azurerm_subnet" {
    defaults = {
      id = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/fixture/providers/Microsoft.Network/virtualNetworks/vnet/subnets/test"
    }
  }
  mock_resource "azurerm_virtual_network" {
    defaults = {
      id = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/fixture/providers/Microsoft.Network/virtualNetworks/vnet"
    }
  }
  mock_resource "azurerm_network_security_group" {
    defaults = {
      id = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/fixture/providers/Microsoft.Network/networkSecurityGroups/nsg"
    }
  }
  mock_resource "azurerm_private_dns_zone" {
    defaults = {
      id = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/fixture/providers/Microsoft.Network/privateDnsZones/private.test"
    }
  }
  mock_resource "azurerm_log_analytics_workspace" {
    defaults = {
      id = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/fixture/providers/Microsoft.OperationalInsights/workspaces/fixture"
    }
  }
  mock_resource "azurerm_key_vault" {
    defaults = {
      id = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/fixture/providers/Microsoft.KeyVault/vaults/fixture"
    }
  }
  mock_resource "azurerm_user_assigned_identity" {
    defaults = {
      id           = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/fixture/providers/Microsoft.ManagedIdentity/userAssignedIdentities/fixture"
      principal_id = "22222222-2222-2222-2222-222222222222"
      client_id    = "33333333-3333-3333-3333-333333333333"
    }
  }
  mock_resource "azurerm_postgresql_flexible_server" {
    defaults = {
      id = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/fixture/providers/Microsoft.DBforPostgreSQL/flexibleServers/fixture"
    }
  }
  mock_resource "azurerm_container_app_environment" {
    defaults = {
      id             = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/fixture/providers/Microsoft.App/managedEnvironments/fixture"
      default_domain = "example.azurecontainerapps.io"
    }
  }
  mock_resource "azurerm_container_app" {
    defaults = {
      id = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/fixture/providers/Microsoft.App/containerApps/fixture"
    }
  }
  mock_resource "azurerm_container_app_environment_managed_certificate" {
    defaults = {
      id = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/fixture/providers/Microsoft.App/managedEnvironments/fixture/managedCertificates/fixture"
    }
  }
}

variables {
  environment              = "production"
  tenant_id                = "11111111-1111-1111-1111-111111111111"
  host_image               = "example.azurecr.io/host:fixture"
  worker_image             = "example.azurecr.io/worker:fixture"
  migrations_image         = "example.azurecr.io/migrations:fixture"
  active_signing_key_id    = "sign"
  active_encryption_key_id = "encrypt"
  active_dp_key_id         = "dp"
  expected_migration_id    = "baseline"
  postgres_admin_password  = "Local-only-Fixture7"
  acr_resource_id          = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/fixture/providers/Microsoft.ContainerRegistry/registries/example"
  acr_login_server         = "example.azurecr.io"
  monitor_action_group_id  = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/fixture/providers/Microsoft.Insights/actionGroups/fixture"
  breach_file              = "/app/passwords.txt"
}

run "scale" {
  command = plan
  variables {
    runtime_cpu           = { host = 2, worker = 1 }
    approved_egress_cidrs = ["192.0.2.0/24"]
  }
  assert {
    condition = (
      azurerm_container_app.host.template[0].container[0].memory == "4Gi" &&
      azurerm_container_app.worker.template[0].container[0].memory == "2Gi" &&
      local.runtime_env.host.DOTNET_GCHeapHardLimitPercent == "0x41" &&
      local.runtime_env.host.DOTNET_gcServer == "1" && local.runtime_env.worker.DOTNET_gcServer == "0"
    )
    error_message = "Consumption sizing or GC policy drifted."
  }
  assert {
    condition = alltrue([for r in azurerm_network_security_group.apps_egress.security_rule :
    r.source_address_prefix == local.worker_subnet if startswith(r.name, "AllowApprovedProvider")])
    error_message = "Provider destinations must be restricted to the worker."
  }
}

run "dedicated" {
  command = plan
  variables {
    runtime_cpu          = { host = 1, worker = 0.25 }
    dedicated_memory_gib = { host = 4 }
    runtime_limits       = { host = { heap_percent = 60, server_gc = false }, worker = {} }
    issuer_uri           = "https://accounts.example.org"
    issuer_dns_zone      = { name = "example.org", resource_group = "dns" }
  }
  assert {
    condition = (
      azurerm_container_app.host.template[0].container[0].memory == "4Gi" &&
      azurerm_container_app.host.workload_profile_name == "memory" &&
      local.runtime_env.host.DOTNET_GCHeapHardLimitPercent == "0x3C" &&
      length(azurerm_container_app_custom_domain.issuer) == 1 &&
      length(azurerm_container_app_environment_managed_certificate.issuer) == 1
    )
    error_message = "Dedicated sizing or issuer binding drifted."
  }
}
