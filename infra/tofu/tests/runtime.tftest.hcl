mock_provider "azapi" {}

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
  environment                  = "production"
  tenant_id                    = "11111111-1111-1111-1111-111111111111"
  host_image                   = "example.azurecr.io/host:fixture"
  worker_image                 = "example.azurecr.io/worker:fixture"
  migrations_image             = "example.azurecr.io/migrations:fixture"
  active_signing_key_id        = "sign"
  active_encryption_key_id     = "encrypt"
  active_dp_key_id             = "dp"
  expected_migration_id        = "baseline"
  postgres_admin_password      = "Local-only-Fixture7"
  acr_resource_id              = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/fixture/providers/Microsoft.ContainerRegistry/registries/example"
  acr_login_server             = "example.azurecr.io"
  monitor_action_group_id      = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/fixture/providers/Microsoft.Insights/actionGroups/fixture"
  breach_file                  = "/app/passwords.txt"
  enable_signing_key_log_alert = true
}

run "scale" {
  command = plan
  variables {
    operational_observer_name = "identity-production-observer"
    runtime_cpu               = { host = 2, worker = 1 }
    approved_egress_cidrs     = ["192.0.2.0/24"]
    product_egress_cidrs      = ["198.51.100.0/24"]
  }
  assert {
    condition = (
      azurerm_container_app.host.template[0].container[0].memory == "4Gi" &&
      azurerm_container_app.worker.template[0].container[0].memory == "2Gi" &&
      local.runtime_env.host.DOTNET_GCHeapHardLimitPercent == "0x41" &&
      local.runtime_env.host.DOTNET_gcServer == "1" && local.runtime_env.worker.DOTNET_gcServer == "0" &&
      length(azurerm_monitor_scheduled_query_rules_alert_v2.signing_key_degraded) == 1 &&
      azurerm_monitor_scheduled_query_rules_alert_v2.signing_key_degraded[0].severity == 1 &&
      azurerm_monitor_scheduled_query_rules_alert_v2.signing_key_degraded[0].skip_query_validation &&
      azurerm_monitor_scheduled_query_rules_alert_v2.signing_key_degraded[0].scopes[0] == azurerm_log_analytics_workspace.identity.id &&
      strcontains(azurerm_monitor_scheduled_query_rules_alert_v2.signing_key_degraded[0].criteria[0].query, "Signing key unavailable:") &&
      length(azurerm_monitor_scheduled_query_rules_alert_v2.event_delivery_degraded) == 1 &&
      length(azurerm_monitor_scheduled_query_rules_alert_v2.operational_sample) == 1 &&
      strcontains(azurerm_monitor_scheduled_query_rules_alert_v2.operational_sample[0].criteria[0].query, "heartbeat < ago(5m)") &&
      strcontains(azurerm_monitor_scheduled_query_rules_alert_v2.event_delivery_degraded[0].criteria[0].query, "Event outbox quarantine alert") &&
      contains(local.worker_secret_names, "identity--event-key--ekid-prod-2026-01") &&
      contains(local.worker_secret_names, "identity--event-delivery--retail") &&
      contains(local.worker_secret_names, "identity--event-delivery--garage") &&
      contains(local.worker_secret_names, "identity--event-delivery--messages") &&
      contains(local.host_secret_names, "identity--code-redemption--messages-web-production") &&
      contains(local.host_secret_names, "identity--product-invitation--messages-web-production") &&
      toset([for e in azurerm_container_app.host.template[0].container[0].env :
        e.value if startswith(e.name, "Accounts__BoundEnrollmentClients__")
      ]) == toset(["garage-web-production", "retail-web-production"]) &&
      toset([for e in azurerm_container_app.host.template[0].container[0].env :
        e.value if startswith(e.name, "Accounts__SignInAfterGuidedSetupClients__")
      ]) == toset(["retail-web-production"]) &&
      contains(local.host_secret_names, "identity--product-invitation--retail-web-production") &&
      contains(local.host_secret_names, "identity--code-redemption--retail-web-production") &&
      anytrue([for e in azurerm_container_app.host.template[0].container[0].env :
        startswith(e.name, "Invitations__Clients__") && e.value == "retail-web-production"
      ]) &&
      !anytrue([for e in azurerm_container_app.host.template[0].container[0].env :
        startswith(e.name, "SessionsEvents__ApplicationReceivers__") && e.value == "retail"
      ]) &&
      !contains(local.worker_secret_names, "identity--product-invitation--retail-web-production") &&
      !contains(local.receipt_products, "retail") &&
      contains(local.host_secret_names, "identity--product-invitation--garage-web-production") &&
      contains(local.host_secret_names, "identity--code-redemption--garage-web-production") &&
      !contains(local.worker_secret_names, "identity--product-invitation--garage-web-production") &&
      !contains(local.worker_secret_names, "identity--code-redemption--garage-web-production") &&
      contains(local.worker_secret_names, "identity--event-delivery--garage") &&
      !contains(local.host_secret_names, "identity--event-delivery--garage") &&
      anytrue([for e in azurerm_container_app.host.template[0].container[0].env : e.name == "Invitations__Clients__0" && e.value == "messages-web-production"]) &&
      !contains(local.worker_secret_names, "identity--product-invitation--messages-web-production") &&
      contains(local.host_secret_names, "identity--status-query--messages") &&
      contains(local.host_secret_names, "identity--product-signal--messages") &&
      !contains(local.host_secret_names, "identity--event-delivery--messages") &&
      !contains(local.worker_secret_names, "identity--code-redemption--messages-web-production") &&
      !contains(local.host_secret_names, "identity--code-redemption--messages-sim-web-test") &&
      anytrue([for e in azurerm_container_app.worker.template[0].container[0].env : e.name == "IdentityPlatform__IssuerUri" && e.value == local.issuer]) &&
      length(distinct([for e in azurerm_container_app.host.template[0].container[0].env : e.name])) == length(azurerm_container_app.host.template[0].container[0].env) &&
      length(distinct([for e in azurerm_container_app.worker.template[0].container[0].env : e.name])) == length(azurerm_container_app.worker.template[0].container[0].env)
    )
    error_message = "Consumption sizing, GC policy, signing-key alert, duplicate env vars, or worker event delivery config drifted."
  }
  assert {
    condition = (
      length([for r in azurerm_network_security_group.apps_egress.security_rule :
        r.name if startswith(r.name, "AllowApprovedProvider") && r.source_address_prefix == local.worker_subnet &&
      r.destination_address_prefix == "192.0.2.0/24"]) == 1 &&
      length([for r in azurerm_network_security_group.apps_egress.security_rule :
        r.name if startswith(r.name, "AllowProductReceiver") && r.source_address_prefix == local.worker_subnet &&
      r.destination_address_prefix == "198.51.100.0/24"]) == 1
    )
    error_message = "Provider and product receiver destinations must be restricted to the worker."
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
      length(azurerm_container_app.host.secret) == 0 &&
      azapi_update_resource.issuer_tls[0].ignore_casing &&
      azapi_resource_action.unbind_issuer[0].when == "destroy" &&
      azapi_resource_action.unbind_issuer[0].method == "PATCH" &&
      azapi_resource_action.unbind_issuer[0].body.properties.configuration.ingress.external &&
      !azapi_resource_action.unbind_issuer[0].body.properties.configuration.ingress.allowInsecure &&
      azapi_resource_action.unbind_issuer[0].body.properties.configuration.ingress.targetPort == 8080 &&
      azapi_resource_action.unbind_issuer[0].body.properties.configuration.ingress.transport == "auto" &&
      length(azapi_resource_action.unbind_issuer[0].body.properties.configuration.ingress.traffic) == 1 &&
      azapi_resource_action.unbind_issuer[0].body.properties.configuration.ingress.traffic[0].weight == 100 &&
      azapi_resource_action.unbind_issuer[0].body.properties.configuration.ingress.traffic[0].latestRevision &&
      azapi_resource_action.unbind_issuer[0].resource_id == azurerm_container_app.host.id &&
      length(azapi_resource_action.unbind_issuer[0].body.properties.configuration.ingress.customDomains) == 0 &&
      length(azurerm_container_app_environment_managed_certificate.issuer) == 1 &&
      azapi_update_resource.issuer_tls[0].body.properties.configuration.ingress.customDomains[0].bindingType == "SniEnabled" &&
      azapi_update_resource.issuer_tls[0].body.properties.configuration.ingress.customDomains[0].name == "accounts.example.org" &&
      azapi_update_resource.issuer_tls[0].body.properties.configuration.ingress.customDomains[0].certificateId == azurerm_container_app_environment_managed_certificate.issuer[0].id
    )
    error_message = "Dedicated sizing or issuer binding drifted."
  }
}

run "defaults" {
  command = plan
  variables {
    enable_signing_key_log_alert = false
  }
  assert {
    condition = (
      azurerm_container_app.host.template[0].container[0].cpu == 0.25 &&
      azurerm_container_app.host.template[0].container[0].memory == "0.5Gi" &&
      azurerm_container_app.worker.template[0].container[0].cpu == 0.25 &&
      azurerm_container_app.worker.template[0].container[0].memory == "0.5Gi" &&
      azurerm_container_app_environment.worker.internal_load_balancer_enabled &&
      length(azapi_update_resource.issuer_tls) == 0 &&
      length(azapi_resource_action.unbind_issuer) == 0 &&
      length([for r in azurerm_network_security_group.apps_egress.security_rule :
        r.name if r.destination_address_prefix == "AzurePlatformDNS" && r.destination_port_range == "53" &&
      r.protocol == "*" && r.access == "Allow" && r.direction == "Outbound"]) == 1 &&
      length(azurerm_monitor_scheduled_query_rules_alert_v2.signing_key_degraded) == 0
    )
    error_message = "Default sizing, private Worker, TLS, platform DNS or deferred signing-key alert drifted."
  }
}

run "invalid_region" {
  command = plan
  variables { location = "Central India" }
  expect_failures = [var.location]
}

run "unschedulable_dedicated" {
  command = plan
  variables {
    runtime_cpu          = { host = 3.75, worker = 4 }
    dedicated_memory_gib = { host = 4, worker = 4 }
  }
  expect_failures = [azurerm_container_app.host, azurerm_container_app.worker]
}

run "dedicated_boundary" {
  command = plan
  variables {
    runtime_cpu          = { host = 3.5, worker = 3.5 }
    dedicated_memory_gib = { host = 30, worker = 30 }
  }
  assert {
    condition = alltrue([for app in [azurerm_container_app.host, azurerm_container_app.worker] :
    app.template[0].container[0].cpu == 3.5 && app.template[0].container[0].memory == "30Gi"])
    error_message = "Dedicated request boundary changed."
  }
}

# Both providers are mocked. Keep these steps together so OpenTofu carries state through rotation and removal.
run "issuer_add" {
  command = apply
  variables {
    issuer_uri      = "https://first.example.org"
    issuer_dns_zone = { name = "example.org", resource_group = "dns" }
  }
  assert {
    condition = (
      azapi_resource_action.unbind_issuer[0].when == "destroy" &&
      azapi_update_resource.issuer_tls[0].body.properties.configuration.ingress.customDomains[0].name == "first.example.org"
    )
    error_message = "Initial binding must have a registered cleanup."
  }
}

# check-issuer-plan.py checks actual actions because final attributes alone cannot prove replacement.
run "issuer_certificate_only_plan" {
  command = plan
  variables {
    issuer_uri      = "https://first.example.org"
    issuer_dns_zone = { name = "example.org", resource_group = "dns" }
  }
  plan_options {
    replace = [azurerm_container_app_environment_managed_certificate.issuer[0]]
  }
}

run "issuer_rotation_plan" {
  command = plan
  variables {
    issuer_uri      = "https://second.example.org"
    issuer_dns_zone = { name = "example.org", resource_group = "dns" }
  }
  plan_options {
    replace = [azurerm_container_app_custom_domain.issuer[0], azurerm_container_app_environment_managed_certificate.issuer[0]]
  }
}

run "issuer_rotate" {
  command = apply
  variables {
    issuer_uri      = "https://second.example.org"
    issuer_dns_zone = { name = "example.org", resource_group = "dns" }
  }
  plan_options {
    replace = [azurerm_container_app_custom_domain.issuer[0], azurerm_container_app_environment_managed_certificate.issuer[0]]
  }
  assert {
    condition = (
      azapi_resource_action.unbind_issuer[0].resource_id == azurerm_container_app.host.id &&
      azapi_update_resource.issuer_tls[0].body.properties.configuration.ingress.customDomains[0].name == "second.example.org" &&
      azurerm_container_app_environment_managed_certificate.issuer[0].subject_name == "second.example.org"
    )
    error_message = "The replacement must bind the new hostname on the same Host and register cleanup."
  }
}

run "issuer_remove" {
  command = apply
  assert {
    condition = (
      length(azapi_resource_action.unbind_issuer) == 0 &&
      length(azapi_update_resource.issuer_tls) == 0 &&
      length(azurerm_container_app_environment_managed_certificate.issuer) == 0 &&
      length(azurerm_container_app_custom_domain.issuer) == 0 &&
      local.issuer_host == local.default_host
    )
    error_message = "Removing the custom issuer must leave only the generated hostname."
  }
}

run "messaging_test_credentials" {
  command = plan
  variables {
    environment          = "test"
    product_egress_cidrs = ["198.51.100.128/25"]
  }
  assert {
    condition = (
      anytrue([for e in azurerm_container_app.host.template[0].container[0].env : e.name == "SessionsEvents__ApplicationReceivers__1" && e.value == "messages-metatest"]) &&
      contains(local.host_secret_names, "identity--code-redemption--messages-sim-web-test") &&
      contains(local.host_secret_names, "identity--code-redemption--messages-metatest-web-test") &&
      contains(local.host_secret_names, "identity--product-invitation--messages-metatest-web-test") &&
      contains(local.host_secret_names, "identity--product-invitation--messages-sim-web-test") &&
      toset([for e in azurerm_container_app.host.template[0].container[0].env :
        e.value if startswith(e.name, "Accounts__BoundEnrollmentClients__")
      ]) == toset(["garage-web-test", "retail-web-test"]) &&
      toset([for e in azurerm_container_app.host.template[0].container[0].env :
        e.value if startswith(e.name, "Accounts__SignInAfterGuidedSetupClients__")
      ]) == toset(["retail-web-test"]) &&
      contains(local.host_secret_names, "identity--product-invitation--retail-web-test") &&
      contains(local.host_secret_names, "identity--code-redemption--retail-web-test") &&
      anytrue([for e in azurerm_container_app.host.template[0].container[0].env :
        startswith(e.name, "Invitations__Clients__") && e.value == "retail-web-test"
      ]) &&
      !anytrue([for e in azurerm_container_app.host.template[0].container[0].env :
        startswith(e.name, "SessionsEvents__ApplicationReceivers__") && e.value == "retail"
      ]) &&
      !contains(local.worker_secret_names, "identity--product-invitation--retail-web-test") &&
      !contains(local.receipt_products, "retail") &&
      contains(local.host_secret_names, "identity--product-invitation--garage-web-test") &&
      contains(local.host_secret_names, "identity--code-redemption--garage-web-test") &&
      !contains(local.worker_secret_names, "identity--product-invitation--garage-web-test") &&
      !contains(local.worker_secret_names, "identity--code-redemption--garage-web-test") &&
      contains(local.worker_secret_names, "identity--event-delivery--garage") &&
      !contains(local.host_secret_names, "identity--event-delivery--garage") &&
      anytrue([for e in azurerm_container_app.host.template[0].container[0].env : e.name == "Invitations__Clients__1" && e.value == "messages-metatest-web-test"]) &&
      !contains(local.worker_secret_names, "identity--product-invitation--messages-sim-web-test") &&
      contains(local.host_secret_names, "identity--status-query--messages-sim") &&
      contains(local.host_secret_names, "identity--product-signal--messages-metatest") &&
      contains(local.worker_secret_names, "identity--event-delivery--messages-sim") &&
      contains(local.worker_secret_names, "identity--event-delivery--messages-metatest") &&
      !contains(local.host_secret_names, "identity--event-delivery--messages-sim") &&
      !contains(local.worker_secret_names, "identity--status-query--messages-metatest") &&
      !contains(local.host_secret_names, "identity--code-redemption--messages-web-production") &&
      !contains(local.worker_secret_names, "identity--event-delivery--messages") &&
      length([for r in azurerm_network_security_group.apps_egress.security_rule :
        r.name if startswith(r.name, "AllowProductReceiver") && r.source_address_prefix == local.worker_subnet &&
      r.destination_address_prefix == "198.51.100.128/25"]) == 1
    )
    error_message = "Messaging test credentials or Worker-only receiver network isolation drifted."
  }
}
