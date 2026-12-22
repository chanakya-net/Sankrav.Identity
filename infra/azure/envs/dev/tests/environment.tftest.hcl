# Runs offline: the mocked providers never contact Azure.
mock_provider "azurerm" {
  mock_data "azurerm_client_config" {
    defaults = { tenant_id = "33333333-3333-3333-3333-333333333333" }
  }

  mock_data "azurerm_resource_group" {
    defaults = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test" }
  }

  mock_resource "azurerm_user_assigned_identity" {
    defaults = {
      id           = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test/providers/Microsoft.ManagedIdentity/userAssignedIdentities/app"
      client_id    = "44444444-4444-4444-4444-444444444444"
      principal_id = "11111111-1111-1111-1111-111111111111"
    }
  }

  mock_resource "azurerm_container_app_environment" {
    defaults = {
      id             = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test/providers/Microsoft.App/managedEnvironments/test"
      default_domain = "example.centralindia.azurecontainerapps.io"
    }
  }

  mock_resource "azurerm_container_app" {
    defaults = {
      id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test/providers/Microsoft.App/containerApps/app"
    }
  }

  mock_resource "azurerm_key_vault" {
    defaults = {
      id        = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test/providers/Microsoft.KeyVault/vaults/kv-test"
      vault_uri = "https://kv-test.vault.azure.net/"
    }
  }

  mock_resource "azurerm_postgresql_flexible_server" {
    defaults = {
      id   = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test/providers/Microsoft.DBforPostgreSQL/flexibleServers/test"
      fqdn = "test.postgres.database.azure.com"
    }
  }

  mock_resource "azurerm_monitor_action_group" {
    defaults = {
      id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test/providers/Microsoft.Insights/actionGroups/test"
    }
  }
}

mock_provider "azapi" {}

override_data {
  target = data.azapi_resource_list.apps
  values = { output = { items = [] } }
}

override_data {
  target = data.azapi_resource_list.jobs
  values = { output = { items = [] } }
}

override_module {
  target = module.database
  outputs = {
    id            = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test/providers/Microsoft.DBforPostgreSQL/flexibleServers/test"
    fqdn          = "test.postgres.database.azure.com"
    database_name = "sankrav_identity"
  }
}

variables {
  subscription_id        = "00000000-0000-0000-0000-000000000000"
  alert_email            = "alerts@example.com"
  monthly_budget         = 80
  database_administrator = { object_id = "55555555-5555-5555-5555-555555555555", principal_name = "administrator@example.com" }
  initial_images = {
    host       = "ghcr.io/chanakya-net/host@sha256:${join("", [for _ in range(64) : "a"])}"
    worker     = "ghcr.io/chanakya-net/worker@sha256:${join("", [for _ in range(64) : "b"])}"
    migrations = "ghcr.io/chanakya-net/migrations@sha256:${join("", [for _ in range(64) : "c"])}"
  }
}

run "nothing_uses_a_database_password" {
  command = plan

  assert {
    condition = alltrue([
      for connection in values(local.database_connections) :
      !strcontains(lower(connection), "password") && strcontains(connection, "SSL Mode=VerifyFull")
    ])
    error_message = "Connections must verify the server and carry no password."
  }

  assert {
    condition = alltrue([
      for settings in [local.host_settings, local.worker_settings, local.job_settings] :
      settings.IdentityPlatform__UseEntraDatabaseAuth == "true" && settings.AZURE_CLIENT_ID != ""
    ])
    error_message = "Every app and job must sign in with its own Azure identity."
  }
}

run "apps_run_the_requested_images_with_the_public_address_as_issuer" {
  command = plan

  assert {
    condition = (
      azurerm_container_app.host[0].template[0].container[0].image == var.initial_images.host
      && azurerm_container_app.worker[0].template[0].container[0].image == var.initial_images.worker
      && length(azurerm_container_app_job.migrations) == 2
    )
    error_message = "New apps and jobs must start from the supplied images."
  }

  assert {
    condition = (
      local.host_settings.IdentityPlatform__IssuerUri == local.worker_settings.IdentityPlatform__IssuerUri
      && local.host_settings.AllowedHosts == "ca-id-host-dev.example.centralindia.azurecontainerapps.io"
      && local.worker_settings.Delivery__ForwardToExternalSinks == "true"
      && local.worker_settings.SessionsEvents__AllowPublicReceivers == "true"
    )
    error_message = "Host and Worker must agree on the issuer, accept the public address, really send email and reach products on public addresses."
  }
}

run "admin_sleeps_and_uses_one_identity_per_database_login" {
  command = plan

  variables {
    admin_database_ready = true
    trusted_proxy_cidrs  = ["100.100.0.0/17"]
    initial_images       = { admin = "ghcr.io/chanakya-net/admin@sha256:${join("", [for _ in range(64) : "d"])}" }
  }

  assert {
    condition = (
      azurerm_container_app.admin[0].template[0].min_replicas == 0
      && strcontains(local.admin_settings.ConnectionStrings__IdentityDb, "Username=identity_admin_runtime")
      && strcontains(local.admin_settings.ConnectionStrings__OperatorAuthenticationDb, "Username=identity_operator_auth")
      && local.admin_settings.IdentityPlatform__TrustedProxyCidrs__0 == "100.100.0.0/17"
      && local.admin_settings.AllowedHosts == "ca-id-admin-dev.example.centralindia.azurecontainerapps.io"
      && local.job_settings.IDENTITY_DEPLOY_ADMIN == "true"
    )
    error_message = "Admin must sleep when unused, use separate logins and accept only its own address."
  }
}

run "admin_waits_for_its_database" {
  command = plan

  variables {
    initial_images = { admin = "ghcr.io/chanakya-net/admin@sha256:${join("", [for _ in range(64) : "d"])}" }
  }

  expect_failures = [azurerm_container_app.admin]
}

run "publisher_adds_nothing_until_it_is_enabled" {
  command = plan

  assert {
    condition = (
      length(azurerm_container_app.publisher) == 0
      && length(azurerm_key_vault.products) == 0
      && !contains(keys(azurerm_user_assigned_identity.app), "publisher")
      && !contains(keys(local.host_settings), "SecretStore__ProductVaultUri")
      && !contains(keys(local.worker_settings), "SecretStore__ProductVaultUri")
      && !contains(keys(local.admin_settings), "Publishing__Zone")
      && !contains(keys(local.admin_settings), "IdentityPlatform__IssuerUri")
      && !contains(keys(local.job_settings), "IDENTITY_DEPLOY_PUBLISHER")
      && length(local.publisher_settings) == 0
    )
    error_message = "Publisher must change nothing before it is switched on."
  }
}

run "publisher_requires_certificates_and_keeps_product_secrets_apart" {
  command = plan

  variables {
    admin_database_ready     = true
    publisher_enabled        = true
    publisher_database_ready = true
    trusted_proxy_cidrs      = ["100.100.0.0/17"]
    initial_images           = { publisher = "ghcr.io/chanakya-net/publisher@sha256:${join("", [for _ in range(64) : "e"])}" }
  }

  assert {
    condition = (
      azurerm_container_app.publisher[0].ingress[0].client_certificate_mode == "require"
      && azurerm_container_app.publisher[0].template[0].min_replicas == 1
      && local.publisher_settings.IdentityPlatform__TrustedProxyCidrs__0 == "100.100.0.0/17"
      && local.publisher_settings.IdentityPlatform__UseEntraDatabaseAuth == "true"
      && strcontains(local.publisher_settings.ConnectionStrings__Publisher, "Username=identity_publisher")
      && local.publisher_settings.Publishing__Zone == local.admin_settings.Publishing__Zone
      && local.publisher_settings.IdentityPlatform__IssuerUri == local.admin_settings.IdentityPlatform__IssuerUri
      && local.job_settings.IDENTITY_DEPLOY_PUBLISHER == "true"
    )
    error_message = "Publisher must ask for certificates, always run, and use its own database login."
  }

  assert {
    condition = { for key, grant in azurerm_role_assignment.product_vaults : key => grant.role_definition_name } == {
      "host/host"        = "Key Vault Secrets User"
      "worker/worker"    = "Key Vault Secrets User"
      "publisher/host"   = "Key Vault Secrets Officer"
      "publisher/worker" = "Key Vault Secrets Officer"
    }
    error_message = "Host and Worker may only read their own product vault. Only Publisher may write."
  }
}

run "publisher_accepts_test_reports_only_from_a_listed_certificate" {
  command = plan

  variables {
    publisher_enabled     = true
    rehearsal_certificate = join("", [for _ in range(64) : "A"])
  }

  assert {
    condition = (
      local.publisher_settings.Publishing__RehearsalCertificate == var.rehearsal_certificate
      && local.publisher_settings.Publishing__RehearsalIssuer != local.issuer
    )
    error_message = "Test reports must come from the listed certificate and from a separate copy of Identity."
  }
}

run "publisher_waits_for_its_database_and_proxy_range" {
  command = plan

  variables {
    publisher_enabled = true
    initial_images    = { publisher = "ghcr.io/chanakya-net/publisher@sha256:${join("", [for _ in range(64) : "e"])}" }
  }

  expect_failures = [azurerm_container_app.publisher]
}

run "custom_address_gets_a_certificate_before_it_is_used" {
  command = plan

  variables {
    custom_host_name = "identity.example.com"
  }

  assert {
    condition = (
      azurerm_container_app_custom_domain.host[0].name == "identity.example.com"
      && azurerm_container_app_environment_managed_certificate.host[0].subject_name == "identity.example.com"
      && local.issuer == "https://ca-id-host-dev.example.centralindia.azurecontainerapps.io"
    )
    error_message = "Adding the address must not change the issuer yet."
  }
}

run "active_custom_address_is_the_only_address" {
  command = plan

  variables {
    custom_host_name        = "identity.example.com"
    custom_host_name_active = true
  }

  assert {
    condition = (
      local.host_settings.IdentityPlatform__IssuerUri == "https://identity.example.com"
      && local.worker_settings.IdentityPlatform__IssuerUri == "https://identity.example.com"
      && local.host_settings.AllowedHosts == "identity.example.com"
      && one(azurerm_container_app.host[0].template[0].container[0].readiness_probe[0].header).value == "identity.example.com"
    )
    error_message = "Host, Worker and the probes must all use the custom address."
  }
}

run "custom_address_cannot_be_active_without_a_name" {
  command = plan

  variables {
    custom_host_name_active = true
  }

  expect_failures = [var.custom_host_name_active]
}

run "telemetry_goes_only_to_the_configured_provider" {
  command = plan

  variables {
    otlp_endpoint = "https://otlp.example.com:4318"
  }

  assert {
    condition = alltrue([
      for app in [azurerm_container_app.host[0], azurerm_container_app.worker[0]] : (
        one([for env in app.template[0].container[0].env : env.value if env.name == "OTEL_EXPORTER_OTLP_ENDPOINT"]) == var.otlp_endpoint
        && one([for env in app.template[0].container[0].env : env.secret_name if env.name == "OTEL_EXPORTER_OTLP_HEADERS"]) == "otlp-headers"
        && contains([for secret in app.secret : secret.name], "otlp-headers")
      )
    ])
    error_message = "Host and Worker must send telemetry to the chosen provider and read its key from the vault."
  }

  assert {
    condition     = !can(regex("(?m)^\\s*(logs_destination|log_analytics_workspace_id)\\s*=", file("${path.root}/container-apps.tf")))
    error_message = "Azure must not store app logs, because that is billed separately."
  }
}

run "telemetry_address_must_be_a_secure_base_address" {
  command = plan

  variables {
    otlp_endpoint = "http://otlp.example.com:4318"
  }

  expect_failures = [var.otlp_endpoint]
}

run "vault_access_log_goes_to_the_audit_storage" {
  command = plan

  assert {
    condition = (
      endswith(azurerm_monitor_diagnostic_setting.vault_audit.storage_account_id, "/storageAccounts/${var.audit_storage_account_name}")
      && one(azurerm_monitor_diagnostic_setting.vault_audit.enabled_log).category == "AuditEvent"
    )
    error_message = "Use of the signing keys must stay on record."
  }
}

run "apps_are_absent_until_images_are_supplied" {
  command = plan

  variables {
    initial_images = {}
  }

  assert {
    condition = (
      length(azurerm_container_app.host) == 0
      && length(azurerm_container_app.worker) == 0
      && length(azurerm_container_app_job.migrations) == 0
    )
    error_message = "The database and vault must be creatable before any app."
  }
}

run "live_release_is_kept_over_the_initial_image" {
  command = plan

  override_data {
    target = data.azapi_resource_list.apps
    values = {
      output = { items = [{ name = "ca-id-host-dev", images = ["ghcr.io/chanakya-net/host:released"] }] }
    }
  }

  assert {
    condition     = azurerm_container_app.host[0].template[0].container[0].image == "ghcr.io/chanakya-net/host:released"
    error_message = "An infrastructure change must not roll a release back."
  }
}

run "unpinned_images_are_refused" {
  command = plan

  variables {
    initial_images = { host = "ghcr.io/chanakya-net/host:latest" }
  }

  expect_failures = [var.initial_images]
}
