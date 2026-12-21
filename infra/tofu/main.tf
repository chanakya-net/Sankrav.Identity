terraform {
  required_version = ">= 1.8.0"

  # Remote encrypted state required; never store Azure credentials in local terraform.tfstate.
  backend "azurerm" {}

  required_providers {
    azapi = {
      source  = "Azure/azapi"
      version = "~> 2.6"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.20"
    }
  }
}

provider "azurerm" {
  features {
    key_vault {
      purge_soft_delete_on_destroy    = false
      recover_soft_deleted_key_vaults = true
    }
  }
}

locals {
  host_ingress = {
    external      = true
    allowInsecure = false
    targetPort    = 8080
    transport     = "auto"
    traffic       = [{ weight = 100, latestRevision = true }]
  }
  worker_subnet   = "10.42.4.0/23"
  runtime_subnets = ["10.42.0.0/23", local.worker_subnet]
  runtime_env = { for service, r in var.runtime_limits : service => {
    # Numeric GC environment settings are parsed in hexadecimal, including percentages.
    DOTNET_GCHeapHardLimitPercent                      = format("0x%X", r.heap_percent)
    DOTNET_gcServer                                    = coalesce(r.server_gc, var.runtime_cpu[service] >= 2) ? "1" : "0"
    IdentityPlatform__DbContextPoolSize                = tostring(r.context_pool)
    "IdentityPlatform__${title(service)}DbPoolMaxSize" = tostring(r.db_pool)
  } }

  host_name          = "ca-id-host-${var.environment}"
  default_host       = "${local.host_name}.${azurerm_container_app_environment.identity.default_domain}"
  issuer_host        = var.issuer_uri == "" ? local.default_host : trimprefix(var.issuer_uri, "https://")
  issuer             = "https://${local.issuer_host}"
  host_allowed_hosts = join(";", distinct(compact([local.issuer_host, local.default_host, var.allowed_hosts])))

  messaging_products      = var.environment == "production" ? ["messages"] : var.environment == "test" ? ["messages-sim", "messages-metatest"] : []
  receipt_products        = concat(local.messaging_products, ["garage"])
  invitation_products     = concat(local.receipt_products, ["retail"])
  event_delivery_products = distinct(concat(var.event_delivery_products, local.invitation_products))

  host_secret_names = toset(concat(
    [
      "identity--db-connection--host",
      "identity--health-probe",
      "account-delivery-v1",
      "account-proof-v1",
      "identity--signing-key--${var.active_signing_key_id}",
      "identity--encryption-key--${var.active_encryption_key_id}",
      "identity--dp-master-key--${var.active_dp_key_id}",
    ],
    [for p in local.event_delivery_products : "identity--status-query--${p}"],
    [for p in local.event_delivery_products : "identity--product-signal--${p}"],
    [for p in local.invitation_products : "identity--code-redemption--${p}-web-${var.environment}"],
    [for p in local.invitation_products : "identity--product-invitation--${p}-web-${var.environment}"],
    var.host_extra_secret_names,
  ))

  worker_secret_names = toset(concat(
    [
      "identity--db-connection--worker",
      "identity--health-probe",
      "account-delivery-v1",
      "identity--event-key--${var.active_event_signing_key_id}",
    ],
    [for p in local.event_delivery_products : "identity--event-delivery--${p}"],
    var.worker_extra_secret_names,
  ))

  migrations_secret_names = toset([
    "identity--db-connection--deployer",
  ])

  bootstrap_secret_names = toset([
    "identity--db-connection--bootstrap-admin",
    "identity--db-password--deployer",
    "identity--db-password--host",
    "identity--db-password--worker",
    "identity--db-password--ops",
  ])
}

resource "azurerm_resource_group" "identity" {
  name     = "rg-sankrav-identity-${var.environment}"
  location = var.location
  tags     = var.tags
}

resource "azurerm_virtual_network" "identity" {
  name                = "vnet-sankrav-identity-${var.environment}"
  location            = azurerm_resource_group.identity.location
  resource_group_name = azurerm_resource_group.identity.name
  address_space       = ["10.42.0.0/16"]
  tags                = var.tags
}

resource "azurerm_network_security_group" "apps_egress" {
  name                = "nsg-identity-apps-${var.environment}"
  location            = azurerm_resource_group.identity.location
  resource_group_name = azurerm_resource_group.identity.name
  tags                = var.tags

  security_rule {
    name                       = "AllowPostgresSubnet"
    priority                   = 100
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "5432"
    source_address_prefixes    = local.runtime_subnets
    destination_address_prefix = "10.42.2.0/24"
  }

  security_rule {
    name                       = "AllowPrivateEndpointsHttps"
    priority                   = 110
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefixes    = local.runtime_subnets
    destination_address_prefix = "10.42.3.0/24"
  }

  security_rule {
    name                       = "AllowEntraIdTokens"
    priority                   = 120
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefixes    = local.runtime_subnets
    destination_address_prefix = "AzureActiveDirectory"
  }

  security_rule {
    name                       = "AllowAzureMonitorHttps"
    priority                   = 130
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefixes    = local.runtime_subnets
    destination_address_prefix = "AzureMonitor"
  }

  security_rule {
    name                       = "AllowContainerRegistryPull"
    priority                   = 140
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefixes    = local.runtime_subnets
    destination_address_prefix = "AzureContainerRegistry"
  }

  dynamic "security_rule" {
    for_each = {
      MicrosoftContainerRegistry  = 150
      "AzureFrontDoor.FirstParty" = 151
      "Storage.${var.location}"   = 152
    }
    content {
      name                       = "Platform-${security_rule.value}"
      priority                   = security_rule.value
      direction                  = "Outbound"
      access                     = "Allow"
      protocol                   = "Tcp"
      source_port_range          = "*"
      destination_port_range     = "443"
      source_address_prefixes    = local.runtime_subnets
      destination_address_prefix = security_rule.key
    }
  }

  security_rule {
    name                       = "AllowPlatformDNS"
    priority                   = 160
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "53"
    source_address_prefixes    = local.runtime_subnets
    destination_address_prefix = "AzurePlatformDNS"
  }

  dynamic "security_rule" {
    for_each = toset(var.approved_egress_cidrs)
    content {
      name                       = "AllowApprovedProvider-${index(var.approved_egress_cidrs, security_rule.value)}"
      priority                   = 200 + index(var.approved_egress_cidrs, security_rule.value)
      direction                  = "Outbound"
      access                     = "Allow"
      protocol                   = "Tcp"
      source_port_range          = "*"
      destination_port_range     = "443"
      source_address_prefix      = local.worker_subnet
      destination_address_prefix = security_rule.value
    }
  }

  dynamic "security_rule" {
    for_each = toset(var.product_egress_cidrs)
    content {
      name                       = "AllowProductReceiver-${index(var.product_egress_cidrs, security_rule.value)}"
      priority                   = 300 + index(var.product_egress_cidrs, security_rule.value)
      direction                  = "Outbound"
      access                     = "Allow"
      protocol                   = "Tcp"
      source_port_range          = "*"
      destination_port_range     = "443"
      source_address_prefix      = local.worker_subnet
      destination_address_prefix = security_rule.value
    }
  }

  security_rule {
    name                       = "DenyAllOtherInternetOutbound"
    priority                   = 4000
    direction                  = "Outbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefixes    = local.runtime_subnets
    destination_address_prefix = "Internet"
  }
}

resource "azurerm_subnet" "apps" {
  name                 = "snet-identity-apps"
  resource_group_name  = azurerm_resource_group.identity.name
  virtual_network_name = azurerm_virtual_network.identity.name
  address_prefixes     = ["10.42.0.0/23"]
  delegation {
    name = "container-apps"
    service_delegation {
      name    = "Microsoft.App/environments"
      actions = ["Microsoft.Network/virtualNetworks/subnets/join/action"]
    }
  }
}

resource "azurerm_subnet_network_security_group_association" "apps" {
  subnet_id                 = azurerm_subnet.apps.id
  network_security_group_id = azurerm_network_security_group.apps_egress.id
}

resource "azurerm_subnet" "worker" {
  name                 = "snet-identity-worker"
  resource_group_name  = azurerm_resource_group.identity.name
  virtual_network_name = azurerm_virtual_network.identity.name
  address_prefixes     = [local.worker_subnet]
  delegation {
    name = "container-apps"
    service_delegation {
      name    = "Microsoft.App/environments"
      actions = ["Microsoft.Network/virtualNetworks/subnets/join/action"]
    }
  }
}

resource "azurerm_subnet_network_security_group_association" "worker" {
  subnet_id                 = azurerm_subnet.worker.id
  network_security_group_id = azurerm_network_security_group.apps_egress.id
}

resource "azurerm_subnet" "postgres" {
  name                 = "snet-identity-postgres"
  resource_group_name  = azurerm_resource_group.identity.name
  virtual_network_name = azurerm_virtual_network.identity.name
  address_prefixes     = ["10.42.2.0/24"]

  delegation {
    name = "fs"
    service_delegation {
      name    = "Microsoft.DBforPostgreSQL/flexibleServers"
      actions = ["Microsoft.Network/virtualNetworks/subnets/join/action"]
    }
  }
}

resource "azurerm_subnet" "private_endpoints" {
  name                              = "snet-identity-pe"
  resource_group_name               = azurerm_resource_group.identity.name
  virtual_network_name              = azurerm_virtual_network.identity.name
  address_prefixes                  = ["10.42.3.0/24"]
  private_endpoint_network_policies = "Disabled"
}

resource "azurerm_private_dns_zone" "postgres" {
  name                = "privatelink.postgres.database.azure.com"
  resource_group_name = azurerm_resource_group.identity.name
}

resource "azurerm_private_dns_zone_virtual_network_link" "postgres" {
  name                  = "pdns-link-identity-pg"
  private_dns_zone_name = azurerm_private_dns_zone.postgres.name
  resource_group_name   = azurerm_resource_group.identity.name
  virtual_network_id    = azurerm_virtual_network.identity.id
}

resource "azurerm_private_dns_zone" "key_vault" {
  name                = "privatelink.vaultcore.azure.net"
  resource_group_name = azurerm_resource_group.identity.name
}

resource "azurerm_private_dns_zone_virtual_network_link" "key_vault" {
  name                  = "pdns-link-identity-kv"
  private_dns_zone_name = azurerm_private_dns_zone.key_vault.name
  resource_group_name   = azurerm_resource_group.identity.name
  virtual_network_id    = azurerm_virtual_network.identity.id
}

resource "azurerm_log_analytics_workspace" "identity" {
  name                = "log-sankrav-identity-${var.environment}"
  location            = azurerm_resource_group.identity.location
  resource_group_name = azurerm_resource_group.identity.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  tags                = var.tags
}

resource "azurerm_key_vault" "identity" {
  name                          = "kv-sankrav-id-${var.environment}"
  location                      = azurerm_resource_group.identity.location
  resource_group_name           = azurerm_resource_group.identity.name
  tenant_id                     = var.tenant_id
  sku_name                      = "standard"
  rbac_authorization_enabled    = true
  purge_protection_enabled      = true
  soft_delete_retention_days    = 90
  public_network_access_enabled = length(var.bootstrap_operator_ip_cidrs) > 0
  tags                          = var.tags

  network_acls {
    default_action = "Deny"
    bypass         = "None"
    ip_rules       = var.bootstrap_operator_ip_cidrs
  }
}

resource "azurerm_private_endpoint" "key_vault" {
  name                = "pe-kv-sankrav-id-${var.environment}"
  location            = azurerm_resource_group.identity.location
  resource_group_name = azurerm_resource_group.identity.name
  subnet_id           = azurerm_subnet.private_endpoints.id
  tags                = var.tags

  private_service_connection {
    name                           = "psc-kv-sankrav-id"
    private_connection_resource_id = azurerm_key_vault.identity.id
    subresource_names              = ["vault"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "kv-dns-zone-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.key_vault.id]
  }
}

# Dedicated User-Assigned Managed Identities created BEFORE Container Apps so secret-level
# Key Vault RBAC exists prior to app creation (zero chicken-and-egg failure on first apply).
resource "azurerm_user_assigned_identity" "host" {
  name                = "uami-sankrav-identity-host-${var.environment}"
  location            = azurerm_resource_group.identity.location
  resource_group_name = azurerm_resource_group.identity.name
  tags                = var.tags
}

resource "azurerm_user_assigned_identity" "worker" {
  name                = "uami-sankrav-identity-worker-${var.environment}"
  location            = azurerm_resource_group.identity.location
  resource_group_name = azurerm_resource_group.identity.name
  tags                = var.tags
}

resource "azurerm_user_assigned_identity" "migrations" {
  name                = "uami-sankrav-identity-migrations-${var.environment}"
  location            = azurerm_resource_group.identity.location
  resource_group_name = azurerm_resource_group.identity.name
  tags                = var.tags
}

# Separate one-time bootstrap identity so the steady-state migrations identity never holds
# read access to the PostgreSQL admin connection string or role passwords.
resource "azurerm_user_assigned_identity" "bootstrap" {
  name                = "uami-sankrav-identity-bootstrap-${var.environment}"
  location            = azurerm_resource_group.identity.location
  resource_group_name = azurerm_resource_group.identity.name
  tags                = var.tags
}

# Least-privilege secret-scoped Key Vault RBAC (never vault-wide):
# - Host cannot read deployer, worker, or bootstrap DB credentials.
# - Worker cannot read signing keys, encryption keys, DP master keys, or deployer/bootstrap credentials.
# - Migrations reads ONLY the deployer connection string (never signing/DP keys or bootstrap admin).
# - Bootstrap reads ONLY the admin connection string and role passwords for one-time role provisioning.
resource "azurerm_role_assignment" "host_kv_secrets" {
  for_each             = local.host_secret_names
  scope                = "${azurerm_key_vault.identity.id}/secrets/${each.value}"
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.host.principal_id
}

resource "azurerm_role_assignment" "worker_kv_secrets" {
  for_each             = local.worker_secret_names
  scope                = "${azurerm_key_vault.identity.id}/secrets/${each.value}"
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.worker.principal_id
}

resource "azurerm_role_assignment" "migrations_kv_secrets" {
  for_each             = local.migrations_secret_names
  scope                = "${azurerm_key_vault.identity.id}/secrets/${each.value}"
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.migrations.principal_id
}

resource "azurerm_role_assignment" "bootstrap_kv_secrets" {
  for_each             = local.bootstrap_secret_names
  scope                = "${azurerm_key_vault.identity.id}/secrets/${each.value}"
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.bootstrap.principal_id
}

resource "azurerm_postgresql_flexible_server" "identity" {
  name                          = "psql-sankrav-identity-${var.environment}"
  resource_group_name           = azurerm_resource_group.identity.name
  location                      = azurerm_resource_group.identity.location
  version                       = "17"
  delegated_subnet_id           = azurerm_subnet.postgres.id
  private_dns_zone_id           = azurerm_private_dns_zone.postgres.id
  public_network_access_enabled = false
  sku_name                      = var.postgres_sku
  storage_mb                    = 32768
  backup_retention_days         = 14
  geo_redundant_backup_enabled  = false
  administrator_login           = var.postgres_admin_login
  administrator_password        = var.postgres_admin_password
  tags                          = var.tags
  depends_on                    = [azurerm_private_dns_zone_virtual_network_link.postgres]
}

resource "azurerm_postgresql_flexible_server_database" "identity" {
  name      = "sankrav_identity"
  server_id = azurerm_postgresql_flexible_server.identity.id
  collation = "en_US.utf8"
  charset   = "UTF8"
}

resource "azurerm_container_app_environment" "identity" {
  name                       = "cae-sankrav-identity-${var.environment}"
  location                   = azurerm_resource_group.identity.location
  resource_group_name        = azurerm_resource_group.identity.name
  log_analytics_workspace_id = azurerm_log_analytics_workspace.identity.id
  infrastructure_subnet_id   = azurerm_subnet.apps.id

  workload_profile {
    name                  = "Consumption"
    workload_profile_type = "Consumption"
  }
  dynamic "workload_profile" {
    for_each = var.dedicated_memory_gib.host == null ? [] : [1]
    content {
      name                  = "memory"
      workload_profile_type = "E4"
      minimum_count         = 1
      maximum_count         = var.runtime_limits.host.max_replicas
    }
  }
  tags = var.tags
}

resource "azurerm_container_app_environment" "worker" {
  name                           = "cae-id-worker-${var.environment}"
  location                       = azurerm_resource_group.identity.location
  resource_group_name            = azurerm_resource_group.identity.name
  log_analytics_workspace_id     = azurerm_log_analytics_workspace.identity.id
  infrastructure_subnet_id       = azurerm_subnet.worker.id
  internal_load_balancer_enabled = true

  workload_profile {
    name                  = "Consumption"
    workload_profile_type = "Consumption"
  }
  dynamic "workload_profile" {
    for_each = var.dedicated_memory_gib.worker == null ? [] : [1]
    content {
      name                  = "memory"
      workload_profile_type = "E4"
      minimum_count         = 1
      maximum_count         = var.runtime_limits.worker.max_replicas
    }
  }
  tags = var.tags
}

# Flexible Consumption sizing. Local regression limits are documented separately in docs/azure-proposal.md.
resource "azurerm_container_app" "host" {
  name                         = local.host_name
  container_app_environment_id = azurerm_container_app_environment.identity.id
  resource_group_name          = azurerm_resource_group.identity.name
  revision_mode                = "Single"
  tags                         = var.tags

  workload_profile_name = var.dedicated_memory_gib.host == null ? "Consumption" : "memory"

  lifecycle {
    precondition {
      condition     = var.dedicated_memory_gib.host == null || var.runtime_cpu.host <= 3.5
      error_message = "Reserve CPU for the E4 node runtime. Use at most 3.5 vCPUs for the host."
    }
  }

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.host.id]
  }
  registry {
    server   = var.acr_login_server
    identity = azurerm_user_assigned_identity.host.id
  }

  ingress {
    external_enabled           = local.host_ingress.external
    allow_insecure_connections = local.host_ingress.allowInsecure
    target_port                = local.host_ingress.targetPort
    transport                  = local.host_ingress.transport
    traffic_weight {
      percentage      = local.host_ingress.traffic[0].weight
      latest_revision = local.host_ingress.traffic[0].latestRevision
    }
  }

  template {
    min_replicas = var.runtime_limits.host.min_replicas
    max_replicas = var.runtime_limits.host.max_replicas
    http_scale_rule {
      name                = "host-concurrency"
      concurrent_requests = "50"
    }

    container {
      name = "identity-host"
      env {
        name  = "Accounts__BreachFile"
        value = var.breach_file
      }
      image  = var.host_image
      cpu    = var.runtime_cpu.host
      memory = format("%gGi", coalesce(var.dedicated_memory_gib.host, 2 * var.runtime_cpu.host))

      env {
        name  = "ASPNETCORE_ENVIRONMENT"
        value = "Production"
      }
      env {
        name  = "AZURE_CLIENT_ID"
        value = azurerm_user_assigned_identity.host.client_id
      }
      env {
        name  = "AllowedHosts"
        value = local.host_allowed_hosts
      }
      env {
        name  = "Accounts__BoundEnrollmentClients__0"
        value = "garage-web-${var.environment}"
      }
      env {
        name  = "Accounts__BoundEnrollmentClients__1"
        value = "retail-web-${var.environment}"
      }
      env {
        name  = "Accounts__SignInAfterGuidedSetupClients__0"
        value = "retail-web-${var.environment}"
      }
      dynamic "env" {
        for_each = { for i, product in local.receipt_products : tostring(i) => product }
        content {
          name  = "SessionsEvents__ApplicationReceivers__${env.key}"
          value = env.value
        }
      }
      dynamic "env" {
        for_each = { for i, product in local.invitation_products : tostring(i) => product }
        content {
          name  = "Invitations__Clients__${env.key}"
          value = "${env.value}-web-${var.environment}"
        }
      }
      dynamic "env" {
        for_each = local.runtime_env.host
        content {
          name  = env.key
          value = env.value
        }
      }
      env {
        name  = "DOTNET_GCConserveMemory"
        value = "5"
      }
      env {
        name  = "IdentityPlatform__IssuerUri"
        value = local.issuer
      }
      env {
        name  = "SessionsEvents__ActiveEventSigningKeyId"
        value = var.active_event_signing_key_id
      }
      env {
        name  = "IdentityPlatform__ExpectedMigrationId"
        value = var.expected_migration_id
      }
      env {
        name  = "IdentityPlatform__DatabaseSslMode"
        value = "VerifyFull"
      }
      env {
        name  = "IdentityPlatform__DatabaseConnectionSecretName"
        value = "identity--db-connection--host"
      }
      env {
        name  = "IdentityPlatform__ExposeInternalEndpoints"
        value = "false"
      }
      env {
        name  = "IdentityPlatform__TrustedProxyCidrs__0"
        value = "10.42.0.0/23"
      }
      env {
        name  = "SecretStore__Provider"
        value = "AzureKeyVault"
      }
      env {
        name  = "SecretStore__KeyVaultUri"
        value = azurerm_key_vault.identity.vault_uri
      }
      env {
        name  = "SecretStore__ActiveSigningKeyId"
        value = var.active_signing_key_id
      }
      env {
        name  = "SecretStore__ActiveEncryptionKeyId"
        value = var.active_encryption_key_id
      }
      env {
        name  = "SecretStore__ActiveDataProtectionKeyId"
        value = var.active_dp_key_id
      }
      env {
        name  = "OTEL_EXPORTER_OTLP_ENDPOINT"
        value = var.otlp_endpoint
      }

      liveness_probe {
        path      = "/health/live"
        port      = 8080
        transport = "HTTP"
        header {
          name  = "Host"
          value = local.issuer_host
        }
      }

      readiness_probe {
        path      = "/health/ready"
        port      = 8080
        transport = "HTTP"
        header {
          name  = "Host"
          value = local.issuer_host
        }
      }
    }
  }

  depends_on = [
    azurerm_role_assignment.image_pull,
    azurerm_private_endpoint.key_vault,
    azurerm_role_assignment.host_kv_secrets,
  ]
}

resource "azurerm_container_app" "worker" {
  name                         = "ca-id-worker-${var.environment}"
  container_app_environment_id = azurerm_container_app_environment.worker.id
  resource_group_name          = azurerm_resource_group.identity.name
  revision_mode                = "Single"
  tags                         = var.tags

  workload_profile_name = var.dedicated_memory_gib.worker == null ? "Consumption" : "memory"

  lifecycle {
    precondition {
      condition     = var.dedicated_memory_gib.worker == null || var.runtime_cpu.worker <= 3.5
      error_message = "Reserve CPU for the E4 node runtime. Use at most 3.5 vCPUs for the worker."
    }
  }

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.worker.id]
  }
  registry {
    server   = var.acr_login_server
    identity = azurerm_user_assigned_identity.worker.id
  }

  template {
    min_replicas = var.runtime_limits.worker.min_replicas
    max_replicas = var.runtime_limits.worker.max_replicas
    custom_scale_rule {
      name             = "worker-cpu"
      custom_rule_type = "cpu"
      metadata         = { type = "Utilization", value = "70" }
    }

    container {
      name   = "identity-worker"
      image  = var.worker_image
      cpu    = var.runtime_cpu.worker
      memory = format("%gGi", coalesce(var.dedicated_memory_gib.worker, 2 * var.runtime_cpu.worker))

      env {
        name  = "ASPNETCORE_ENVIRONMENT"
        value = "Production"
      }
      env {
        name  = "AZURE_CLIENT_ID"
        value = azurerm_user_assigned_identity.worker.client_id
      }
      env {
        name  = "AllowedHosts"
        value = "localhost;127.0.0.1"
      }
      dynamic "env" {
        for_each = local.runtime_env.worker
        content {
          name  = env.key
          value = env.value
        }
      }
      env {
        name  = "DOTNET_GCConserveMemory"
        value = "5"
      }
      env {
        name  = "IdentityPlatform__IssuerUri"
        value = local.issuer
      }
      env {
        name  = "SessionsEvents__ActiveEventSigningKeyId"
        value = var.active_event_signing_key_id
      }
      env {
        name  = "IdentityPlatform__ExpectedMigrationId"
        value = var.expected_migration_id
      }
      env {
        name  = "IdentityPlatform__DatabaseSslMode"
        value = "VerifyFull"
      }
      env {
        name  = "IdentityPlatform__DatabaseConnectionSecretName"
        value = "identity--db-connection--worker"
      }
      env {
        name  = "SecretStore__Provider"
        value = "AzureKeyVault"
      }
      env {
        name  = "SecretStore__KeyVaultUri"
        value = azurerm_key_vault.identity.vault_uri
      }
      env {
        name  = "OTEL_EXPORTER_OTLP_ENDPOINT"
        value = var.otlp_endpoint
      }

      liveness_probe {
        path      = "/health/live"
        port      = 8081
        transport = "HTTP"
        header {
          name  = "Host"
          value = "localhost"
        }
      }

      readiness_probe {
        path      = "/health/ready"
        port      = 8081
        transport = "HTTP"
        header {
          name  = "Host"
          value = "localhost"
        }
      }
    }
  }

  depends_on = [
    azurerm_role_assignment.image_pull,
    azurerm_private_endpoint.key_vault,
    azurerm_role_assignment.worker_kv_secrets,
  ]
}

# Deployment-only migration job executed before Host/Worker rollouts.
# Runs `deploy` (migrate + apply least-privilege runtime grants + verify-schema).
resource "azurerm_container_app_job" "migrations" {
  name                         = "caj-id-migrate-${var.environment}"
  location                     = azurerm_resource_group.identity.location
  resource_group_name          = azurerm_resource_group.identity.name
  container_app_environment_id = azurerm_container_app_environment.identity.id
  replica_timeout_in_seconds   = 300
  replica_retry_limit          = 0
  tags                         = var.tags

  workload_profile_name = "Consumption"

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.migrations.id]
  }
  registry {
    server   = var.acr_login_server
    identity = azurerm_user_assigned_identity.migrations.id
  }

  manual_trigger_config {
    parallelism              = 1
    replica_completion_count = 1
  }

  template {
    container {
      name   = "identity-migrate"
      image  = var.migrations_image
      cpu    = 0.25
      memory = "0.5Gi"
      args   = ["deploy"]

      env {
        name  = "ASPNETCORE_ENVIRONMENT"
        value = "Production"
      }
      env {
        name  = "AZURE_CLIENT_ID"
        value = azurerm_user_assigned_identity.migrations.client_id
      }
      env {
        name  = "SecretStore__Provider"
        value = "AzureKeyVault"
      }
      env {
        name  = "SecretStore__KeyVaultUri"
        value = azurerm_key_vault.identity.vault_uri
      }
      env {
        name  = "SecretStore__ActiveSigningKeyId"
        value = var.active_signing_key_id
      }
      env {
        name  = "IdentityPlatform__DatabaseConnectionSecretName"
        value = "identity--db-connection--deployer"
      }
      env {
        name  = "IdentityPlatform__DatabaseSslMode"
        value = "VerifyFull"
      }
    }
  }

  depends_on = [
    azurerm_role_assignment.image_pull,
    azurerm_private_endpoint.key_vault,
    azurerm_role_assignment.migrations_kv_secrets,
  ]
}

# One-time environment bootstrap job creating the 4 least-privilege PostgreSQL roles
# (identity_deployer, identity_host_runtime, identity_worker_runtime, identity_readonly_ops).
resource "azurerm_container_app_job" "bootstrap_roles" {
  name                         = "caj-id-bootstrap-${var.environment}"
  location                     = azurerm_resource_group.identity.location
  resource_group_name          = azurerm_resource_group.identity.name
  container_app_environment_id = azurerm_container_app_environment.identity.id
  replica_timeout_in_seconds   = 300
  replica_retry_limit          = 0
  tags                         = var.tags

  workload_profile_name = "Consumption"

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.bootstrap.id]
  }
  registry {
    server   = var.acr_login_server
    identity = azurerm_user_assigned_identity.bootstrap.id
  }

  manual_trigger_config {
    parallelism              = 1
    replica_completion_count = 1
  }

  template {
    container {
      name   = "identity-bootstrap-roles"
      image  = var.migrations_image
      cpu    = 0.25
      memory = "0.5Gi"
      args   = ["bootstrap-roles"]

      env {
        name  = "ASPNETCORE_ENVIRONMENT"
        value = "Production"
      }
      env {
        name  = "AZURE_CLIENT_ID"
        value = azurerm_user_assigned_identity.bootstrap.client_id
      }
      env {
        name  = "SecretStore__Provider"
        value = "AzureKeyVault"
      }
      env {
        name  = "SecretStore__KeyVaultUri"
        value = azurerm_key_vault.identity.vault_uri
      }
      env {
        name  = "IdentityPlatform__DatabaseConnectionSecretName"
        value = "identity--db-connection--bootstrap-admin"
      }
      env {
        name  = "IdentityPlatform__DatabaseSslMode"
        value = "VerifyFull"
      }
    }
  }

  depends_on = [
    azurerm_role_assignment.image_pull,
    azurerm_private_endpoint.key_vault,
    azurerm_postgresql_flexible_server_database.identity,
    azurerm_role_assignment.bootstrap_kv_secrets,
  ]
}

# Non-DDL operational job for audited feature-switch updates in Azure using the host runtime
# DB role (cannot run DDL and cannot UPDATE/DELETE identity_feature_switch_audits).
# Audit actor is derived automatically from PostgreSQL current_user + CONTAINER_APP_JOB_EXECUTION_NAME.
resource "azurerm_user_assigned_identity" "ops" {
  name                = "uami-sankrav-identity-ops-${var.environment}"
  location            = azurerm_resource_group.identity.location
  resource_group_name = azurerm_resource_group.identity.name
  tags                = var.tags
}

resource "azurerm_role_assignment" "ops_db" {
  scope                = "${azurerm_key_vault.identity.id}/secrets/identity--db-connection--host"
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.ops.principal_id
}

resource "azurerm_container_app_job" "ops_switches" {
  name                         = "caj-id-switches-${var.environment}"
  location                     = azurerm_resource_group.identity.location
  resource_group_name          = azurerm_resource_group.identity.name
  container_app_environment_id = azurerm_container_app_environment.identity.id
  replica_timeout_in_seconds   = 120
  replica_retry_limit          = 0
  tags                         = var.tags

  workload_profile_name = "Consumption"

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.ops.id]
  }
  registry {
    server   = var.acr_login_server
    identity = azurerm_user_assigned_identity.ops.id
  }

  manual_trigger_config {
    parallelism              = 1
    replica_completion_count = 1
  }

  template {
    container {
      name   = "identity-ops-switches"
      image  = var.migrations_image
      cpu    = 0.25
      memory = "0.5Gi"
      args   = ["list-switches"]

      env {
        name  = "ASPNETCORE_ENVIRONMENT"
        value = "Production"
      }
      env {
        name  = "AZURE_CLIENT_ID"
        value = azurerm_user_assigned_identity.ops.client_id
      }
      env {
        name  = "SecretStore__Provider"
        value = "AzureKeyVault"
      }
      env {
        name  = "SecretStore__KeyVaultUri"
        value = azurerm_key_vault.identity.vault_uri
      }
      env {
        name  = "IdentityPlatform__DatabaseConnectionSecretName"
        value = "identity--db-connection--host"
      }
      env {
        name  = "IdentityPlatform__DatabaseSslMode"
        value = "VerifyFull"
      }
    }
  }

  depends_on = [
    azurerm_role_assignment.image_pull,
    azurerm_private_endpoint.key_vault,
    azurerm_postgresql_flexible_server_database.identity,
    azurerm_role_assignment.ops_db,
  ]
}

resource "azurerm_role_assignment" "image_pull" {
  for_each = {
    host       = azurerm_user_assigned_identity.host.principal_id
    worker     = azurerm_user_assigned_identity.worker.principal_id
    migrations = azurerm_user_assigned_identity.migrations.principal_id
    bootstrap  = azurerm_user_assigned_identity.bootstrap.principal_id
    ops        = azurerm_user_assigned_identity.ops.principal_id
  }
  scope                = var.acr_resource_id
  role_definition_name = "AcrPull"
  principal_id         = each.value
}
