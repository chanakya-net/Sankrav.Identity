locals {
  app_names = {
    admin     = "ca-id-admin-dev"
    host      = "ca-id-host-dev"
    publisher = "ca-id-publisher-dev"
    worker    = "ca-id-worker-dev"
  }
  job_names = { migrate = "caj-id-migrate-dev", switches = "caj-id-switches-dev" }

  default_host_name = "${local.app_names.host}.${azurerm_container_app_environment.identity.default_domain}"
  host_name         = var.custom_host_name_active ? var.custom_host_name : local.default_host_name
  issuer            = "https://${local.host_name}"
  admin_host_name   = "${local.app_names.admin}.${azurerm_container_app_environment.identity.default_domain}"

  # Same secret names as IntelliBill's vault. Each one is also the file name inside the Worker mount.
  smtp_secrets = {
    host     = "dotplus-smtp-host"
    username = "dotplus-smtp-username"
    password = "dotplus-smtp-password"
    from     = "dotplus-smtp-from-email"
  }
  smtp_secret_names = values(local.smtp_secrets)
  smtp_mount_path   = "/mnt/smtp"

  # Works with any provider that accepts OTLP. To change provider, replace the address and the secret, then restart the apps.
  telemetry_settings = {
    IdentityPlatform__DeploymentName = "dev"
    OTEL_EXPORTER_OTLP_ENDPOINT      = var.otlp_endpoint
    OTEL_EXPORTER_OTLP_PROTOCOL      = "http/protobuf"
  }
  telemetry_secret_name     = "otlp-headers"
  telemetry_secret_settings = { OTEL_EXPORTER_OTLP_HEADERS = local.telemetry_secret_name }

  # Each PostgreSQL role is linked to the Azure identity that uses it, so none has a password.
  database_logins = merge({
    admin         = "identity_admin_runtime"
    host          = "identity_host_runtime"
    migrator      = "identity_deployer"
    operator-auth = "identity_operator_auth"
    worker        = "identity_worker_runtime"
  }, var.publisher_enabled ? { publisher = "identity_publisher" } : {})
  database_connections = {
    for app, login in local.database_logins : app => join(";", [
      "Host=${module.database.fqdn}",
      "Port=5432",
      "Database=${module.database.database_name}",
      "Username=${login}",
      "SSL Mode=VerifyFull",
    ])
  }

  common_settings = {
    for app, identity in azurerm_user_assigned_identity.app : app => {
      ASPNETCORE_ENVIRONMENT                 = "Production"
      AZURE_CLIENT_ID                        = identity.client_id
      IdentityPlatform__UseEntraDatabaseAuth = "true"
    }
  }

  proxy_settings = { for index, cidr in var.trusted_proxy_cidrs : "IdentityPlatform__TrustedProxyCidrs__${index}" => cidr }

  host_settings = merge(
    local.common_settings.host,
    local.telemetry_settings,
    {
      AllowedHosts                               = local.host_name
      Accounts__BreachFile                       = var.blocked_password_file
      ConnectionStrings__IdentityDb              = local.database_connections.host
      CredentialRefresh__FullVerificationSeconds = "3600"
      IdentityPlatform__HostDbPoolMaxSize        = "10"
      IdentityPlatform__IssuerUri                = local.issuer
      SecretStore__ActiveDataProtectionKeyId     = var.key_ids.data_protection
      SecretStore__ActiveEncryptionKeyId         = var.key_ids.encryption
      SecretStore__ActiveSigningKeyId            = var.key_ids.signing
      SecretStore__KeyVaultUri                   = module.key_vault.uri
    },
    local.proxy_settings,
    var.publisher_enabled ? { SecretStore__ProductVaultUri = azurerm_key_vault.products["host"].vault_uri } : {},
  )

  # Admin signs in to PostgreSQL twice: one login can check operator passwords, the other does the daily work.
  admin_settings = merge(local.proxy_settings, {
    ASPNETCORE_ENVIRONMENT                       = "Production"
    ASPNETCORE_URLS                              = "http://+:8080"
    AccountOrigin                                = local.issuer
    AllowedHosts                                 = local.admin_host_name
    ConnectionStrings__IdentityDb                = local.database_connections.admin
    ConnectionStrings__OperatorAuthenticationDb  = local.database_connections.operator-auth
    DatabaseIdentities__IdentityDb               = azurerm_user_assigned_identity.app["admin"].client_id
    DatabaseIdentities__OperatorAuthenticationDb = azurerm_user_assigned_identity.app["operator-auth"].client_id
    OperatorDataProtection__KeyVaultKey          = "${module.key_vault.uri}keys/${var.admin_login_key_id}"
    }, var.publisher_enabled ? {
    # Both are part of every application that operators send for review.
    IdentityPlatform__IssuerUri = local.issuer
    Publishing__Zone            = var.product_zone
  } : {})

  worker_settings = merge(local.common_settings.worker, local.telemetry_settings, {
    ConnectionStrings__IdentityDb = local.database_connections.worker
    # The built-in default marks messages as sent without sending them.
    Delivery__ForwardToExternalSinks = "true"
    Delivery__SmtpPasswordFile       = "${local.smtp_mount_path}/${local.smtp_secrets.password}"
    Delivery__SmtpPort               = "587"
    Delivery__SmtpSecurity           = "StartTls"
    IdentityPlatform__IssuerUri      = local.issuer
    SecretStore__KeyVaultUri         = module.key_vault.uri
    # Dev has no private network, so products receive events and sign-out notices on approved public addresses.
    SessionsEvents__AllowPublicReceivers = "true"
  }, var.publisher_enabled ? { SecretStore__ProductVaultUri = azurerm_key_vault.products["worker"].vault_uri } : {})

  worker_secret_settings = merge(local.telemetry_secret_settings, {
    Delivery__FromAddress  = local.smtp_secrets.from
    Delivery__SmtpHost     = local.smtp_secrets.host
    Delivery__SmtpUsername = local.smtp_secrets.username
  })

  job_settings = merge(local.common_settings.migrator, {
    IDENTITY_DEPLOY_ADMIN           = tostring(var.admin_database_ready)
    IDENTITY_MIGRATIONS_CONNECTION  = local.database_connections.migrator
    SecretStore__ActiveSigningKeyId = var.key_ids.signing
  }, var.publisher_database_ready ? { IDENTITY_DEPLOY_PUBLISHER = "true" } : {})
}
