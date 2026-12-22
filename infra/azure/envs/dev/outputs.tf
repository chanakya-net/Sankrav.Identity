output "host_url" {
  description = "Public address of Host and the issuer in every token."
  value       = local.issuer
}

output "admin_url" {
  description = "Address of the operators' console."
  value       = "https://${local.admin_host_name}"
}

output "publisher_url" {
  description = "Address that products connect to with their certificate."
  value       = var.publisher_enabled ? "https://${local.publisher_host_name}" : null
}

output "postgres_fqdn" {
  description = "PostgreSQL hostname."
  value       = module.database.fqdn
}

output "key_vault_uri" {
  description = "Vault address."
  value       = module.key_vault.uri
}

output "database_logins" {
  description = "PostgreSQL roles and the Azure identity object ID to link to each."
  value = {
    for app, login in local.database_logins : login => azurerm_user_assigned_identity.app[app].principal_id
  }
}

output "vault_items" {
  description = "Names the setup script must create. No values."
  value = {
    keys             = setunion([var.admin_login_key_id, var.key_ids.signing], var.additional_signing_key_ids, var.event_key_ids)
    smtp_secrets     = local.smtp_secret_names
    telemetry_secret = local.telemetry_secret_name
  }
}
