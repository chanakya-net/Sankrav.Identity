output "resource_group_name" {
  value = azurerm_resource_group.identity.name
}

output "key_vault_uri" {
  value = azurerm_key_vault.identity.vault_uri
}

output "host_principal_id" {
  value = azurerm_user_assigned_identity.host.principal_id
}

output "worker_principal_id" {
  value = azurerm_user_assigned_identity.worker.principal_id
}

output "postgres_fqdn" {
  value = azurerm_postgresql_flexible_server.identity.fqdn
}

output "issuer_uri" {
  value = local.issuer
}
