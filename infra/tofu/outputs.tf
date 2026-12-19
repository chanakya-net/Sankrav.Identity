output "resource_group_name" {
  value = azurerm_resource_group.identity.name
}

output "key_vault_uri" {
  value = azurerm_key_vault.identity.vault_uri
}

output "host_principal_id" {
  value = azurerm_container_app.host.identity[0].principal_id
}

output "worker_principal_id" {
  value = azurerm_container_app.worker.identity[0].principal_id
}

output "postgres_fqdn" {
  value = azurerm_postgresql_flexible_server.identity.fqdn
}
