output "id" {
  description = "Resource ID of the server."
  value       = azurerm_postgresql_flexible_server.main.id
}

output "fqdn" {
  description = "Server hostname."
  value       = azurerm_postgresql_flexible_server.main.fqdn
}

output "database_name" {
  description = "Application database name."
  value       = azurerm_postgresql_flexible_server_database.main.name
}

output "allowed_ip_addresses" {
  description = "Addresses that may connect."
  value       = { for ip, rule in azurerm_postgresql_flexible_server_firewall_rule.allowed : ip => rule.name }
}
