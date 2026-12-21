output "id" {
  description = "Resource ID of the vault."
  value       = azurerm_key_vault.main.id
}

output "uri" {
  description = "Vault address, ending in a slash."
  value       = azurerm_key_vault.main.vault_uri
}
