output "github_client_ids" {
  description = "Client IDs to store as GitHub variables. They are identifiers, not credentials."
  value       = { for purpose, identity in azurerm_user_assigned_identity.github : purpose => identity.client_id }
}

output "state_containers" {
  description = "Storage containers for state and saved plans."
  value       = { for purpose, container in azurerm_storage_container.state : purpose => container.name }
}

output "cert_manager_client_id" {
  description = "Store as the GitHub variable AZURE_PLATFORM_DNS_CLIENT_ID."
  value       = azurerm_user_assigned_identity.cert_manager.client_id
}
