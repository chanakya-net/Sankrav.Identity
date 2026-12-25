output "github_client_ids" {
  description = "Client IDs to store as GitHub variables. They are identifiers, not credentials."
  value       = { for purpose, identity in azurerm_user_assigned_identity.github : purpose => identity.client_id }
}

output "cluster_secrets_client_id" {
  description = "Goes into infra/azure/platform/cluster/products/identity.yaml. It is an identifier, not a credential."
  value       = azurerm_user_assigned_identity.cluster_secrets.client_id
}

output "state_containers" {
  description = "Storage containers for state and saved plans."
  value       = { for purpose, container in azurerm_storage_container.state : purpose => container.name }
}
