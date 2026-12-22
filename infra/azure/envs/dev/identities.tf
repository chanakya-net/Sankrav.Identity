# Azure manages the credentials of these identities. Nobody holds or renews a password.
resource "azurerm_user_assigned_identity" "app" {
  for_each = toset(concat(["admin", "host", "migrator", "operator-auth", "worker"], var.publisher_enabled ? ["publisher"] : []))

  name                = "id-identity-${each.key}-dev"
  resource_group_name = data.azurerm_resource_group.identity.name
  location            = var.location
}
