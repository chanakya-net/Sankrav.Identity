# Lets cert-manager in the cluster prove ownership of names by writing TXT records in the acme.sankrav.com zone, and nothing else.
resource "azurerm_user_assigned_identity" "cert_manager" {
  name                = "id-platform-cert-manager-dev"
  resource_group_name = azurerm_resource_group.platform.name
  location            = azurerm_resource_group.platform.location
}

resource "azurerm_federated_identity_credential" "cert_manager" {
  name                      = "k3s-cert-manager"
  user_assigned_identity_id = azurerm_user_assigned_identity.cert_manager.id
  audience                  = ["api://AzureADTokenExchange"]
  issuer                    = "https://${var.oidc_storage_account_name}.blob.core.windows.net/${var.cluster_name}"
  subject                   = "system:serviceaccount:platform:cert-manager"
}

resource "azurerm_role_definition" "dns_checks" {
  name        = "Sankrav Platform Dev DNS Checks"
  scope       = azurerm_resource_group.platform.id
  description = "Read, write and delete TXT records."

  permissions {
    actions = [
      "Microsoft.Network/dnsZones/TXT/read",
      "Microsoft.Network/dnsZones/TXT/write",
      "Microsoft.Network/dnsZones/TXT/delete",
    ]
  }

  assignable_scopes = [azurerm_resource_group.platform.id]
}

# The pipeline creates the zone after this root is applied for the first time, so apply this root again once the zone exists.
data "azurerm_resources" "acme_zone" {
  resource_group_name = var.resource_group_name
  type                = "Microsoft.Network/dnsZones"
  name                = "acme.sankrav.com"
}

resource "azurerm_role_assignment" "cert_manager_zone" {
  for_each = { for zone in data.azurerm_resources.acme_zone.resources : zone.name => zone.id }

  scope              = each.value
  role_definition_id = azurerm_role_definition.dns_checks.role_definition_resource_id
  principal_id       = azurerm_user_assigned_identity.cert_manager.principal_id
  principal_type     = "ServicePrincipal"
}
