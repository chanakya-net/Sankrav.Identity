locals {
  # Each GitHub identity is trusted for one subject only. Pull requests get no Azure access.
  github_subjects = {
    plan   = "ref:refs/heads/main"
    deploy = "environment:dev"
  }
}

resource "azurerm_user_assigned_identity" "github" {
  for_each = local.github_subjects

  name                = "id-identity-${each.key}-dev"
  resource_group_name = azurerm_resource_group.identity.name
  location            = azurerm_resource_group.identity.location
}

resource "azurerm_federated_identity_credential" "github" {
  for_each = local.github_subjects

  name                      = "github-${each.key}"
  user_assigned_identity_id = azurerm_user_assigned_identity.github[each.key].id
  audience                  = ["api://AzureADTokenExchange"]
  issuer                    = "https://token.actions.githubusercontent.com"
  subject                   = "${var.github_subject_prefix}:${each.value}"
}
