# Lets Identity's apps on the k3s cluster use their existing Azure identities. The owner applies this, because whoever may change
# these rules can act as any app. The release pipelines have no right to it.
locals {
  # Identity => service account, as NAMESPACE:NAME. Admin signs in to the database twice, so it uses two identities.
  cluster_accounts = {
    admin         = "identity:admin"
    host          = "identity:host"
    migrator      = "identity-ops:migrate"
    operator-auth = "identity:admin"
    publisher     = "identity:publisher"
    worker        = "identity:worker"
  }
  cluster_trust = merge(
    { for app, account in local.cluster_accounts : app => {
      identity_id = data.azurerm_user_assigned_identity.app[app].id
      account     = account
    } },
    { secrets = { identity_id = azurerm_user_assigned_identity.cluster_secrets.id, account = "identity:secret-sync" } },
  )

  # External Secrets copies only these into the cluster. The keys that sign and encrypt never leave the vault.
  cluster_secrets = [
    "dotplus-smtp-from-email", "dotplus-smtp-host", "dotplus-smtp-password", "dotplus-smtp-username", "otlp-headers",
  ]
}

data "azurerm_user_assigned_identity" "app" {
  for_each = local.cluster_accounts

  name                = "id-identity-${each.key}-dev"
  resource_group_name = azurerm_resource_group.identity.name
}

data "azurerm_key_vault" "identity" {
  name                = var.key_vault_name
  resource_group_name = azurerm_resource_group.identity.name
}

resource "azurerm_user_assigned_identity" "cluster_secrets" {
  name                = "id-identity-cluster-secrets-dev"
  resource_group_name = azurerm_resource_group.identity.name
  location            = azurerm_resource_group.identity.location
}

resource "azurerm_role_assignment" "cluster_secrets" {
  for_each = toset(local.cluster_secrets)

  scope                = "${data.azurerm_key_vault.identity.id}/secrets/${each.value}"
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.cluster_secrets.principal_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_federated_identity_credential" "cluster" {
  for_each = local.cluster_trust

  name                      = "k3s"
  user_assigned_identity_id = each.value.identity_id
  audience                  = ["api://AzureADTokenExchange"]
  issuer                    = "https://stsankravoidcdev.blob.core.windows.net/k3s"
  subject                   = "system:serviceaccount:${each.value.account}"
}
