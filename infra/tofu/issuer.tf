locals {
  custom_issuer = var.issuer_uri != ""
  zone          = var.issuer_dns_zone
  subdomain     = local.zone == null ? "" : trimsuffix(local.issuer_host, ".${local.zone.name}")
}

resource "azurerm_dns_cname_record" "issuer" {
  count               = local.custom_issuer ? 1 : 0
  name                = local.subdomain
  zone_name           = try(local.zone.name, "")
  resource_group_name = try(local.zone.resource_group, "")
  ttl                 = 300
  record              = azurerm_container_app.host.ingress[0].fqdn

  lifecycle {
    precondition {
      condition     = local.zone != null && local.subdomain != local.issuer_host && can(regex("^[a-z0-9-]+$", local.subdomain))
      error_message = "Set issuer_dns_zone and use a single issuer subdomain in that zone."
    }
  }
}

resource "azurerm_dns_txt_record" "issuer" {
  count               = local.custom_issuer ? 1 : 0
  name                = "asuid.${local.subdomain}"
  zone_name           = azurerm_dns_cname_record.issuer[0].zone_name
  resource_group_name = azurerm_dns_cname_record.issuer[0].resource_group_name
  ttl                 = 300
  record {
    value = azurerm_container_app.host.custom_domain_verification_id
  }
}

resource "azurerm_container_app_environment_managed_certificate" "issuer" {
  count                        = local.custom_issuer ? 1 : 0
  name                         = "issuer-${var.environment}"
  container_app_environment_id = azurerm_container_app_environment.identity.id
  subject_name                 = local.issuer_host
  domain_control_validation    = "CNAME"
  depends_on                   = [azurerm_container_app_custom_domain.issuer]
}

resource "azurerm_container_app_custom_domain" "issuer" {
  count            = local.custom_issuer ? 1 : 0
  name             = local.issuer_host
  container_app_id = azurerm_container_app.host.id
  depends_on       = [azurerm_dns_txt_record.issuer]

  # AzureRM can register an unbound hostname, but its managed certificate ID is read-only.
  # The explicit ARM update below owns the binding and checks it for drift.
  lifecycle {
    ignore_changes = [certificate_binding_type, container_app_environment_certificate_id]
  }
}

# Identity owns the complete customDomains array on this dedicated app. The generated FQDN is separate.
resource "azapi_update_resource" "issuer_tls" {
  count                   = local.custom_issuer ? 1 : 0
  type                    = "Microsoft.App/containerApps@2025-07-01"
  resource_id             = azurerm_container_app.host.id
  ignore_missing_property = false
  body = {
    properties = {
      configuration = {
        ingress = {
          customDomains = [{
            name          = azurerm_container_app_custom_domain.issuer[0].name
            bindingType   = "SniEnabled"
            certificateId = azurerm_container_app_environment_managed_certificate.issuer[0].id
          }]
        }
      }
    }
  }
}
