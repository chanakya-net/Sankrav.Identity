resource "azurerm_container_app_custom_domain" "host" {
  count = var.custom_host_name != null && local.images.host != null ? 1 : 0

  name             = var.custom_host_name
  container_app_id = azurerm_container_app.host[0].id

  lifecycle {
    # The certificate is attached by hand after Azure issues it. See the README.
    ignore_changes = [certificate_binding_type, container_app_environment_certificate_id]
  }
}

# Free, and renewed by Azure for as long as the CNAME record points at Host.
resource "azurerm_container_app_environment_managed_certificate" "host" {
  count = length(azurerm_container_app_custom_domain.host)

  name                         = "cert-id-host-dev"
  container_app_environment_id = azurerm_container_app_environment.identity.id
  subject_name                 = var.custom_host_name
  domain_control_validation    = "CNAME"

  depends_on = [azurerm_container_app_custom_domain.host]
}
