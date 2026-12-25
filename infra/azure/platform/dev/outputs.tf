output "public_ip" {
  description = "Fixed address of the VM, for web traffic and the cluster API on port 6443."
  value       = azurerm_public_ip.platform.ip_address
}

output "acme_name_servers" {
  description = "NS records to add for acme.sankrav.com at the DNS provider."
  value       = azurerm_dns_zone.acme.name_servers
}

output "issuer" {
  description = "Issuer for the trust rules of app identities. No slash at the end."
  value       = local.issuer
}
