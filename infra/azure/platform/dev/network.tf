resource "azurerm_virtual_network" "platform" {
  name                = "vnet-sankrav-platform-dev"
  resource_group_name = data.azurerm_resource_group.platform.name
  location            = var.location
  address_space       = [var.address_ranges.network]
}

resource "azurerm_subnet" "platform" {
  name                            = "snet-platform"
  resource_group_name             = data.azurerm_resource_group.platform.name
  virtual_network_name            = azurerm_virtual_network.platform.name
  address_prefixes                = [var.address_ranges.network]
  default_outbound_access_enabled = false
}

resource "azurerm_network_security_group" "platform" {
  name                = "nsg-sankrav-platform-dev"
  resource_group_name = data.azurerm_resource_group.platform.name
  location            = var.location

  # During the pilot keep 6443 until all seven peers pass. Azure refuses every other port from the internet. SSH stays closed on purpose.
  security_rule {
    name                       = "web-and-cluster-api"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = "Internet"
    source_port_range          = "*"
    destination_address_prefix = "*"
    destination_port_ranges    = ["80", "443", "6443"]
  }

  security_rule {
    name                       = "wireguard"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Udp"
    source_address_prefix      = "Internet"
    source_port_range          = "*"
    destination_address_prefix = "*"
    destination_port_ranges    = ["51820"]
  }
}

resource "azurerm_subnet_network_security_group_association" "platform" {
  subnet_id                 = azurerm_subnet.platform.id
  network_security_group_id = azurerm_network_security_group.platform.id
}

resource "azurerm_public_ip" "platform" {
  name                = "pip-sankrav-platform-dev"
  resource_group_name = data.azurerm_resource_group.platform.name
  location            = var.location
  sku                 = "Standard"
  allocation_method   = "Static"
  zones               = ["1", "2", "3"]

  lifecycle {
    prevent_destroy = true
  }
}

resource "azurerm_network_interface" "platform" {
  name                           = "nic-sankrav-platform-dev"
  resource_group_name            = data.azurerm_resource_group.platform.name
  location                       = var.location
  accelerated_networking_enabled = true

  ip_configuration {
    name                          = "main"
    subnet_id                     = azurerm_subnet.platform.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.platform.id
  }

  # The VM must not start before the firewall rules apply.
  depends_on = [azurerm_subnet_network_security_group_association.platform]
}

# Holds only certificate checks. No deletion lock, because it would also stop cert-manager from removing finished checks.
resource "azurerm_dns_zone" "acme" {
  name                = "acme.sankrav.com"
  resource_group_name = data.azurerm_resource_group.platform.name

  lifecycle {
    prevent_destroy = true
  }
}
