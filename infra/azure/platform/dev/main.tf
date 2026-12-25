data "azurerm_resource_group" "platform" {
  name = var.resource_group_name
}

data "azurerm_user_assigned_identity" "vm" {
  name                = "id-platform-vm-dev"
  resource_group_name = data.azurerm_resource_group.platform.name
}

# Any change to the files in vm/ replaces the VM. The cluster itself lives on the data disk and continues on the new one.
resource "azurerm_linux_virtual_machine" "platform" {
  name                = "vm-sankrav-platform-dev"
  resource_group_name = data.azurerm_resource_group.platform.name
  location            = var.location
  zone                = var.zone
  size                = "Standard_D4as_v6"
  # This size offers no other disk connection.
  disk_controller_type  = "NVMe"
  secure_boot_enabled   = true
  vtpm_enabled          = true
  network_interface_ids = [azurerm_network_interface.platform.id]
  custom_data           = base64encode(local.cloud_init)

  # Azure requires a login. Nothing can reach SSH, so the matching private key is never needed.
  admin_username                  = "azureadmin"
  disable_password_authentication = true

  admin_ssh_key {
    username   = "azureadmin"
    public_key = var.admin_ssh_public_key
  }

  identity {
    type         = "UserAssigned"
    identity_ids = [data.azurerm_user_assigned_identity.vm.id]
  }

  os_disk {
    name                 = "disk-sankrav-platform-os-dev"
    caching              = "ReadWrite"
    storage_account_type = "Premium_LRS"
    disk_size_gb         = 64
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }

  # Start-up messages in the Azure portal, for a VM that does not come up.
  boot_diagnostics {}
}

resource "azurerm_managed_disk" "data" {
  name                 = "disk-sankrav-platform-data-dev"
  resource_group_name  = data.azurerm_resource_group.platform.name
  location             = var.location
  zone                 = var.zone
  storage_account_type = "PremiumV2_LRS"
  create_option        = "Empty"
  disk_size_gb         = 32
  disk_iops_read_write = 3000
  disk_mbps_read_write = 125

  lifecycle {
    prevent_destroy = true
  }
}

resource "azurerm_virtual_machine_data_disk_attachment" "data" {
  managed_disk_id    = azurerm_managed_disk.data.id
  virtual_machine_id = azurerm_linux_virtual_machine.platform.id
  lun                = local.data_disk_lun
  caching            = "None"
}

resource "azurerm_management_lock" "keep" {
  for_each = {
    data-disk = azurerm_managed_disk.data.id
    public-ip = azurerm_public_ip.platform.id
  }

  name       = "keep-${each.key}"
  scope      = each.value
  lock_level = "CanNotDelete"
}
