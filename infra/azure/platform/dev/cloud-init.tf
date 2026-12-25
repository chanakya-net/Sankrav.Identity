locals {
  data_disk_lun = 10

  # Every app identity trusts this exact address, and Azure compares it character by character.
  issuer = "https://${var.oidc_storage_account_name}.blob.core.windows.net/${var.cluster_name}"

  settings = {
    BACKUP_URL  = "https://${var.backup_storage_account_name}.blob.core.windows.net/${var.cluster_name}"
    CLUSTER     = var.cluster_name
    DATA_DISK   = "/dev/disk/azure/data/by-lun/${local.data_disk_lun}"
    FILES_URL   = "https://${var.backup_storage_account_name}.blob.core.windows.net/files"
    IDENTITY_ID = data.azurerm_user_assigned_identity.vm.client_id
    ISSUER      = local.issuer
    PUBLIC_IP   = azurerm_public_ip.platform.ip_address
    STATUS_URL  = "https://${var.backup_storage_account_name}.blob.core.windows.net/status"
    VAULT_URL   = "https://${var.key_vault_name}.vault.azure.net"
  }

  vm_files = {
    "/etc/apt/apt.conf.d/60platform-upgrades"  = file("${path.module}/vm/apt-upgrades.conf")
    "/etc/platform/audit-policy.yaml"          = file("${path.module}/vm/audit-policy.yaml")
    "/etc/platform/github-access.yaml"         = file("${path.module}/vm/github-access.yaml")
    "/etc/platform/github-authentication.yaml" = file("${path.module}/vm/github-authentication.yaml")
    "/etc/platform/pod-firewall.nft"           = file("${path.module}/vm/pod-firewall.nft")
    "/etc/platform/settings.env"               = join("", [for name, value in local.settings : "${name}=${value}\n"])
    "/etc/rancher/k3s/config.yaml" = templatefile("${path.module}/vm/k3s-config.yaml.tftpl", {
      address_ranges = var.address_ranges
      cluster_name   = var.cluster_name
      issuer         = local.issuer
      public_ip      = azurerm_public_ip.platform.ip_address
    })
    "/etc/systemd/system/k3s.service"                 = file("${path.module}/vm/k3s.service")
    "/etc/systemd/system/platform-folders.service"    = file("${path.module}/vm/platform-folders.service")
    "/etc/systemd/system/platform-folders.timer"      = file("${path.module}/vm/platform-folders.timer")
    "/etc/systemd/system/platform-save-files.service" = file("${path.module}/vm/platform-save-files.service")
    "/etc/systemd/system/platform-save-files.timer"   = file("${path.module}/vm/platform-save-files.timer")
    "/etc/systemd/system/platform-save.service"       = file("${path.module}/vm/platform-save.service")
    "/etc/systemd/system/platform-save.timer"         = file("${path.module}/vm/platform-save.timer")
    "/etc/systemd/system/platform-setup.service"      = file("${path.module}/vm/platform-setup.service")
    "/etc/systemd/system/platform-status.service"     = file("${path.module}/vm/platform-status.service")
    "/etc/systemd/system/platform-status.timer"       = file("${path.module}/vm/platform-status.timer")
    "/usr/local/lib/platform/azure.sh"                = file("${path.module}/vm/azure.sh")
    "/usr/local/lib/platform/copy-files.py"           = file("${path.module}/vm/copy-files.py")
    "/usr/local/lib/platform/disk.sh"                 = file("${path.module}/vm/disk.sh")
    "/usr/local/lib/platform/files.sh"                = file("${path.module}/vm/files.sh")
    "/usr/local/lib/platform/product-disks.sh"        = file("${path.module}/vm/product-disks.sh")
    "/usr/local/sbin/platform.sh"                     = file("${path.module}/vm/platform.sh")
  }

  # Azure stores this text readably, so it must never contain a secret.
  cloud_init = "#cloud-config\n${yamlencode({
    write_files = [
      for path, content in local.vm_files :
      { path = path, content = content, permissions = endswith(path, ".sh") ? "0755" : "0644" }
    ]
    runcmd = [
      ["systemctl", "daemon-reload"],
      [
        "systemctl", "enable", "--now",
        "platform-folders.timer", "platform-save.timer", "platform-save-files.timer", "platform-status.timer",
      ],
      ["systemctl", "enable", "--now", "--no-block", "platform-setup.service"],
    ]
  })}"
}