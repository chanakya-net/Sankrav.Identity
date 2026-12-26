# Runs offline: the mocked provider never contacts Azure.
mock_provider "azurerm" {
  mock_data "azurerm_resource_group" {
    defaults = { id = "/subscriptions/test/resourceGroups/test" }
  }

  mock_data "azurerm_user_assigned_identity" {
    defaults = {
      id        = "/subscriptions/test/resourceGroups/test/providers/Microsoft.ManagedIdentity/userAssignedIdentities/vm"
      client_id = "44444444-4444-4444-4444-444444444444"
    }
  }

  mock_resource "azurerm_public_ip" {
    defaults = {
      id         = "/subscriptions/test/resourceGroups/test/providers/Microsoft.Network/publicIPAddresses/test"
      ip_address = "203.0.113.10"
    }
  }

  mock_resource "azurerm_subnet" {
    defaults = {
      id = "/subscriptions/test/resourceGroups/test/providers/Microsoft.Network/virtualNetworks/test/subnets/test"
    }
  }

  mock_resource "azurerm_network_security_group" {
    defaults = {
      id = "/subscriptions/test/resourceGroups/test/providers/Microsoft.Network/networkSecurityGroups/test"
    }
  }

  mock_resource "azurerm_network_interface" {
    defaults = {
      id = "/subscriptions/test/resourceGroups/test/providers/Microsoft.Network/networkInterfaces/test"
    }
  }

  mock_resource "azurerm_managed_disk" {
    defaults = {
      id = "/subscriptions/test/resourceGroups/test/providers/Microsoft.Compute/disks/test"
    }
  }

  mock_resource "azurerm_linux_virtual_machine" {
    defaults = {
      id = "/subscriptions/test/resourceGroups/test/providers/Microsoft.Compute/virtualMachines/test"
    }
  }

  mock_resource "azurerm_monitor_action_group" {
    defaults = {
      id = "/subscriptions/test/resourceGroups/test/providers/Microsoft.Insights/actionGroups/test"
    }
  }
}

variables {
  subscription_id      = "00000000-0000-0000-0000-000000000000"
  alert_email          = "alerts@example.com"
  admin_ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPQ3JD9oiXTT93H8NfZ+QVLu6Z8wijfujkairVWTg97O"
}

run "only_web_and_wireguard_are_public" {
  command = plan

  assert {
    condition = length(azurerm_network_security_group.platform.security_rule) == 2 && alltrue([
      for rule in azurerm_network_security_group.platform.security_rule :
      rule.direction == "Inbound" && rule.access == "Allow" && rule.source_address_prefix == "Internet" &&
      rule.source_port_range == "*" && rule.destination_address_prefix == "*" && (
        (rule.name == "web-and-cluster-api" && rule.protocol == "Tcp" && rule.priority == 100 &&
        rule.destination_port_ranges == toset(["80", "443"])) ||
        (rule.name == "wireguard" && rule.protocol == "Udp" && rule.priority == 110 &&
        rule.destination_port_ranges == toset(["51820"]))
      )
    ])
    error_message = "Only TCP 80 and 443 and UDP 51820 may be public. Keep SSH and the Kubernetes API private."
  }
}

run "cluster_sign_in_is_safe" {
  command = plan

  assert {
    condition     = output.issuer == "https://stsankravoidcdev.blob.core.windows.net/k3s"
    error_message = "The issuer is permanent. Changing it breaks every app's sign-in to Azure."
  }

  assert {
    condition     = yamldecode(local.vm_files["/etc/platform/github-authentication.yaml"]).anonymous.enabled == false
    error_message = "The public cluster API must refuse anonymous requests."
  }

  assert {
    condition = [for subject in yamldecode(local.vm_files["/etc/platform/github-access.yaml"]).subjects : subject.name] == [
      "github:1502371390:dev-platform"
    ]
    error_message = "Only the approved platform workflow may administer the cluster."
  }
}

run "after_a_leak_nothing_keeps_its_old_name" {
  command = plan

  variables {
    cluster_name = "k3s-2"
  }

  assert {
    condition = (
      endswith(output.issuer, "/k3s-2")
      && endswith(local.settings.BACKUP_URL, "/k3s-2")
      && local.settings.CLUSTER == "k3s-2"
      && yamldecode(local.vm_files["/etc/rancher/k3s/config.yaml"])["token-file"] == "/data/k3s-2/token"
    )
    error_message = "A new cluster name must change every address, secret and folder that the VM uses."
  }
}

run "vm_files_use_the_documented_names" {
  command = plan

  assert {
    condition = alltrue([
      for part in ["azure", "disk", "files", "product-disks"] :
      strcontains(local.vm_files["/usr/local/sbin/platform.sh"], "source /usr/local/lib/platform/${part}.sh")
      && contains(keys(local.vm_files), "/usr/local/lib/platform/${part}.sh")
    ])
    error_message = "platform.sh must load its parts from where cloud-init writes them."
  }

  assert {
    condition     = length(local.cloud_init) <= 65535
    error_message = "Azure refuses a VM whose start file is larger than 65,535 bytes."
  }
}

run "overlapping_addresses_are_refused" {
  command = plan

  variables {
    address_ranges = { network = "10.42.8.0/24", pods = "10.42.0.0/16", services = "10.43.0.0/16" }
  }

  expect_failures = [var.address_ranges]
}
