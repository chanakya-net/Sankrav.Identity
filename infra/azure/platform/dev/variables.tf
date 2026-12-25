variable "subscription_id" {
  description = "Azure subscription that hosts the platform."
  type        = string
}

variable "resource_group_name" {
  description = "Resource group created by the bootstrap root."
  type        = string
  default     = "Sankrav-dev-Platform"
}

variable "location" {
  description = "Region of every platform resource."
  type        = string
  default     = "centralindia"
}

variable "zone" {
  description = "Availability zone of the VM and its data disk. The disk cannot move to another zone."
  type        = string
  default     = "1"
}

variable "address_ranges" {
  description = "Private addresses of the Azure network, the pods and the cluster services."
  type        = object({ network = string, pods = string, services = string })
  default     = { network = "10.40.0.0/24", pods = "10.42.0.0/16", services = "10.43.0.0/16" }

  validation {
    # Two ranges overlap when both start the same at the length of the shorter prefix.
    condition = alltrue([
      for pair in [["network", "pods"], ["network", "services"], ["pods", "services"]] :
      length(distinct([
        for name in pair : cidrhost(format("%s/%d", split("/", var.address_ranges[name])[0], min([
          for other in pair : tonumber(split("/", var.address_ranges[other])[1])
        ]...)), 0)
      ])) == 2
    ])
    error_message = "The three ranges must not overlap."
  }
}

variable "backup_storage_account_name" {
  description = "Storage account from the bootstrap root that keeps cluster backups."
  type        = string
  default     = "stsankravplatformbak"
}

variable "oidc_storage_account_name" {
  description = "Storage account from the bootstrap root that serves the cluster's public sign-in document. Permanent."
  type        = string
  default     = "stsankravoidcdev"
}

variable "cluster_name" {
  description = "Name in the cluster's folder, secrets, backups and sign-in address, also in platform/bootstrap. Changed only after a leak."
  type        = string
  default     = "k3s"

  validation {
    condition     = can(regex("^k3s(-[0-9]+)?$", var.cluster_name))
    error_message = "Use k3s-2, k3s-3 and so on, never an earlier name."
  }
}

variable "key_vault_name" {
  description = "Vault from the bootstrap root that keeps the cluster's own credentials."
  type        = string
  default     = "kv-sankrav-platform-dev"
}

variable "admin_ssh_public_key" {
  description = "Public half of an SSH key. Azure requires one, but the VM accepts no SSH connections. Supplied outside Git."
  type        = string

  validation {
    condition     = can(regex("^ssh-(ed25519|rsa) [A-Za-z0-9+/=]+", var.admin_ssh_public_key))
    error_message = "Use the text of the .pub file, never the private key."
  }
}

variable "alert_email" {
  description = "Address that receives alerts. Supplied outside Git."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "Use a valid email address."
  }
}
