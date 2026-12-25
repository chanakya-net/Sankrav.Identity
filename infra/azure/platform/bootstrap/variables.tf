variable "subscription_id" {
  description = "Azure subscription that hosts the platform."
  type        = string
}

variable "resource_group_name" {
  description = "Resource group that holds every platform resource."
  type        = string
  default     = "Sankrav-dev-Platform"
}

variable "location" {
  description = "Region of the resource group and everything in this root."
  type        = string
  default     = "centralindia"
}

variable "state_storage_account_name" {
  description = "Globally unique storage account for OpenTofu state."
  type        = string
  default     = "stsankravplatformtf"

  validation {
    condition     = can(regex("^[a-z0-9]{3,24}$", var.state_storage_account_name))
    error_message = "Use 3 to 24 lowercase letters or digits."
  }
}

variable "backup_storage_account_name" {
  description = "Globally unique storage account for cluster backups. platform/dev uses the same name."
  type        = string
  default     = "stsankravplatformbak"

  validation {
    condition     = can(regex("^[a-z0-9]{3,24}$", var.backup_storage_account_name))
    error_message = "Use 3 to 24 lowercase letters or digits."
  }
}

variable "oidc_storage_account_name" {
  description = "Globally unique storage account for the cluster's public sign-in document. platform/dev uses the same name. Permanent."
  type        = string
  default     = "stsankravoidcdev"

  validation {
    condition     = can(regex("^[a-z0-9]{3,24}$", var.oidc_storage_account_name))
    error_message = "Use 3 to 24 lowercase letters or digits."
  }
}

variable "cluster_name" {
  description = "Name in the cluster's folder, secrets, backups and sign-in address, also in platform/dev. Changed only after a leak."
  type        = string
  default     = "k3s"

  validation {
    condition     = can(regex("^k3s(-[0-9]+)?$", var.cluster_name))
    error_message = "Use k3s-2, k3s-3 and so on, never an earlier name."
  }
}

variable "key_vault_name" {
  description = "Globally unique vault for the cluster's own credentials. platform/dev uses the same name."
  type        = string
  default     = "kv-sankrav-platform-dev"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,22}[a-z0-9]$", var.key_vault_name))
    error_message = "Use 3 to 24 lowercase letters, digits or hyphens, starting with a letter."
  }
}

variable "owner_object_id" {
  description = "Microsoft Entra object ID of the person who applies this root and keeps its state. Supplied outside Git."
  type        = string
}

variable "alert_email" {
  description = "Address that receives budget alerts. Supplied outside Git."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "Use a valid email address."
  }
}

variable "budget_start_date" {
  description = "First day of the month in which the budgets are created."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{4}-[0-9]{2}-01T00:00:00Z$", var.budget_start_date))
    error_message = "Use the first day of a month, such as 2026-12-01T00:00:00Z."
  }
}

variable "github_subject_prefix" {
  description = "Immutable GitHub OIDC subject prefix, so a renamed or recreated repository is not trusted."
  type        = string
  default     = "repo:chanakya-net@43135504/Sankrav.Identity@1502371390"

  validation {
    condition     = can(regex("^repo:[A-Za-z0-9-]+@[0-9]+/[A-Za-z0-9._-]+@[0-9]+$", var.github_subject_prefix))
    error_message = "Use repo:OWNER@OWNER_ID/REPOSITORY@REPOSITORY_ID."
  }
}
