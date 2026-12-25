variable "subscription_id" {
  description = "Azure subscription that hosts Identity Dev."
  type        = string
}

variable "resource_group_name" {
  description = "Resource group that holds every Identity Dev resource."
  type        = string
  default     = "Sankrav-dev-Identity"
}

variable "location" {
  description = "Region of the resource group, state storage and GitHub identities."
  type        = string
  default     = "centralindia"
}

variable "state_storage_account_name" {
  description = "Globally unique storage account for OpenTofu state."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9]{3,24}$", var.state_storage_account_name))
    error_message = "Use 3 to 24 lowercase letters or digits."
  }
}

variable "audit_storage_account_name" {
  description = "Globally unique storage account for the Key Vault access log. envs/dev uses the same name."
  type        = string
  default     = "stsankravidauditdev"

  validation {
    condition     = can(regex("^[a-z0-9]{3,24}$", var.audit_storage_account_name))
    error_message = "Use 3 to 24 lowercase letters or digits."
  }
}

variable "key_vault_name" {
  description = "Existing vault with Identity's keys and secrets. envs/dev uses the same name."
  type        = string
  default     = "kv-sankrav-id-dev"
}

variable "owner_object_id" {
  description = "Microsoft Entra object ID of the person who applies this root and keeps its state. Supplied outside Git."
  type        = string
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
