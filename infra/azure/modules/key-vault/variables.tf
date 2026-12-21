variable "name" {
  description = "Globally unique vault name."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,22}[a-z0-9]$", var.name))
    error_message = "Use 3 to 24 lowercase letters, digits or hyphens, starting with a letter."
  }
}

variable "resource_group_name" {
  description = "Resource group that holds the vault."
  type        = string
}

variable "location" {
  description = "Azure region of the vault."
  type        = string
}

variable "tenant_id" {
  description = "Microsoft Entra tenant of the identities that use the vault."
  type        = string
}

variable "access" {
  description = "Secrets each app may read and keys it may sign with, by exact name."
  type = map(object({
    principal_id = string
    secrets      = set(string)
    keys         = set(string)
  }))
}
