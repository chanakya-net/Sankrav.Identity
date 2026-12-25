variable "subscription_id" {
  description = "Azure subscription that hosts Identity Dev."
  type        = string
}

variable "resource_group_name" {
  description = "Resource group created by the bootstrap root."
  type        = string
  default     = "Sankrav-dev-Identity"
}

variable "location" {
  description = "Region of everything except PostgreSQL."
  type        = string
  default     = "centralindia"
}

variable "postgres_location" {
  description = "Region of PostgreSQL (India South Central is Hyderabad)."
  type        = string
  default     = "indiasouthcentral"
}

variable "postgres_server_name" {
  description = "Globally unique PostgreSQL server name."
  type        = string
  default     = "psql-sankrav-identity-dev"
}

variable "key_vault_name" {
  description = "Globally unique Key Vault name."
  type        = string
  default     = "kv-sankrav-id-dev"
}

variable "database_administrator" {
  description = "Microsoft Entra user who administers PostgreSQL. Supplied outside Git."
  type        = object({ object_id = string, principal_name = string })
}

variable "cluster_ip_address" {
  description = "Public address of the VM that runs the k3s cluster. Only it may connect to PostgreSQL."
  type        = string
  default     = "20.207.103.206"
}

variable "key_ids" {
  description = "Names of the active keys. These are names, not key values."
  type        = object({ signing = string, encryption = string, data_protection = string })
  default = {
    signing         = "kid-dev-2026-12"
    encryption      = "enc-dev-2026-12"
    data_protection = "dp-dev-2026-12"
  }
}

variable "additional_signing_key_ids" {
  description = "Next or previous signing keys that Host also needs while a rotation is in progress."
  type        = set(string)
  default     = []
}

variable "event_key_ids" {
  description = "Event signing keys Worker may use. The database records which one is active."
  type        = set(string)
  default     = ["ekid-dev-2026-12"]
}

variable "admin_login_key_id" {
  description = "Key that encrypts the keys behind Admin's sign-in."
  type        = string
  default     = "admin-login-2026-12"
}

variable "product_key_vault_names" {
  description = "Globally unique names of the vaults for product secrets: one read by Host, one read by Worker."
  type        = object({ host = string, worker = string })
  default     = { host = "kv-sankrav-id-host-dev", worker = "kv-sankrav-id-worker-dev" }

  validation {
    condition = var.product_key_vault_names.host != var.product_key_vault_names.worker && alltrue([
      for name in values(var.product_key_vault_names) : can(regex("^[a-z][a-z0-9-]{1,22}[a-z0-9]$", name))
    ])
    error_message = "Use two different names of 3 to 24 lowercase letters, digits or hyphens, starting with a letter."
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

variable "audit_storage_account_name" {
  description = "Storage account from the bootstrap root that keeps the Key Vault access log."
  type        = string
  default     = "stsankravidauditdev"
}

variable "monthly_budget" {
  description = "Monthly budget for the resource group, in the subscription's billing currency."
  type        = number

  validation {
    condition     = var.monthly_budget > 0
    error_message = "Use an amount above zero."
  }
}

variable "budget_start_date" {
  description = "First day of the month in which the budget is created."
  type        = string
  default     = "2026-12-01T00:00:00Z"

  validation {
    condition     = can(regex("^[0-9]{4}-[0-9]{2}-01T00:00:00Z$", var.budget_start_date))
    error_message = "Use the first day of a month, such as 2026-12-01T00:00:00Z."
  }
}
