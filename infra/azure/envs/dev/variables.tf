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

variable "container_apps_outbound_ips" {
  description = "Outbound IPv4 addresses that Azure reports for the jobs and apps. They can always reach PostgreSQL."
  type        = set(string)
  default     = []
}

variable "allow_all_azure_to_database" {
  description = "Temporary: lets every Azure address reach PostgreSQL until container_apps_outbound_ips is complete. Then set it to false."
  type        = bool
  default     = false
}

variable "initial_images" {
  description = "Images used only when an app or job does not exist yet. Leave an image null to skip creating it."
  type = object({
    admin      = optional(string)
    host       = optional(string)
    publisher  = optional(string)
    worker     = optional(string)
    migrations = optional(string)
  })
  default = {}

  validation {
    condition = alltrue([
      for image in values(var.initial_images) :
      image == null ? true : can(regex("^ghcr\\.io/chanakya-net/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$", image))
    ])
    error_message = "Use a ghcr.io/chanakya-net image pinned by its sha256 digest."
  }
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

variable "admin_database_ready" {
  description = "Lets the migration job create Admin's tables. Turn on after its two PostgreSQL roles exist."
  type        = bool
  default     = false
}

variable "publisher_enabled" {
  description = "Creates Publisher's Azure identity and the two product vaults, and lets Host and Worker read their vault."
  type        = bool
  default     = false
}

variable "publisher_database_ready" {
  description = "Lets the migration job give Publisher its database access. Turn on after its PostgreSQL role exists."
  type        = bool
  default     = false

  validation {
    condition     = !var.publisher_database_ready || (var.publisher_enabled && var.admin_database_ready)
    error_message = "Set publisher_enabled and admin_database_ready first."
  }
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

variable "product_zone" {
  description = "Domain under which every connected product must have its addresses."
  type        = string
  default     = "sankrav.com"
}

variable "rehearsal_certificate" {
  description = "SHA-256 fingerprint of the test service's certificate. Without it, no product can pass its final checks."
  type        = string
  default     = null

  validation {
    condition     = var.rehearsal_certificate == null ? true : can(regex("^[0-9A-F]{64}$", var.rehearsal_certificate))
    error_message = "Use the 64 hexadecimal digits in upper case, without colons."
  }
}

variable "trusted_proxy_cidrs" {
  description = "Azure proxy ranges in front of Host, Admin and Publisher. Confirm them on the live environment."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for cidr in var.trusted_proxy_cidrs : can(cidrnetmask(cidr)) && !endswith(cidr, "/0")])
    error_message = "Use IPv4 CIDR ranges. Trusting every address would let visitors fake their own."
  }
}

variable "blocked_password_file" {
  description = "Path of the blocked-password list inside the Host image."
  type        = string
  default     = "/app/blocked-passwords.sha256"

  validation {
    condition     = startswith(var.blocked_password_file, "/")
    error_message = "Use an absolute path."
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

variable "otlp_endpoint" {
  description = "Base address of the provider that receives logs, traces and metrics over OTLP/HTTP. New Relic's EU region by default."
  type        = string
  default     = "https://otlp.eu01.nr-data.net:4318"

  validation {
    condition     = can(regex("^https://[^\\s?#]*[^\\s?#/]$", var.otlp_endpoint)) && !strcontains(var.otlp_endpoint, "/v1/")
    error_message = "Use an https address without a trailing slash or a /v1/ path. The apps add the path for each signal."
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

variable "custom_host_name" {
  description = "Own hostname for Host, such as identity.example.com. Its DNS records must exist first."
  type        = string
  default     = null

  validation {
    condition     = var.custom_host_name == null ? true : can(regex("^([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.){2,}[a-z]{2,}$", var.custom_host_name))
    error_message = "Use a lowercase subdomain without https:// or a path."
  }
}

variable "custom_host_name_active" {
  description = "Makes custom_host_name the sign-in address and token issuer. Turn on only after its certificate is attached."
  type        = bool
  default     = false

  validation {
    condition     = !var.custom_host_name_active || var.custom_host_name != null
    error_message = "Set custom_host_name first."
  }
}
