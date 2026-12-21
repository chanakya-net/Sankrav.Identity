variable "environment" {
  type        = string
  description = "Isolated environment name (e.g. test)."
  default     = "test"
  validation {
    condition     = can(regex("^[a-z][a-z0-9]{0,9}$", var.environment))
    error_message = "Use a lowercase alphanumeric suffix of 1-10 characters, starting with a letter."
  }
}

variable "location" {
  type        = string
  description = "Azure region."
  default     = "centralindia"
  validation {
    condition     = can(regex("^[a-z0-9]+$", var.location))
    error_message = "Use an Azure location code such as centralindia for the regional Storage service tag."
  }
}

variable "tenant_id" {
  type        = string
  description = "Azure Entra tenant ID owning the Key Vault."
}

variable "issuer_uri" {
  type        = string
  description = "Pinned HTTPS issuer URI for this environment."
  default     = ""
  validation {
    condition     = var.issuer_uri == "" || can(regex("^https://[a-z0-9.-]+$", var.issuer_uri))
    error_message = "Use the generated HTTPS origin or an approved HTTPS hostname in the configured Azure DNS zone."
  }
}

variable "allowed_hosts" {
  type        = string
  description = "Additional semicolon-delimited Host names, alongside the issuer and generated origin."
  default     = ""
}

variable "expected_migration_id" {
  type        = string
  description = "Minimum EF Core migration ID required for Host and Worker readiness."
}

variable "host_image" {
  type        = string
  description = "Digest-pinned container image for Sankrav.Identity.Host."
}

variable "worker_image" {
  type        = string
  description = "Digest-pinned container image for Sankrav.Identity.Worker."
}

variable "migrations_image" {
  type        = string
  description = "Digest-pinned container image for Sankrav.Identity.Migrations."
}

variable "active_signing_key_id" {
  type        = string
  description = "Active RS256 signing key ID in Key Vault."
}

variable "active_encryption_key_id" {
  type        = string
  description = "Active AES-256 encryption key ID in Key Vault."
}

variable "active_dp_key_id" {
  type        = string
  description = "Active Data Protection master key ID in Key Vault."
}

variable "active_event_signing_key_id" {
  type        = string
  description = "Active RS256 event & back-channel logout signing key ID in Key Vault (worker-scoped)."
  default     = "ekid-prod-2026-01"
}

variable "event_delivery_products" {
  type        = list(string)
  description = "Base products receiving lifecycle events and calling Status/Signals APIs. Messaging products are included per environment."
  default     = ["retail", "garage"]
}

variable "host_extra_secret_names" {
  type        = list(string)
  description = "Additional Key Vault secret names the Host UAMI may read (e.g. validation keys or service credentials)."
  default     = []
}

variable "worker_extra_secret_names" {
  type        = list(string)
  description = "Additional Key Vault secret names the Worker UAMI may read (e.g. SMTP/SMS provider credentials)."
  default     = []
}

variable "approved_egress_cidrs" {
  type        = list(string)
  description = "Worker-only external CIDR ranges for email/SMS provider HTTPS egress (empty by default)."
  default     = []
}

variable "product_egress_cidrs" {
  type        = list(string)
  description = "Deployment-approved Worker-only receiver HTTPS CIDRs, including Garage and Messaging receiver networks (empty until approved)."
  default     = []
}

variable "bootstrap_operator_ip_cidrs" {
  type        = list(string)
  description = "Optional temporary operator IP CIDRs allowed during initial Key Vault secret population (empty in steady state)."
  default     = []
}

variable "otlp_endpoint" {
  type        = string
  description = "Optional OTLP/HTTP or OTLP/gRPC collector endpoint reachable inside the VNet."
  default     = ""
}

variable "postgres_admin_login" {
  type        = string
  description = "Bootstrap admin username for PostgreSQL Flexible Server."
  default     = "sankrav_pg_admin"
}

variable "postgres_admin_password" {
  type        = string
  sensitive   = true
  description = "Bootstrap admin password supplied via CI/operator secret, never committed."
}

variable "tags" {
  type = map(string)
  default = {
    service = "sankrav-identity"
    managed = "opentofu"
  }
}

variable "runtime_cpu" {
  type        = object({ host = number, worker = number })
  description = "Consumption uses 2 GiB per vCPU. Set dedicated_memory_gib to select Dedicated E4 with up to 3.5 vCPUs."
  default     = { host = 0.25, worker = 0.25 }

  validation {
    condition     = alltrue([for cpu in values(var.runtime_cpu) : cpu >= 0.25 && cpu <= 4 && floor(cpu * 4) == cpu * 4])
    error_message = "Use quarter-core steps from 0.25 through 4 vCPUs on Consumption or 3.5 on Dedicated E4 with dedicated_memory_gib."
  }
}

variable "acr_resource_id" {
  type        = string
  description = "Resource ID of the existing regional Azure Container Registry with registry-wide RBAC."
}

variable "acr_login_server" {
  type        = string
  description = "Login server of the same regional ACR, without a URL scheme."
}

variable "breach_file" {
  type        = string
  description = "Readable path inside the deployment image containing the approved password blocklist."
  validation {
    condition     = startswith(var.breach_file, "/")
    error_message = "Set an absolute path for the production dataset."
  }
}

variable "runtime_limits" {
  description = "Per-service managed heap percentage, GC mode, connection pools and scale bounds."
  type = object({
    host = object({
      heap_percent = optional(number, 65)
      server_gc    = optional(bool)
      db_pool      = optional(number, 20)
      context_pool = optional(number, 8)
      min_replicas = optional(number, 1)
      max_replicas = optional(number, 4)
    })
    worker = object({
      heap_percent = optional(number, 65)
      server_gc    = optional(bool)
      db_pool      = optional(number, 4)
      context_pool = optional(number, 4)
      min_replicas = optional(number, 1)
      max_replicas = optional(number, 2)
    })
  })
  default = { host = {}, worker = {} }
  validation {
    condition = alltrue([for r in values(var.runtime_limits) :
      r.heap_percent < 100 && r.max_replicas >= r.min_replicas &&
      alltrue([for n in [r.heap_percent, r.db_pool, r.context_pool, r.min_replicas, r.max_replicas] : n > 0 && n == floor(n)])
    ])
    error_message = "Use positive whole numbers, a heap percentage below 100 and ordered replica bounds."
  }
}

variable "dedicated_memory_gib" {
  description = "Set a service's RAM in GiB to opt into its E4 dedicated profile (at most 3.5 vCPUs per replica). Leave null for Consumption."
  type        = object({ host = optional(number), worker = optional(number) })
  default     = {}
  validation {
    condition = alltrue([for n in values(var.dedicated_memory_gib) :
      n == null ? true : n >= 0.5 && n <= 30 && floor(n * 2) == n * 2
    ])
    error_message = "Choose 0.5 to 30 GiB in half-GiB increments within the dedicated node's usable capacity."
  }
}

variable "postgres_sku" {
  type    = string
  default = "B_Standard_B1ms"
}

variable "issuer_dns_zone" {
  description = "Existing public Azure DNS zone for a custom issuer subdomain."
  type        = object({ name = string, resource_group = string })
  default     = null
}

variable "enable_signing_key_log_alert" {
  type        = bool
  description = "Required explicit choice: set false only on the initial fresh-workspace apply before ContainerAppConsoleLogs_CL exists, then set true in steady state."
}

variable "operational_observer_name" {
  type        = string
  default     = null
  description = "Name of the independent one-minute monitoring Container App in this environment. Configure after its log stream is live."
  validation {
    condition     = var.operational_observer_name == null || can(regex("^[a-z][a-z0-9-]{0,30}[a-z0-9]$", var.operational_observer_name))
    error_message = "Use the exact lowercase Container App name."
  }
}
