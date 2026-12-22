variable "server_name" {
  description = "Globally unique PostgreSQL server name."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.server_name))
    error_message = "Use 3 to 63 lowercase letters, digits or hyphens, without a leading or trailing hyphen."
  }
}

variable "database_name" {
  description = "Application database name."
  type        = string
}

variable "resource_group_name" {
  description = "Resource group that holds the server."
  type        = string
}

variable "location" {
  description = "Azure region of the server."
  type        = string
}

variable "tenant_id" {
  description = "Microsoft Entra tenant used for every database login."
  type        = string
}

variable "administrator" {
  description = "Microsoft Entra user who administers the server."
  type        = object({ object_id = string, principal_name = string })
}

variable "sku" {
  description = "Server size."
  type        = string
  default     = "B_Standard_B1ms"
}

variable "allowed_ip_addresses" {
  description = "Exact IPv4 addresses allowed to connect. Empty means nobody can connect."
  type        = set(string)
  default     = []

  validation {
    condition = alltrue([
      for ip in var.allowed_ip_addresses :
      try(cidrhost("${ip}/32", 0) == ip, false) && !contains(["0.0.0.0", "255.255.255.255"], ip) && !strcontains(ip, ":")
    ])
    error_message = "List exact IPv4 addresses. Ranges and the open 0.0.0.0 rule are not allowed."
  }
}

variable "allow_all_azure" {
  description = "Also accept connections from every Azure address, including other customers'. They still need an approved Entra login."
  type        = bool
  default     = false
}
