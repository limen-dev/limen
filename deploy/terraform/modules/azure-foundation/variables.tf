variable "resource_group_name" {
  description = "Existing resource group to create everything in."
  type        = string
}

variable "location" {
  description = "Azure region, e.g. \"westeurope\"."
  type        = string
}

variable "name" {
  description = "Prefix for every resource, e.g. \"limen-prod\". With the suffix it must be unique across Azure (vault and storage account names). At most 16 characters."
  type        = string

  validation {
    condition     = can(regex("^[a-z]([a-z0-9-]{0,14}[a-z0-9])?$", var.name))
    error_message = "name must be 1 to 16 characters of a-z, 0-9 and -, starting with a letter and not ending with -."
  }
}

variable "name_prefix" {
  description = "Prefix of the display names proxies and workers ask for (LIMEN_NAME), approved by every static join token as \"<prefix>-*\". Defaults to name."
  type        = string
  default     = null
}

variable "database_subnet_id" {
  description = "Subnet delegated to Microsoft.DBforPostgreSQL/flexibleServers."
  type        = string
}

variable "database_private_dns_zone_id" {
  description = "Private DNS zone for the database, ending in .postgres.database.azure.com and linked to the network."
  type        = string
}

variable "database" {
  description = "Azure Database for PostgreSQL flexible server settings. A zone-redundant standby is on by default."
  type = object({
    version               = optional(string, "17")
    sku_name              = optional(string, "GP_Standard_D2ds_v5")
    storage_mb            = optional(number, 65536)
    highly_available      = optional(bool, true)
    zone                  = optional(string, "1")
    backup_retention_days = optional(number, 14)
  })
  default = {}
}

variable "ca_key_hsm" {
  description = "Keep the CA keys in an HSM (a Premium vault). It can't be changed later: that would be a new CA."
  type        = bool
  default     = true
}

variable "audit" {
  description = "Audit storage. Objects can't be changed or deleted for object_lock_days, and are deleted after retention_days (0 keeps them). lock_retention makes the first permanent: it can never be shortened or turned off again."
  type = object({
    storage_account_name = optional(string)
    retention_days       = optional(number, 400)
    object_lock_days     = optional(number, 30)
    lock_retention       = optional(bool, false)
  })
  default = {}

  validation {
    condition     = var.audit.object_lock_days >= 1 && (var.audit.retention_days == 0 || var.audit.retention_days >= var.audit.object_lock_days)
    error_message = "object_lock_days must be at least 1, and retention_days 0 or no shorter than object_lock_days."
  }
}

variable "aks" {
  description = "Set when the control plane runs on AKS: the cluster's OIDC issuer URL, the Helm release's namespace and the keys of controlPlanes in your values. Those service accounts may act as the control plane's identity. The cluster needs workload identity."
  type = object({
    oidc_issuer_url      = string
    namespace            = optional(string, "limen")
    control_plane_groups = optional(set(string), ["core"])
  })
  default = null
}

variable "proxy_groups" {
  description = "Keys of the proxy groups you will run. Each gets its own join token, labelled group=<key>."
  type        = set(string)
  default     = []
}

variable "worker_groups" {
  description = "Keys of the worker groups you will run. Each gets its own join token, labelled group=<key>."
  type        = set(string)
  default     = []
}

variable "proxy_dns_names" {
  description = "DNS names proxies may put in their certificates (LIMEN_PROXY_DNS_NAMES): every proxy's public name."
  type        = list(string)
  default     = []
}

variable "oidc" {
  description = "Your identity provider's issuer URL and the Limen client id. The IdP itself is not created here."
  type = object({
    issuer    = string
    client_id = string
  })
}

variable "console_public_url" {
  description = "Public URL users reach the proxy at, e.g. \"https://limen.example.com\". Turns on the web console."
  type        = string
  default     = null
}

variable "tags" {
  description = "Tags added to every resource that takes them."
  type        = map(string)
  default     = {}
}
