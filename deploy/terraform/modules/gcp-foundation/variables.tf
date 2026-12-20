variable "project_id" {
  description = "Google Cloud project to create everything in."
  type        = string
}

variable "region" {
  description = "Region of the database, keys, audit bucket and dataset, e.g. \"europe-west1\"."
  type        = string
}

variable "name" {
  description = "Prefix for every resource, e.g. \"limen-prod\". At most 16 characters: it goes into service account names."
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

variable "network_id" {
  description = "VPC network for the database's private address (projects/P/global/networks/N). It must already have private services access."
  type        = string
}

variable "database" {
  description = "Cloud SQL for PostgreSQL settings. Deletion protection and a standby are on by default."
  type = object({
    version               = optional(string, "POSTGRES_17")
    tier                  = optional(string, "db-custom-2-7680")
    disk_size_gb          = optional(number, 50)
    highly_available      = optional(bool, true)
    backup_retention_days = optional(number, 14)
    deletion_protection   = optional(bool, true)
  })
  default = {}
}

variable "ca_key_protection_level" {
  description = "HSM or SOFTWARE. It can't be changed later: that would be a new CA."
  type        = string
  default     = "HSM"

  validation {
    condition     = contains(["HSM", "SOFTWARE"], var.ca_key_protection_level)
    error_message = "ca_key_protection_level must be HSM or SOFTWARE."
  }
}

variable "audit" {
  description = "Audit bucket. Objects can't be changed or deleted for object_lock_days, and are deleted after retention_days (0 keeps them). lock_retention makes the first permanent: it can never be shortened or turned off again."
  type = object({
    bucket_name      = optional(string)
    retention_days   = optional(number, 400)
    object_lock_days = optional(number, 30)
    lock_retention   = optional(bool, false)
  })
  default = {}

  validation {
    condition     = var.audit.object_lock_days >= 1 && (var.audit.retention_days == 0 || var.audit.retention_days >= var.audit.object_lock_days)
    error_message = "object_lock_days must be at least 1, and retention_days 0 or no shorter than object_lock_days."
  }
}

variable "gke" {
  description = "Set when the control plane runs on GKE: the Helm release's namespace and the keys of controlPlanes in your values. Those service accounts may act as the control plane's. The cluster needs Workload Identity Federation in this project."
  type = object({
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

variable "labels" {
  description = "Labels added to every resource that takes them."
  type        = map(string)
  default     = {}
}
