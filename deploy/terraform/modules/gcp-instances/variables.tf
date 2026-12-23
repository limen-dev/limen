variable "project_id" {
  description = "Google Cloud project for the instances."
  type        = string
}

variable "region" {
  description = "Region of the instance groups. Each spreads over its zones."
  type        = string
}

variable "name" {
  description = "Prefix for every group and its resources, e.g. \"limen-prod\". With a group's key, at most 30 characters (service account names)."
  type        = string
}

variable "groups" {
  description = <<-EOT
    Managed instance groups of Limen, keyed by a short name that becomes part of
    the resource names: { proxy-a = { component = "proxy", ... }, worker-a = {...} }.
    Each has its own network and size, so proxies and workers can live in
    different VPCs. "environment" holds plain LIMEN_* settings; "secrets" maps a
    variable name to a Secret Manager secret id, read at boot with the group's
    service account. Give control planes the foundation's "service_account".
  EOT
  type = map(object({
    component           = string
    image               = string
    network             = string
    subnetwork          = string
    machine_type        = optional(string, "e2-medium")
    size                = optional(number, 3)
    disk_size_gb        = optional(number, 30)
    public_ip           = optional(bool, false)
    service_account     = optional(string)
    stop_timeout        = optional(number, 80)
    environment         = optional(map(string), {})
    secrets             = optional(map(string), {})
    ingress_cidrs       = optional(list(string), [])
    admin_ingress_cidrs = optional(list(string), [])
  }))

  validation {
    condition     = alltrue([for g in var.groups : contains(["control-plane", "proxy", "worker"], g.component)])
    error_message = "component must be control-plane, proxy or worker."
  }
  validation {
    condition     = alltrue([for g in var.groups : g.stop_timeout >= 20 && g.stop_timeout <= 80])
    error_message = "stop_timeout must be 20 to 80: Compute Engine powers an instance off 90 seconds after it starts to stop. Use GKE for workers that need long drains."
  }
  validation {
    condition     = alltrue([for k, g in var.groups : length("${var.name}-${k}") <= 30])
    error_message = "name and a group's key, joined by a hyphen, may have at most 30 characters."
  }
}

variable "boot_image" {
  description = "Boot image: an Ubuntu or Debian one (the boot script uses apt), for the machine types' architecture."
  type        = string
  default     = "ubuntu-os-cloud/ubuntu-2404-lts-amd64"
}

variable "internal_ca" {
  description = "Pass { secret_id = ... }: the secret for the internal CA certificate (the gcp-foundation module creates it). Control planes publish it there; proxies and workers wait for it."
  type = object({
    secret_id = string
  })
  default = null
}

variable "labels" {
  description = "Labels added to every resource that takes them."
  type        = map(string)
  default     = {}
}
