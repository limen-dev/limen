variable "resource_group_name" {
  description = "Existing resource group for the instances."
  type        = string
}

variable "location" {
  description = "Azure region, e.g. \"westeurope\"."
  type        = string
}

variable "name" {
  description = "Prefix for every group and its resources, e.g. \"limen-prod\"."
  type        = string
}

variable "key_vault_id" {
  description = "The vault with the groups' secrets (the azure-foundation module's key_vault_id)."
  type        = string
}

variable "admin_ssh_public_key" {
  description = "SSH public key for the instances' administrator. Azure requires one; no rule here opens port 22."
  type        = string
}

variable "groups" {
  description = <<-EOT
    Scale sets of Limen, keyed by a short name that becomes part of the resource
    names: { proxy-a = { component = "proxy", ... }, worker-a = {...} }. Each has
    its own subnet and size, so proxies and workers can live in different
    networks. "environment" holds plain LIMEN_* settings; "secrets" maps a
    variable name to a versionless Key Vault secret URL, read at boot with the
    group's identity. Give control planes the foundation's
    "identity", and workers the identities they log in with as "extra_identity_ids".
  EOT
  type = map(object({
    component           = string
    image               = string
    subnet_id           = string
    sku                 = optional(string, "Standard_B2s")
    size                = optional(number, 3)
    disk_size_gb        = optional(number, 30)
    zones               = optional(list(string), ["1", "2", "3"])
    backend_pool_ids    = optional(list(string), [])
    identity            = optional(object({ id = string, client_id = string, principal_id = string }))
    extra_identity_ids  = optional(list(string), [])
    stop_timeout        = optional(number, 330)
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
    condition     = alltrue([for g in var.groups : g.stop_timeout >= 20 && g.stop_timeout <= 840])
    error_message = "stop_timeout must be 20 to 840: Azure waits at most 15 minutes before it deletes an instance."
  }
}

variable "source_image" {
  description = "Boot image: an Ubuntu or Debian one (the boot script uses apt), for the sizes' architecture."
  type = object({
    publisher = string
    offer     = string
    sku       = string
    version   = string
  })
  default = {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }
}

variable "internal_ca" {
  description = "Pass { secret_url = ... }: the Key Vault secret for the internal CA certificate (the azure-foundation module's internal_ca_secret_id). Control planes publish it there; proxies and workers wait for it."
  type = object({
    secret_url = string
  })
  default = null
}

variable "tags" {
  description = "Tags added to every resource."
  type        = map(string)
  default     = {}
}
