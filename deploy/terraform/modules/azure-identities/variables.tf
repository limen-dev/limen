variable "resource_group_name" {
  description = "Existing resource group for the managed identities."
  type        = string
}

variable "location" {
  description = "Azure region, e.g. \"westeurope\"."
  type        = string
}

variable "identities" {
  description = <<-EOT
    One entry per database role, Redis user or Kafka user that a Limen role
    names: the key as written there, the managed identity's name as the value, e.g.
    { limen_read = "limen-read" }.
  EOT
  type        = map(string)

  validation {
    condition     = length(distinct(values(var.identities))) == length(var.identities)
    error_message = "No two entries may share an identity."
  }
}

variable "aks" {
  description = "Set when the workers run on AKS: the cluster's OIDC issuer URL and the workers' Kubernetes service accounts, as \"<namespace>:<name>\". On virtual machines use the identity_ids output instead."
  type = object({
    oidc_issuer_url  = string
    service_accounts = set(string)
  })
  default = null
}

variable "tags" {
  description = "Tags added to every resource."
  type        = map(string)
  default     = {}
}
