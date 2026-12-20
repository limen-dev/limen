variable "project_id" {
  description = "Google Cloud project for the service accounts."
  type        = string
}

variable "identities" {
  description = <<-EOT
    One entry per database role, Redis user or Kafka user that a Limen role
    names: the key as written there, the service account's name as the value, e.g.
    { limen_read = "limen-read" }. For databases the name must start with "limen-".
  EOT
  type        = map(string)

  validation {
    condition     = alltrue([for n in values(var.identities) : can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", n))]) && length(distinct(values(var.identities))) == length(var.identities)
    error_message = "Service account names are 6 to 30 characters of a-z, 0-9 and -, and no two entries may share one."
  }
}

variable "project_roles" {
  description = "Project roles each service account needs to log in, e.g. [\"roles/cloudsql.instanceUser\", \"roles/cloudsql.client\"], [\"roles/memorystore.dbConnectionUser\"] or [\"roles/managedkafka.client\"]."
  type        = set(string)
  default     = []
}

variable "worker_service_accounts" {
  description = "Emails of the service accounts the workers run as. Each may act as these identities, and only these."
  type        = set(string)
}
