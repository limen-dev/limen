output "identities" {
  description = "Put this under `identities` on the resource, or `login.identities` on a discovery matcher."
  value       = { for k, a in google_service_account.this : k => { service_account = a.email } }
}
