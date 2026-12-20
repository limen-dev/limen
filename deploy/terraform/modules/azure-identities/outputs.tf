output "identities" {
  description = "Put this under `identities` on the resource, or `login.identities` on a discovery matcher."
  value       = { for k, i in azurerm_user_assigned_identity.this : k => { client_id = i.client_id, object_id = i.principal_id } }
}

output "identity_ids" {
  description = "Resource ids: pass them as the worker group's extra_identity_ids in the azure-instances module."
  value       = [for i in azurerm_user_assigned_identity.this : i.id]
}
