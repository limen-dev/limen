output "groups" {
  description = "Per group: its settings, identity and scale set."
  value = {
    for key, g in local.groups : key => {
      component    = g.component
      environment  = g.environment
      principal_id = local.identities[key].principal_id
      scale_set_id = azurerm_linux_virtual_machine_scale_set.this[key].id
    }
  }
}
