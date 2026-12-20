output "groups" {
  description = "Per group: its settings, service account and instance group (for a load balancer's backend, port name \"limen\")."
  value = {
    for key, g in local.groups : key => {
      component       = g.component
      environment     = g.environment
      service_account = local.accounts[key]
      instance_group  = google_compute_region_instance_group_manager.this[key].instance_group
    }
  }
}
