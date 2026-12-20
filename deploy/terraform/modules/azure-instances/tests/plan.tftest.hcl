# Plans every component with a mocked provider: no subscription and no credentials.
mock_provider "azurerm" {}

variables {
  resource_group_name  = "limen"
  location             = "westeurope"
  name                 = "limen-test"
  key_vault_id         = "/subscriptions/0a1b2c3d-0000-1111-2222-333344445555/resourceGroups/limen/providers/Microsoft.KeyVault/vaults/limen-test"
  admin_ssh_public_key = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCYDLO2yFqI4/GGM2M5aXslrYyG3EdGjVjzeb3NNGc/SGhIgJxpFyHXB7ZOCU+pJyLy5vQE0lCluCwt4UeSMnna7Z8RkZNqsbtOaPYlMD5zBMTY8OMW1PxHizjaVGnWtSJNhzQUqiY4uAVP4suNtedysguzVAP+1mxPOYb2jg38QnxvL/jCGvT4BFN+I/kQQNsuYA6WGl7coWv+u6YMrQqv8nsje7wX9cwNsHcn5znjpNToU9bLCoQFdgm7j/BQjRZMWjIRdpH7YQQms5OhxrJdZpcY25VDvfP1YbNllhl+Pc6fJipqB5nRuApGoVlWHvDmuqwpOznPcqLRH1idceRJ test"
  internal_ca          = { secret_url = "https://limen-test.vault.azure.net/secrets/internal-ca" }
  groups = {
    cp = {
      component = "control-plane", image = "example.com/limen-control-plane:1", subnet_id = "/subscriptions/0a1b2c3d-0000-1111-2222-333344445555/resourceGroups/net/providers/Microsoft.Network/virtualNetworks/main/subnets/apps", ingress_cidrs = ["10.0.0.0/16"]
      secrets   = { LIMEN_DATABASE_URL = "https://limen-test.vault.azure.net/secrets/database-url" }
      identity = {
        id           = "/subscriptions/0a1b2c3d-0000-1111-2222-333344445555/resourceGroups/limen/providers/Microsoft.ManagedIdentity/userAssignedIdentities/limen-test-control-plane"
        client_id    = "0a1b2c3d-0000-1111-2222-333344445557"
        principal_id = "0a1b2c3d-0000-1111-2222-333344445558"
      }
    }
    px = { component = "proxy", image = "example.com/limen-proxy:1", subnet_id = "/subscriptions/0a1b2c3d-0000-1111-2222-333344445555/resourceGroups/net/providers/Microsoft.Network/virtualNetworks/main/subnets/apps", ingress_cidrs = ["0.0.0.0/0"] }
    wk = { component = "worker", image = "example.com/limen-worker:1", subnet_id = "/subscriptions/0a1b2c3d-0000-1111-2222-333344445555/resourceGroups/net/providers/Microsoft.Network/virtualNetworks/main/subnets/apps" }
  }
}

run "plans_every_component" {
  command = plan

  assert {
    condition     = output.groups["cp"].environment.LIMEN_SPOOL_MODE == "ephemeral" && output.groups["cp"].environment.LIMEN_DRAIN_TIMEOUT == "20s"
    error_message = "a control plane has no disk that survives it, and drains for 20 s"
  }
  assert {
    condition     = output.groups["wk"].environment.LIMEN_DRAIN_TIMEOUT_SECS == "300"
    error_message = "a worker drains 30 s inside its stop timeout"
  }
  assert {
    condition     = endswith(azurerm_role_assignment.read["cp/LIMEN_DATABASE_URL"].scope, "/vaults/limen-test/secrets/database-url")
    error_message = "a group reads the secrets it names, not the whole vault"
  }
  assert {
    condition     = alltrue([for g in azurerm_network_security_group.this : contains([for r in g.security_rule : r.name], "deny-the-rest")])
    error_message = "Azure's default lets the whole virtual network in"
  }
  assert {
    condition     = azurerm_linux_virtual_machine_scale_set.this["wk"].termination_notification[0].timeout == "PT6M"
    error_message = "Azure waits longer than the drain takes"
  }
}

run "a_worker_needs_the_internal_ca" {
  command = plan
  variables {
    internal_ca = null
  }
  expect_failures = [terraform_data.preflight]
}

run "refuses_a_stop_timeout_the_cloud_cuts_short" {
  command = plan
  variables {
    groups = { wk = { component = "worker", image = "example.com/limen-worker:1", subnet_id = "/subscriptions/0a1b2c3d-0000-1111-2222-333344445555/resourceGroups/net/providers/Microsoft.Network/virtualNetworks/main/subnets/apps", stop_timeout = 3600 } }
  }
  expect_failures = [var.groups]
}
