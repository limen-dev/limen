locals {
  # Workers listen on no service port: they dial out.
  ports = {
    control-plane = { main = 3080, admin = 3081 }
    proxy         = { main = 3443, admin = 3444 }
    worker        = { main = null, admin = 3090 }
  }

  groups = {
    for key, g in var.groups : key => merge(g, {
      port      = local.ports[g.component]
      publishes = g.component == "control-plane" && var.internal_ca != null
      consumes  = g.component != "control-plane" && var.internal_ca != null
      environment = merge(
        { LIMEN_DATA_DIR = "/var/lib/limen/${g.component}" },
        g.component == "control-plane" ? { LIMEN_CA_EXPORT_DIR = "/var/lib/limen/ca-public" } : {},
        g.component != "control-plane" && var.internal_ca != null ? { LIMEN_CA_FILE = "/etc/limen/internal-ca.pem" } : {},
        # Drain inside the stop timeout (docs/runbooks/scale-out.md): a copy that
        # outlives it is killed mid-drain.
        g.component == "worker" ? { LIMEN_DRAIN_TIMEOUT_SECS = tostring(max(g.stop_timeout - 30, 1)) } : {},
        g.component == "proxy" ? { LIMEN_DRAIN_TIMEOUT_SECS = tostring(min(20, max(g.stop_timeout - 10, 1))) } : {},
        g.component == "control-plane" ? { LIMEN_DRAIN_TIMEOUT = "${min(20, max(g.stop_timeout - 10, 1))}s" } : {},
        # An instance does not keep its disk, so a replica hands what it has not
        # shipped to a peer instead of resuming it.
        g.component == "control-plane" ? { LIMEN_SPOOL_MODE = "ephemeral" } : {},
        g.environment,
      )
    })
  }

  user_data = {
    for key, g in local.groups : key => templatefile("${path.module}/../../templates/instance.sh.tftpl", {
      cloud        = "azure"
      client_id    = local.identities[key].client_id
      image        = g.image
      component    = g.component
      stop_timeout = g.stop_timeout
      # The firewall decides who reaches the published ports.
      publish = join(" ", concat(
        g.port.main == null ? [] : ["-p ${g.port.main}:${g.port.main}"],
        ["-p ${g.port.admin}:${g.port.admin}"],
      ))
      # With more than one identity on the machine, a token request has to name one.
      environment = merge({ AZURE_CLIENT_ID = local.identities[key].client_id }, g.environment)
      secrets     = g.secrets
      ca_secret   = try(var.internal_ca.secret_url, "")
      publishes   = g.publishes
      consumes    = g.consumes
    })
  }

  # The control plane signs and stores as the foundation's identity; the others get their own.
  own_identity = { for key, g in local.groups : key => g if g.identity == null }
  identities = {
    for key, g in local.groups : key => g.identity != null ? g.identity : {
      id           = azurerm_user_assigned_identity.this[key].id
      client_id    = azurerm_user_assigned_identity.this[key].client_id
      principal_id = azurerm_user_assigned_identity.this[key].principal_id
    }
  }

  # One entry per group and secret it reads. The keys are known at plan time.
  reads = merge([
    for key, g in local.groups : merge(
      { for name, url in g.secrets : "${key}/${name}" => { group = key, url = url } },
      g.consumes ? { "${key}/internal-ca" = { group = key, url = var.internal_ca.secret_url } } : {},
    )
  ]...)
}
