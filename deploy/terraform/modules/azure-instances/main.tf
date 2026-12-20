# `validate` cannot compare two variables on Terraform 1.6, so the plan checks here.
resource "terraform_data" "preflight" {
  lifecycle {
    precondition {
      condition     = var.internal_ca != null || alltrue([for g in var.groups : g.component == "control-plane"])
      error_message = "internal_ca is required when any group is a proxy or worker: they need the control plane's CA certificate to trust it."
    }
  }
}

# ------------------------------------------------------------------- identity
resource "azurerm_user_assigned_identity" "this" {
  for_each = local.own_identity

  name                = "${var.name}-${each.key}"
  resource_group_name = var.resource_group_name
  location            = var.location
  tags                = var.tags
}

# Each group reads the secrets it names, not the whole vault.
resource "azurerm_role_assignment" "read" {
  for_each = local.reads

  scope                = "${var.key_vault_id}/secrets/${regex("/secrets/([^/]+)", each.value.url)[0]}"
  role_definition_name = "Key Vault Secrets User"
  principal_id         = local.identities[each.value.group].principal_id
  principal_type       = "ServicePrincipal"
}

# The publisher compares what is stored with what it has, so it reads too.
resource "azurerm_role_assignment" "publish" {
  for_each = { for key, g in local.groups : key => g if g.publishes }

  scope                = "${var.key_vault_id}/secrets/${regex("/secrets/([^/]+)", var.internal_ca.secret_url)[0]}"
  role_definition_name = "Key Vault Secrets Officer"
  principal_id         = local.identities[each.key].principal_id
  principal_type       = "ServicePrincipal"
}

# ------------------------------------------------------------------- firewall
# The admin port (/readyz, /metrics) has no authentication: only the sources
# named in admin_ingress_cidrs reach it, not the rest of the network either.
resource "azurerm_network_security_group" "this" {
  for_each = local.groups

  name                = "${var.name}-${each.key}"
  resource_group_name = var.resource_group_name
  location            = var.location
  tags                = var.tags

  dynamic "security_rule" {
    for_each = each.value.port.main != null && length(each.value.ingress_cidrs) > 0 ? [each.value.port.main] : []
    content {
      name                       = "limen"
      priority                   = 100
      direction                  = "Inbound"
      access                     = "Allow"
      protocol                   = "Tcp"
      source_address_prefixes    = each.value.ingress_cidrs
      source_port_range          = "*"
      destination_address_prefix = "*"
      destination_port_range     = tostring(security_rule.value)
    }
  }
  dynamic "security_rule" {
    for_each = length(each.value.admin_ingress_cidrs) > 0 ? [each.value.port.admin] : []
    content {
      name                       = "admin"
      priority                   = 110
      direction                  = "Inbound"
      access                     = "Allow"
      protocol                   = "Tcp"
      source_address_prefixes    = each.value.admin_ingress_cidrs
      source_port_range          = "*"
      destination_address_prefix = "*"
      destination_port_range     = tostring(security_rule.value)
    }
  }
  # Azure lets the whole virtual network in unless told not to.
  security_rule {
    name                       = "deny-the-rest"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_address_prefix      = "*"
    source_port_range          = "*"
    destination_address_prefix = "*"
    destination_port_range     = "*"
  }
}

# ------------------------------------------------------------------ instances
resource "azurerm_linux_virtual_machine_scale_set" "this" {
  for_each = local.groups

  name                   = "${var.name}-${each.key}"
  resource_group_name    = var.resource_group_name
  location               = var.location
  sku                    = each.value.sku
  instances              = each.value.size
  zones                  = each.value.zones
  zone_balance           = length(each.value.zones) > 1
  admin_username         = "limen"
  upgrade_mode           = "Rolling"
  secure_boot_enabled    = true
  vtpm_enabled           = true
  overprovision          = false
  single_placement_group = false
  custom_data            = base64encode(local.user_data[each.key])
  tags                   = var.tags

  admin_ssh_key {
    username   = "limen"
    public_key = var.admin_ssh_public_key
  }

  identity {
    type         = "UserAssigned"
    identity_ids = concat([local.identities[each.key].id], each.value.extra_identity_ids)
  }

  source_image_reference {
    publisher = var.source_image.publisher
    offer     = var.source_image.offer
    sku       = var.source_image.sku
    version   = var.source_image.version
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Premium_LRS"
    disk_size_gb         = each.value.disk_size_gb
  }

  network_interface {
    name                      = "main"
    primary                   = true
    network_security_group_id = azurerm_network_security_group.this[each.key].id
    ip_configuration {
      name                                   = "main"
      primary                                = true
      subnet_id                              = each.value.subnet_id
      load_balancer_backend_address_pool_ids = each.value.backend_pool_ids
    }
  }

  # A rolling upgrade goes on only while the new instances are ready.
  extension {
    name                       = "health"
    publisher                  = "Microsoft.ManagedServices"
    type                       = "ApplicationHealthLinux"
    type_handler_version       = "1.0"
    auto_upgrade_minor_version = true
    settings                   = jsonencode({ protocol = "http", port = each.value.port.admin, requestPath = "/readyz" })
  }

  rolling_upgrade_policy {
    max_batch_instance_percent              = 34
    max_unhealthy_instance_percent          = 34
    max_unhealthy_upgraded_instance_percent = 34
    pause_time_between_batches              = "PT30S"
  }

  # The instance drains in this time (limen-terminate in the boot script).
  termination_notification {
    enabled = true
    timeout = "PT${max(5, ceil((each.value.stop_timeout + 30) / 60))}M"
  }

  depends_on = [azurerm_role_assignment.read, azurerm_role_assignment.publish]
}
