# Terraform module: azure-instances

Limen on Azure virtual machines: one scale set per entry in `groups`, running the container under systemd on Ubuntu.

```hcl
module "instances" {
  source = "github.com/limen-dev/limen//deploy/terraform/modules/azure-instances?ref=vX.Y.Z"

  resource_group_name  = "limen"
  location             = "westeurope"
  name                 = "limen"
  key_vault_id         = module.foundation.key_vault_id
  admin_ssh_public_key = file("limen.pub")
  internal_ca          = { secret_url = module.foundation.internal_ca_secret_id }
  groups = {
    cp = {
      component     = "control-plane", image = "ghcr.io/limen-dev/limen-control-plane:vX.Y.Z", subnet_id = local.subnet
      identity      = module.foundation.control_plane_identity
      environment   = module.foundation.control_plane_environment
      secrets       = module.foundation.control_plane_secrets
      ingress_cidrs = ["10.0.0.0/8"]
    }
    prod-db = {
      component          = "worker", image = "ghcr.io/limen-dev/limen-worker:vX.Y.Z", subnet_id = local.subnet
      extra_identity_ids = module.identities.identity_ids
      environment        = { LIMEN_PROXY_ADDR = "limen.example.com:443", LIMEN_PROXY_NAME = "limen.example.com", LIMEN_NAME = "limen-prod-db" }
      secrets            = { LIMEN_JOIN_TOKEN = module.foundation.join_token_secret_ids["worker-prod-db"] }
    }
  }
}
```

- Azure announces a deletion and waits (5 to 15 minutes, set from `stop_timeout`); a small service on the instance drains Limen and then tells Azure to go on.
- **Only the ports and sources you name are open**, including to the rest of the virtual network, which Azure lets in by default. Load balancer health probes come from `168.63.129.16/32`: add it to `ingress_cidrs` or `admin_ingress_cidrs`.
- Load balancers are yours: pass their pools in `backend_pool_ids`. They must pass TCP through.
- Instances need a way out (a NAT gateway) to fetch packages and the image.
- Container logs stay in the instance's journal.

Unverified: validated and planned against a mocked provider, never applied.

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
| ---- | ------- |
| terraform | >= 1.6 |
| azurerm | >= 4.20, < 5.0 |



## Resources

| Name | Type |
| ---- | ---- |
| [azurerm_linux_virtual_machine_scale_set.this](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/linux_virtual_machine_scale_set) | resource |
| [azurerm_network_security_group.this](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/network_security_group) | resource |
| [azurerm_role_assignment.publish](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/role_assignment) | resource |
| [azurerm_role_assignment.read](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/role_assignment) | resource |
| [azurerm_user_assigned_identity.this](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/user_assigned_identity) | resource |
| [terraform_data.preflight](https://registry.terraform.io/providers/hashicorp/terraform/latest/docs/resources/data) | resource |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| admin\_ssh\_public\_key | SSH public key for the instances' administrator. Azure requires one; no rule here opens port 22. | `string` | n/a | yes |
| groups | Scale sets of Limen, keyed by a short name that becomes part of the resource<br/>names: { proxy-a = { component = "proxy", ... }, worker-a = {...} }. Each has<br/>its own subnet and size, so proxies and workers can live in different<br/>networks. "environment" holds plain LIMEN\_* settings; "secrets" maps a<br/>variable name to a versionless Key Vault secret URL, read at boot with the<br/>group's identity. Give control planes the foundation's<br/>"identity", and workers the identities they log in with as "extra\_identity\_ids". | <pre>map(object({<br/>    component           = string<br/>    image               = string<br/>    subnet_id           = string<br/>    sku                 = optional(string, "Standard_B2s")<br/>    size                = optional(number, 3)<br/>    disk_size_gb        = optional(number, 30)<br/>    zones               = optional(list(string), ["1", "2", "3"])<br/>    backend_pool_ids    = optional(list(string), [])<br/>    identity            = optional(object({ id = string, client_id = string, principal_id = string }))<br/>    extra_identity_ids  = optional(list(string), [])<br/>    stop_timeout        = optional(number, 330)<br/>    environment         = optional(map(string), {})<br/>    secrets             = optional(map(string), {})<br/>    ingress_cidrs       = optional(list(string), [])<br/>    admin_ingress_cidrs = optional(list(string), [])<br/>  }))</pre> | n/a | yes |
| key\_vault\_id | The vault with the groups' secrets (the azure-foundation module's key\_vault\_id). | `string` | n/a | yes |
| location | Azure region, e.g. "westeurope". | `string` | n/a | yes |
| name | Prefix for every group and its resources, e.g. "limen-prod". | `string` | n/a | yes |
| resource\_group\_name | Existing resource group for the instances. | `string` | n/a | yes |
| internal\_ca | Pass { secret\_url = ... }: the Key Vault secret for the internal CA certificate (the azure-foundation module's internal\_ca\_secret\_id). Control planes publish it there; proxies and workers wait for it. | <pre>object({<br/>    secret_url = string<br/>  })</pre> | `null` | no |
| source\_image | Boot image: an Ubuntu or Debian one (the boot script uses apt), for the sizes' architecture. | <pre>object({<br/>    publisher = string<br/>    offer     = string<br/>    sku       = string<br/>    version   = string<br/>  })</pre> | <pre>{<br/>  "offer": "ubuntu-24_04-lts",<br/>  "publisher": "Canonical",<br/>  "sku": "server",<br/>  "version": "latest"<br/>}</pre> | no |
| tags | Tags added to every resource. | `map(string)` | `{}` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| groups | Per group: its settings, identity and scale set. |
<!-- END_TF_DOCS -->
