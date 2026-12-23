# Terraform module: azure-foundation

Everything Limen needs on Azure besides compute: a PostgreSQL flexible server, a Key Vault with the four signing keys and the secrets, the audit storage account, and the control plane's managed identity. Its outputs feed the Helm chart on AKS (`helm_values`, `kubernetes_secrets`) or the `azure-instances` module.

```hcl
module "foundation" {
  source = "github.com/limen-dev/limen//deploy/terraform/modules/azure-foundation?ref=vX.Y.Z"

  resource_group_name          = "limen"
  location                     = "westeurope"
  name                         = "limen"
  database_subnet_id           = azurerm_subnet.database.id
  database_private_dns_zone_id = azurerm_private_dns_zone.database.id
  oidc                         = { issuer = "https://idp.example.com", client_id = "limen" }
  proxy_groups                 = ["public"]
  worker_groups                = ["prod-db"]
  aks                          = { oidc_issuer_url = azurerm_kubernetes_cluster.main.oidc_issuer_url }
}
```

- Whoever applies this gets the vault's Crypto Officer and Secrets Officer roles, which can take a few minutes to work. If the first apply is refused, run it again.
- The CA keys, database and audit storage have `prevent_destroy`.
- `audit.lock_retention = true` can never be undone. Leave it off until you are sure of the period.
- Generated secrets are in Terraform state. Use an encrypted backend with restricted access.

Unverified: validated and planned against a mocked provider, never applied.

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
| ---- | ------- |
| terraform | >= 1.6 |
| azurerm | >= 4.20, < 5.0 |
| random | >= 3.6, < 4.0 |



## Resources

| Name | Type |
| ---- | ---- |
| [azurerm_federated_identity_credential.control_plane](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/federated_identity_credential) | resource |
| [azurerm_key_vault.limen](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/key_vault) | resource |
| [azurerm_key_vault_key.ca](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/key_vault_key) | resource |
| [azurerm_key_vault_secret.this](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/key_vault_secret) | resource |
| [azurerm_postgresql_flexible_server.limen](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/postgresql_flexible_server) | resource |
| [azurerm_postgresql_flexible_server_database.limen](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/postgresql_flexible_server_database) | resource |
| [azurerm_role_assignment.audit](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/role_assignment) | resource |
| [azurerm_role_assignment.deployer](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/role_assignment) | resource |
| [azurerm_role_assignment.sign](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/role_assignment) | resource |
| [azurerm_role_definition.audit](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/role_definition) | resource |
| [azurerm_role_definition.sign](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/role_definition) | resource |
| [azurerm_storage_account.audit](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/storage_account) | resource |
| [azurerm_storage_container.audit](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/storage_container) | resource |
| [azurerm_storage_container_immutability_policy.audit](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/storage_container_immutability_policy) | resource |
| [azurerm_storage_management_policy.audit](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/storage_management_policy) | resource |
| [azurerm_user_assigned_identity.control_plane](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/user_assigned_identity) | resource |
| [random_password.database](https://registry.terraform.io/providers/hashicorp/random/latest/docs/resources/password) | resource |
| [random_password.join_token](https://registry.terraform.io/providers/hashicorp/random/latest/docs/resources/password) | resource |
| [random_string.suffix](https://registry.terraform.io/providers/hashicorp/random/latest/docs/resources/string) | resource |
| [azurerm_client_config.current](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/data-sources/client_config) | data source |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| database\_private\_dns\_zone\_id | Private DNS zone for the database, ending in .postgres.database.azure.com and linked to the network. | `string` | n/a | yes |
| database\_subnet\_id | Subnet delegated to Microsoft.DBforPostgreSQL/flexibleServers. | `string` | n/a | yes |
| location | Azure region, e.g. "westeurope". | `string` | n/a | yes |
| name | Prefix for every resource, e.g. "limen-prod". With the suffix it must be unique across Azure (vault and storage account names). At most 16 characters. | `string` | n/a | yes |
| oidc | Your identity provider's issuer URL and the Limen client id. The IdP itself is not created here. | <pre>object({<br/>    issuer    = string<br/>    client_id = string<br/>  })</pre> | n/a | yes |
| resource\_group\_name | Existing resource group to create everything in. | `string` | n/a | yes |
| aks | Set when the control plane runs on AKS: the cluster's OIDC issuer URL, the Helm release's namespace and the keys of controlPlanes in your values. Those service accounts may act as the control plane's identity. The cluster needs workload identity. | <pre>object({<br/>    oidc_issuer_url      = string<br/>    namespace            = optional(string, "limen")<br/>    control_plane_groups = optional(set(string), ["core"])<br/>  })</pre> | `null` | no |
| audit | Audit storage. Objects can't be changed or deleted for object\_lock\_days, and are deleted after retention\_days (0 keeps them). lock\_retention makes the first permanent: it can never be shortened or turned off again. | <pre>object({<br/>    storage_account_name = optional(string)<br/>    retention_days       = optional(number, 400)<br/>    object_lock_days     = optional(number, 30)<br/>    lock_retention       = optional(bool, false)<br/>  })</pre> | `{}` | no |
| ca\_key\_hsm | Keep the CA keys in an HSM (a Premium vault). It can't be changed later: that would be a new CA. | `bool` | `true` | no |
| console\_public\_url | Public URL users reach the proxy at, e.g. "https://limen.example.com". Turns on the web console. | `string` | `null` | no |
| database | Azure Database for PostgreSQL flexible server settings. A zone-redundant standby is on by default. | <pre>object({<br/>    version               = optional(string, "17")<br/>    sku_name              = optional(string, "GP_Standard_D2ds_v5")<br/>    storage_mb            = optional(number, 65536)<br/>    highly_available      = optional(bool, true)<br/>    zone                  = optional(string, "1")<br/>    backup_retention_days = optional(number, 14)<br/>  })</pre> | `{}` | no |
| name\_prefix | Prefix of the display names proxies and workers ask for (LIMEN\_NAME), approved by every static join token as "<prefix>-*". Defaults to name. | `string` | `null` | no |
| proxy\_dns\_names | DNS names proxies may put in their certificates (LIMEN\_PROXY\_DNS\_NAMES): every proxy's public name. | `list(string)` | `[]` | no |
| proxy\_groups | Keys of the proxy groups you will run. Each gets its own join token, labelled group=<key>. | `set(string)` | `[]` | no |
| tags | Tags added to every resource that takes them. | `map(string)` | `{}` | no |
| worker\_groups | Keys of the worker groups you will run. Each gets its own join token, labelled group=<key>. | `set(string)` | `[]` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| audit\_container | Audit container, as <storage account>/<container>. |
| audit\_container\_resource\_id | Resource id of the audit container: give the Synapse reader Storage Blob Data Reader on it (deploy/grafana/README.md). |
| ca\_key\_versions | URL of each of the four key versions, by role. |
| control\_plane\_environment | Plain LIMEN\_* settings for every control plane (azure-instances module: groups.<key>.environment). |
| control\_plane\_identity | The control plane's managed identity: it signs with the CA keys and adds to the audit container. |
| control\_plane\_secrets | Key Vault secrets for every control plane, as environment variable name => versionless secret URL. |
| helm\_values | Values for deploy/helm/limen on AKS. Save with: terraform output -raw helm\_values > limen-values.yaml |
| internal\_ca\_secret\_id | Secret the control plane publishes its internal CA certificate to; pass it as internal\_ca = { secret\_id = ... } to the azure-instances module. |
| join\_token\_secret\_ids | Per group ("proxy-<key>", "worker-<key>"): the secret that holds its LIMEN\_JOIN\_TOKEN. |
| key\_vault\_id | The vault that holds the keys and secrets. |
| kubernetes\_secrets | Values for the Kubernetes Secrets the chart reads: database URL, the control plane's static tokens, and one token per proxy and worker group. |
<!-- END_TF_DOCS -->
