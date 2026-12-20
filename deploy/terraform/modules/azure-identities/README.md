# Terraform module: azure-identities

The managed identities a worker logs in with, one per database role, Redis user or Kafka user that a Limen role names ([ADR-0057](../../../../docs/adr/0057-google-cloud-and-azure.md)).

```hcl
module "identities" {
  source = "github.com/limen-dev/limen//deploy/terraform/modules/azure-identities?ref=vX.Y.Z"

  resource_group_name = "limen"
  location            = "westeurope"
  identities          = { limen_read = "limen-read", limen_write = "limen-write" }
  aks = {
    oidc_issuer_url  = azurerm_kubernetes_cluster.main.oidc_issuer_url
    service_accounts = ["limen:worker-prod-db"]
  }
}
```

What each may do is yours to grant: an access policy on the Redis, or `Azure Event Hubs Data Receiver` on the namespace. For databases, Limen's bootstrap links the role to the identity.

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
| [azurerm_federated_identity_credential.workers](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/federated_identity_credential) | resource |
| [azurerm_user_assigned_identity.this](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/user_assigned_identity) | resource |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| identities | One entry per database role, Redis user or Kafka user that a Limen role<br/>names: the key as written there, the managed identity's name as the value, e.g.<br/>{ limen\_read = "limen-read" }. | `map(string)` | n/a | yes |
| location | Azure region, e.g. "westeurope". | `string` | n/a | yes |
| resource\_group\_name | Existing resource group for the managed identities. | `string` | n/a | yes |
| aks | Set when the workers run on AKS: the cluster's OIDC issuer URL and the workers' Kubernetes service accounts, as "<namespace>:<name>". On virtual machines use the identity\_ids output instead. | <pre>object({<br/>    oidc_issuer_url  = string<br/>    service_accounts = set(string)<br/>  })</pre> | `null` | no |
| tags | Tags added to every resource. | `map(string)` | `{}` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| identities | Put this under `identities` on the resource, or `login.identities` on a discovery matcher. |
| identity\_ids | Resource ids: pass them as the worker group's extra\_identity\_ids in the azure-instances module. |
<!-- END_TF_DOCS -->
