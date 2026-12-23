# Terraform module: gcp-identities

The service accounts a worker logs in with, one per database role, Redis user or Kafka user that a Limen role names ([ADR-0057](../../../../docs/adr/0057-google-cloud-and-azure.md)). The workers may act as these and no others.

```hcl
module "identities" {
  source = "github.com/limen-dev/limen//deploy/terraform/modules/gcp-identities?ref=vX.Y.Z"

  project_id              = "acme-prod"
  identities              = { limen_read = "limen-read", limen_write = "limen-write" }
  project_roles           = ["roles/cloudsql.instanceUser", "roles/cloudsql.client"]
  worker_service_accounts = ["limen-prod-db@acme-prod.iam.gserviceaccount.com"]
}
```

The database user itself is yours to create (`google_sql_user` with type `CLOUD_IAM_SERVICE_ACCOUNT`, see the [databases guide](../../../../docs/guides/databases.md)).

Unverified: validated and planned against a mocked provider, never applied.

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
| ---- | ------- |
| terraform | >= 1.6 |
| google | >= 7.0, < 8.0 |



## Resources

| Name | Type |
| ---- | ---- |
| [google_project_iam_member.login](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/project_iam_member) | resource |
| [google_service_account.this](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/service_account) | resource |
| [google_service_account_iam_member.workers](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/service_account_iam_member) | resource |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| identities | One entry per database role, Redis user or Kafka user that a Limen role<br/>names: the key as written there, the service account's name as the value, e.g.<br/>{ limen\_read = "limen-read" }. For databases the name must start with "limen-". | `map(string)` | n/a | yes |
| project\_id | Google Cloud project for the service accounts. | `string` | n/a | yes |
| worker\_service\_accounts | Emails of the service accounts the workers run as. Each may act as these identities, and only these. | `set(string)` | n/a | yes |
| project\_roles | Project roles each service account needs to log in, e.g. ["roles/cloudsql.instanceUser", "roles/cloudsql.client"], ["roles/memorystore.dbConnectionUser"] or ["roles/managedkafka.client"]. | `set(string)` | `[]` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| identities | Put this under `identities` on the resource, or `login.identities` on a discovery matcher. |
<!-- END_TF_DOCS -->
