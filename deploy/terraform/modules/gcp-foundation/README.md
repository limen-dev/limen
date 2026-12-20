# Terraform module: gcp-foundation

Everything Limen needs on Google Cloud besides compute: Cloud SQL for PostgreSQL, the four Cloud KMS signing keys, the audit bucket with a BigQuery table over it, the secrets, and the control plane's service account. Its outputs feed the Helm chart on GKE (`helm_values`, `kubernetes_secrets`) or the `gcp-instances` module.

```hcl
module "foundation" {
  source = "github.com/limen-dev/limen//deploy/terraform/modules/gcp-foundation?ref=vX.Y.Z"

  project_id    = "acme-prod"
  region        = "europe-west1"
  name          = "limen"
  network_id    = google_compute_network.main.id # with private services access
  oidc          = { issuer = "https://idp.example.com", client_id = "limen" }
  proxy_groups  = ["public"]
  worker_groups = ["prod-db"]
  gke           = {} # on GKE, with Workload Identity Federation
}
```

- The CA keys have `prevent_destroy`: everything that trusts Limen's CAs stops working without them.
- `audit.lock_retention = true` can never be undone. Leave it off until you are sure of the period.
- Generated secrets are in Terraform state. Use an encrypted backend with restricted access.

Unverified: validated and planned against a mocked provider, never applied.

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
| ---- | ------- |
| terraform | >= 1.6 |
| google | >= 7.0, < 8.0 |
| random | >= 3.6, < 4.0 |



## Resources

| Name | Type |
| ---- | ---- |
| [google_bigquery_dataset.audit](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/bigquery_dataset) | resource |
| [google_bigquery_dataset_iam_member.grafana](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/bigquery_dataset_iam_member) | resource |
| [google_bigquery_table.events](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/bigquery_table) | resource |
| [google_kms_crypto_key.ca](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/kms_crypto_key) | resource |
| [google_kms_crypto_key_iam_member.sign](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/kms_crypto_key_iam_member) | resource |
| [google_kms_key_ring.ca](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/kms_key_ring) | resource |
| [google_project_iam_member.grafana_jobs](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/project_iam_member) | resource |
| [google_secret_manager_secret.internal_ca](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/secret_manager_secret) | resource |
| [google_secret_manager_secret.this](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/secret_manager_secret) | resource |
| [google_secret_manager_secret_version.this](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/secret_manager_secret_version) | resource |
| [google_service_account.control_plane](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/service_account) | resource |
| [google_service_account.grafana](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/service_account) | resource |
| [google_service_account_iam_member.workload_identity](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/service_account_iam_member) | resource |
| [google_sql_database.limen](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/sql_database) | resource |
| [google_sql_database_instance.limen](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/sql_database_instance) | resource |
| [google_sql_user.limen](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/sql_user) | resource |
| [google_storage_bucket.audit](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/storage_bucket) | resource |
| [google_storage_bucket_iam_member.audit](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/storage_bucket_iam_member) | resource |
| [google_storage_bucket_iam_member.grafana](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/storage_bucket_iam_member) | resource |
| [random_password.database](https://registry.terraform.io/providers/hashicorp/random/latest/docs/resources/password) | resource |
| [random_password.join_token](https://registry.terraform.io/providers/hashicorp/random/latest/docs/resources/password) | resource |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| name | Prefix for every resource, e.g. "limen-prod". At most 16 characters: it goes into service account names. | `string` | n/a | yes |
| network\_id | VPC network for the database's private address (projects/P/global/networks/N). It must already have private services access. | `string` | n/a | yes |
| oidc | Your identity provider's issuer URL and the Limen client id. The IdP itself is not created here. | <pre>object({<br/>    issuer    = string<br/>    client_id = string<br/>  })</pre> | n/a | yes |
| project\_id | Google Cloud project to create everything in. | `string` | n/a | yes |
| region | Region of the database, keys, audit bucket and dataset, e.g. "europe-west1". | `string` | n/a | yes |
| audit | Audit bucket. Objects can't be changed or deleted for object\_lock\_days, and are deleted after retention\_days (0 keeps them). lock\_retention makes the first permanent: it can never be shortened or turned off again. | <pre>object({<br/>    bucket_name      = optional(string)<br/>    retention_days   = optional(number, 400)<br/>    object_lock_days = optional(number, 30)<br/>    lock_retention   = optional(bool, false)<br/>  })</pre> | `{}` | no |
| ca\_key\_protection\_level | HSM or SOFTWARE. It can't be changed later: that would be a new CA. | `string` | `"HSM"` | no |
| console\_public\_url | Public URL users reach the proxy at, e.g. "https://limen.example.com". Turns on the web console. | `string` | `null` | no |
| database | Cloud SQL for PostgreSQL settings. Deletion protection and a standby are on by default. | <pre>object({<br/>    version               = optional(string, "POSTGRES_17")<br/>    tier                  = optional(string, "db-custom-2-7680")<br/>    disk_size_gb          = optional(number, 50)<br/>    highly_available      = optional(bool, true)<br/>    backup_retention_days = optional(number, 14)<br/>    deletion_protection   = optional(bool, true)<br/>  })</pre> | `{}` | no |
| gke | Set when the control plane runs on GKE: the Helm release's namespace and the keys of controlPlanes in your values. Those service accounts may act as the control plane's. The cluster needs Workload Identity Federation in this project. | <pre>object({<br/>    namespace            = optional(string, "limen")<br/>    control_plane_groups = optional(set(string), ["core"])<br/>  })</pre> | `null` | no |
| labels | Labels added to every resource that takes them. | `map(string)` | `{}` | no |
| name\_prefix | Prefix of the display names proxies and workers ask for (LIMEN\_NAME), approved by every static join token as "<prefix>-*". Defaults to name. | `string` | `null` | no |
| proxy\_dns\_names | DNS names proxies may put in their certificates (LIMEN\_PROXY\_DNS\_NAMES): every proxy's public name. | `list(string)` | `[]` | no |
| proxy\_groups | Keys of the proxy groups you will run. Each gets its own join token, labelled group=<key>. | `set(string)` | `[]` | no |
| worker\_groups | Keys of the worker groups you will run. Each gets its own join token, labelled group=<key>. | `set(string)` | `[]` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| audit\_bucket | Audit bucket name. |
| audit\_dataset | BigQuery dataset with the events table. The Grafana data source's default dataset. |
| ca\_key\_versions | Resource name of each of the four key versions, by role. |
| control\_plane\_environment | Plain LIMEN\_* settings for every control plane (gcp-instances module: groups.<key>.environment). |
| control\_plane\_secrets | Secret Manager secrets for every control plane, as environment variable name => secret id. |
| control\_plane\_service\_account | Email of the control plane's service account: it signs with the CA keys and adds to the audit bucket. |
| grafana\_service\_account | Email of the read-only service account for Grafana. |
| helm\_values | Values for deploy/helm/limen on GKE. Save with: terraform output -raw helm\_values > limen-values.yaml |
| internal\_ca\_secret\_id | Secret the control plane publishes its internal CA certificate to; pass it as internal\_ca = { secret\_id = ... } to the gcp-instances module. |
| join\_token\_secret\_ids | Per group ("proxy-<key>", "worker-<key>"): the secret that holds its LIMEN\_JOIN\_TOKEN. |
| kubernetes\_secrets | Values for the Kubernetes Secrets the chart reads: database URL, the control plane's static tokens, and one token per proxy and worker group. |
<!-- END_TF_DOCS -->
