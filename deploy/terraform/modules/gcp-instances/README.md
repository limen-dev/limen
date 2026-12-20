# Terraform module: gcp-instances

Limen on Compute Engine: one regional managed instance group per entry in `groups`, running the container under systemd on Ubuntu.

```hcl
module "instances" {
  source = "github.com/limen-dev/limen//deploy/terraform/modules/gcp-instances?ref=vX.Y.Z"

  project_id  = "acme-prod"
  region      = "europe-west1"
  name        = "limen"
  internal_ca = { secret_id = module.foundation.internal_ca_secret_id }
  groups = {
    cp = {
      component       = "control-plane", image = "ghcr.io/limen-dev/limen-control-plane:vX.Y.Z"
      network         = local.network, subnetwork = local.subnetwork
      service_account = module.foundation.control_plane_service_account
      environment     = module.foundation.control_plane_environment
      secrets         = module.foundation.control_plane_secrets
      ingress_cidrs   = ["10.0.0.0/8"]
    }
    prod-db = {
      component   = "worker", image = "ghcr.io/limen-dev/limen-worker:vX.Y.Z"
      network     = local.network, subnetwork = local.subnetwork
      environment = { LIMEN_PROXY_ADDR = "limen.example.com:443", LIMEN_PROXY_NAME = "limen.example.com", LIMEN_NAME = "limen-prod-db" }
      secrets     = { LIMEN_JOIN_TOKEN = module.foundation.join_token_secret_ids["worker-prod-db"] }
    }
  }
}
```

- **Compute Engine powers an instance off 90 seconds after it starts to stop**, so `stop_timeout` is at most 80 and a worker drains for 50 seconds. Open sessions longer than that are cut when an instance is replaced. Use GKE for workers that need long drains.
- Load balancers are yours: use `groups[<key>].instance_group` with the port name `limen`. It must pass TCP through.
- Instances need a way out (Cloud NAT or `public_ip`) to fetch packages and the image.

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
| [google_compute_firewall.this](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/compute_firewall) | resource |
| [google_compute_instance_template.this](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/compute_instance_template) | resource |
| [google_compute_region_instance_group_manager.this](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/compute_region_instance_group_manager) | resource |
| [google_project_iam_member.logs](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/project_iam_member) | resource |
| [google_secret_manager_secret_iam_member.publish](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/secret_manager_secret_iam_member) | resource |
| [google_secret_manager_secret_iam_member.read](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/secret_manager_secret_iam_member) | resource |
| [google_service_account.this](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/service_account) | resource |
| [terraform_data.preflight](https://registry.terraform.io/providers/hashicorp/terraform/latest/docs/resources/data) | resource |
| [google_compute_zones.available](https://registry.terraform.io/providers/hashicorp/google/latest/docs/data-sources/compute_zones) | data source |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| groups | Managed instance groups of Limen, keyed by a short name that becomes part of<br/>the resource names: { proxy-a = { component = "proxy", ... }, worker-a = {...} }.<br/>Each has its own network and size, so proxies and workers can live in<br/>different VPCs. "environment" holds plain LIMEN\_* settings; "secrets" maps a<br/>variable name to a Secret Manager secret id, read at boot with the group's<br/>service account. Give control planes the foundation's "service\_account". | <pre>map(object({<br/>    component           = string<br/>    image               = string<br/>    network             = string<br/>    subnetwork          = string<br/>    machine_type        = optional(string, "e2-medium")<br/>    size                = optional(number, 3)<br/>    disk_size_gb        = optional(number, 30)<br/>    public_ip           = optional(bool, false)<br/>    service_account     = optional(string)<br/>    stop_timeout        = optional(number, 80)<br/>    environment         = optional(map(string), {})<br/>    secrets             = optional(map(string), {})<br/>    ingress_cidrs       = optional(list(string), [])<br/>    admin_ingress_cidrs = optional(list(string), [])<br/>  }))</pre> | n/a | yes |
| name | Prefix for every group and its resources, e.g. "limen-prod". With a group's key, at most 30 characters (service account names). | `string` | n/a | yes |
| project\_id | Google Cloud project for the instances. | `string` | n/a | yes |
| region | Region of the instance groups. Each spreads over its zones. | `string` | n/a | yes |
| boot\_image | Boot image: an Ubuntu or Debian one (the boot script uses apt), for the machine types' architecture. | `string` | `"ubuntu-os-cloud/ubuntu-2404-lts-amd64"` | no |
| internal\_ca | Pass { secret\_id = ... }: the secret for the internal CA certificate (the gcp-foundation module creates it). Control planes publish it there; proxies and workers wait for it. | <pre>object({<br/>    secret_id = string<br/>  })</pre> | `null` | no |
| labels | Labels added to every resource that takes them. | `map(string)` | `{}` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| groups | Per group: its settings, service account and instance group (for a load balancer's backend, port name "limen"). |
<!-- END_TF_DOCS -->
