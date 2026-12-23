# Discover resources

Limen can find the machines, databases and clusters in your cloud accounts. **Finding one gives nobody access**: it waits until an admin accepts it, and your roles still decide who gets in.

> **Unverified:** tested with local stand-ins, not real clouds.

## Connect an account

```sh
limen admin connect aws   --account ID      --worker-role ARN
limen admin connect gcp   --project ID      --worker-service-account EMAIL
limen admin connect azure --subscription ID --worker-principal OBJECT_ID
```

This changes nothing. It writes two files:

1. **`main.tf`**, read-only access for your workers. Read it, then apply it with Terraform in that account.
2. **`discovery.yaml`**, which says what to look for. Commit it with your policy, or apply it alone with `limen admin apply discovery.yaml --source NAME`. **Without `--source`, it replaces the policy you applied from files.**

Then start the workers with `--discovery`. The console does the same under **Cloud accounts → Connect an account**.

## Accept what it finds

```sh
limen admin discovery status
limen admin discovery accept <key>
limen admin discovery accept --all       # new resources only; asks once
limen admin discovery reject <key>
```

Or review them under **Cloud accounts** in the console. If something is missing, `status` says what the last scan couldn't read, and why.

## The document

```yaml
kind: discovery
version: v1
metadata: { name: aws-prod }
spec:
  provider: aws                               # aws | gcp | azure
  accounts:
    - role_arn: arn:aws:iam::111122223333:role/limen-discovery
  regions: [eu-west-1]                        # or [all]
  worker_selector: { pool: prod-vpc }         # who scans, and who serves what is found
  match:
    - type: ec2
      tags: { limen/managed: ["true"] }       # only these
      name_template: "{{ tag.Name }}"         # also {{ id }}, {{ region }}, {{ account }}
      labels_from_tags: [env, team]           # only these tags become labels
      labels: { source: aws }
```

| Field | Default | Meaning |
|---|---|---|
| `interval` | `5m` | How often to scan, at least `1m` |
| `auto_accept` | none | Label keys that may change without an admin |
| `stale_after_cycles` | 3 | Refuse new sessions after this many scans without it |
| `remove_after` | `7d` | Then remove it after this long |

`accounts` differs by cloud: see [AWS](cloud-aws.md#connect-an-account), [Google Cloud](cloud-google.md#connect-an-account) and [Azure](cloud-azure.md#connect-an-account), which also list the permissions.

**Deleting the document removes everything it found from your policy at once.** Nobody can reach those resources until you put it back.

Before you add a Google Cloud or Azure document, upgrade the control plane and every worker. Versions that don't know the provider refuse the whole policy.

## What it finds

| Provider | Types |
|---|---|
| `aws` | `ec2`, `rds`, `redshift`, `elasticache`, `eks` |
| `gcp` | `gce`, `cloud_sql`, `alloydb`, `memorystore`, `managed_kafka`, `gke` |
| `azure` | `azure_vm`, `azure_database`, `azure_redis`, `event_hubs`, `aks` |

## Be careful with tags

Anyone who can edit a tag in your cloud could try to move a machine into a role's reach. So only the tags you list become labels, and a change to an accepted resource waits for an admin. **Don't put a label in `auto_accept` if a role selects on it.**

Limen also adds labels of its own that tags can't change: `limen.io/discovered`, `limen.io/source`, `limen.io/region` and `limen.io/account`.

## SSH hosts need a host key

A machine whose host key isn't known can't be accepted. Each cloud publishes it differently: see [EC2](cloud-aws.md#virtual-machines), [Compute Engine](cloud-google.md#virtual-machines) and [Azure](cloud-azure.md#virtual-machines).
