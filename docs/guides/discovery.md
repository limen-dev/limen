# Discovering resources

Hosts, databases and clusters come and go, and writing them by hand doesn't survive autoscaling. Discovery finds them in your AWS accounts, Google Cloud projects and Azure subscriptions, **without ever granting access by itself** ([ADR-0027](../adr/0027-resource-discovery.md)).

> **Unverified against real clouds**: tested against local stand-ins only.

## Connect a whole account

```sh
limen admin connect aws   --account ID      --worker-role ARN
limen admin connect gcp   --project ID      --worker-service-account EMAIL
limen admin connect azure --subscription ID --worker-principal OBJECT_ID
```

It writes two files and calls nothing ([ADR-0058](../adr/0058-connect-a-cloud-account.md)):

1. `main.tf`: the read-only access. Read it, then apply it with Terraform, signed in to that account.
2. `discovery.yaml`: a discovery document with every source in every region. Add it to your policy: commit it with the rest, or `limen admin apply discovery.yaml --source NAME`, where `NAME` is the document's. Applied alone without `--source`, it replaces the rest of the policy you applied from files.

Start the workers with `--discovery`. After the first scan, look at what was found and take it in:

```sh
limen admin discovery status
limen admin discovery accept --all                 # asks once; add --source rds or --document NAME to narrow it
```

`accept --all` takes new resources only. A *change* to one you already accepted still needs its own `accept <key>`. If nothing shows up, `status` and the console say what the last scan couldn't read, and why.

## How it works

1. A **worker** with `--discovery` runs the `discovery` documents whose `worker_selector` matches its labels, every `interval` (default 5 minutes), with **read-only access**. The control plane never calls your accounts.
2. The worker reports *facts* (an instance id, an address, the few tags the matcher uses). It doesn't choose names or labels.
3. The **control plane** builds the name and labels from the document and holds the result as **pending**: visible to admins, reachable by nobody.
4. An admin **accepts** it (console: *Administration → Cloud accounts*; CLI: `limen admin discovery accept <key>`). It's then an ordinary resource: roles select it by labels, and access stays deny-by-default.

## The document

```yaml
kind: discovery
version: v1
metadata: { name: aws-prod }
spec:
  provider: aws
  accounts:                                   # empty = the worker's own account
    - role_arn: arn:aws:iam::111122223333:role/limen-discovery
  regions: [eu-west-1]                        # or [all]: every region the account has enabled
  interval: 5m                                # at least 1m
  worker_selector: { pool: prod-vpc }         # who runs it, and who serves what it finds
  auto_accept: [team]                         # label keys whose *changes* need no admin
  stale_after_cycles: 3
  remove_after: 7d
  match:
    - type: ec2
      tags: { limen/managed: ["true"] }       # server-side and client-side filter
      name_template: "{{ tag.Name }}"         # {{ id }} {{ region }} {{ account }} {{ tag.X }}
      labels_from_tags: [env, team]           # ONLY these tags become labels
      labels: { source: aws }
```

Limen also sets labels from checked facts, never from tags, and they win over any tag: `limen.io/discovered=true`, `limen.io/source`, `limen.io/region`, `limen.io/account`.

## What it finds

| `type` | Finds | Becomes |
|---|---|---|
| **[AWS](cloud-aws.md#connect-an-account)**, `provider: aws` | | |
| `ec2` | EC2 instances | `ssh` |
| `rds` | RDS and Aurora, PostgreSQL and MySQL | `postgres`, `mysql` |
| `redshift` | Redshift clusters | `redshift` |
| `elasticache` | ElastiCache replication groups | `redis` |
| `eks` | EKS clusters | `kubernetes` |
| **[Google Cloud](cloud-google.md#connect-an-account)**, `provider: gcp` | | |
| `gce` | Compute Engine instances | `ssh` |
| `cloud_sql`, `alloydb` | Cloud SQL, AlloyDB | `postgres`, `mysql` |
| `memorystore` | Memorystore for Valkey and for Redis | `redis` |
| `managed_kafka` | Managed Service for Apache Kafka | `kafka` |
| `gke` | GKE clusters | `kubernetes` |
| **[Azure](cloud-azure.md#connect-an-account)**, `provider: azure` | | |
| `azure_vm` | Virtual machines | `ssh` |
| `azure_database` | PostgreSQL and MySQL flexible servers | `postgres`, `mysql` |
| `azure_redis` | Azure Managed Redis, Azure Cache for Redis | `redis` |
| `event_hubs` | Event Hubs namespaces, except the Basic tier | `kafka` |
| `aks` | AKS clusters | `kubernetes` |

The provider pages have the permissions to grant and what each type needs before it can be accepted.

## Tag injection

Anyone who can write a tag in the cloud could try to steer a resource into a role's selector. So:

- Only tags in `labels_from_tags` become labels, and values must be printable ASCII.
- A **new resource, and any change to an accepted resource's name, labels or target, waits** as pending while the *accepted* values stay in force. Only label keys in `auto_accept` change without an admin (never the name or target), and the change is audited either way (`resource.relabel`).
- `limen policy` warns (and `apply` prints) when a role selects on a label that comes from a tag.
- A report can only add things inside the document's accounts, regions, tag filter and sources; the rest is dropped and counted.
- A worker the document's `worker_selector` doesn't name can't report for it.

## Lifecycle

A resource seen, then missing from `stale_after_cycles` **complete** scans, becomes **stale**: new sessions are refused (fail closed). A scan that failed partway proves nothing about what's missing, so it counts nothing. Stale for `remove_after` with no open session, it is removed; if it reappears it returns as accepted. Removing the discovery document removes its resources from policy at once.

## SSH hosts need a host key

The worker refuses hosts it can't verify, so a machine whose SSH host key isn't known shows *host key not known* and **can't be accepted**: the console says so where Accept would be, with what to change in the cloud, and the next scan that reads the key makes it acceptable. Each cloud publishes the key differently: [EC2](cloud-aws.md#virtual-machines) in the console output, [Compute Engine](cloud-google.md#virtual-machines) as a guest attribute, [Azure](cloud-azure.md#virtual-machines) in the serial log.

Anyone with root on a machine can change what it publishes there: the key proves the machine is the one discovery saw, not that it is healthy.

## Operating

- CLI: `limen admin discovery status [--state pending|accepted|stale|changed]`, `accept`, `reject`.
- Both also show what the last scan **couldn't read** and why: a role that can't be assumed, a missing permission, an API that is off. Resources already known stay as they are until a scan works again.
- Both name the provider and service of each resource.
- Console: **Administration → Cloud accounts** lists each account with its last scan and how much waits for review. **Connect an account** asks for the account and your workers' identity, with where to find each, then gives the same two files as the CLI to copy or download, the matching `limen admin connect` command, and **Add to policy**, which saves the document, owned by the console.
- An account's page has what was found there, in tabs: **To review** (new, and changes to accepted ones), **Accepted**, **Rejected** and **Gone from the cloud**. Only what waits has Accept and Reject; **Accept several new resources** reviews the ticked ones together. A rejected resource stays rejected through later scans, and its tab has **Accept instead** for a change of mind.
- Events: `resource.discovered`, `resource.relabel`, `resource.review`, `resource.stale`. Each has `origin: discovered`.
- Resources written in policy leave `resource.created` and `resource.deleted` (`origin: static`), so one search shows both kinds appearing and going. A resource's page links to this history; on the CLI, `limen audit search 'kind:resource.created'` and `'kind:resource.deleted'` show it (kinds are exact there, no `*`). A discovered resource that an admin had accepted also leaves `resource.deleted` when the stale sweep removes it (ADR-0056).
- Metrics: `limen_discovery_scans_total`, `limen_discovered_resources{state}`, `limen_discovered_resources_new_total`.
- Worker flags: `--discovery`; `--discovery-endpoint-url` for a stand-in in development.

**Accepting is bound to what you saw.** The console sends a digest of the name, kind, labels and target on screen with **Accept**. If a scan changed the proposal meanwhile (say a tag was edited), the accept is refused with "it changed since you looked". A scope with more than 50 pages of results is reported as failed, not complete, so nothing in it is wrongly marked stale.
