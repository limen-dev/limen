# Discovering resources

Hosts, databases and clusters come and go, and writing them by hand doesn't survive autoscaling. Discovery finds them in your AWS accounts, and GKE and AKS clusters in Google Cloud projects and Azure subscriptions, **without ever granting access by itself** ([ADR-0027](../adr/0027-resource-discovery.md)).

> **Unverified against real AWS.** The parsers follow AWS's documented response shapes and are tested against a stand-in (`limen-testkit`'s `fake_aws`) that insists on signed, read-only calls, and in CI against the Moto AWS emulator (including the describe-only role below, except its EKS actions). An emulator is not AWS: tracked in #123.

## Connect a whole account

```sh
limen admin discovery connect aws --account 111122223333 \
  --worker-role arn:aws:iam::111122223333:role/limen-worker \
  --worker-label pool=prod-vpc --label-from-tag env
```

`gcp --project P --worker-service-account EMAIL` and `azure --subscription ID --worker-principal OBJECT_ID` do the same for the other clouds. It writes two files and calls nothing ([ADR-0058](../adr/0058-connect-a-cloud-account.md)):

1. `main.tf`: the read-only access. Read it, then apply it with Terraform, signed in to that account.
2. `discovery.yaml`: a discovery document with every source in every region. Add it to your policy.

Start the workers with `--discovery`. After the first scan, look at what was found and take it in:

```sh
limen admin discovery status
limen admin discovery accept --all                 # asks once; add --source rds or --document NAME to narrow it
```

`accept --all` takes new resources only. A *change* to one you already accepted still needs its own `accept <key>`. If nothing shows up, read the worker's log: that is where a role it can't use is reported for now.

## How it works

1. A **worker** with `--discovery` runs the `discovery` documents whose `worker_selector` matches its labels, every `interval` (default 5 minutes), using a **describe-only IAM role**. The control plane never calls your accounts.
2. The worker reports *facts* (an instance id, an address, the few tags the matcher uses). It doesn't choose names or labels.
3. The **control plane** builds the name and labels from the document and holds the result as **pending**: visible to admins, reachable by nobody.
4. An admin **accepts** it (console: *Resources → Discovered*; CLI: `limen admin discovery accept <key>`). It's then an ordinary resource: roles select it by labels, and access stays deny-by-default.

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
      ssh: { port: 22, address: private_ip }  # or private_dns
    - type: rds            # PostgreSQL and MySQL (Aurora through the cluster endpoint)
    - type: redshift
    - type: elasticache    # replication groups with a primary endpoint (not cluster mode)
    - type: eks
```

Limen also sets labels from checked facts, never from tags, and they win over any tag: `limen.io/discovered=true`, `limen.io/source`, `limen.io/region`, `limen.io/account`.

## GKE and AKS clusters

On Google Cloud and Azure, discovery finds Kubernetes clusters only so far ([ADR-0057](../adr/0057-google-cloud-and-azure.md) lists what comes next).

> **Unverified against real Google Cloud and Azure.** The requests and answers follow the vendors' documentation and are tested against a local stand-in (`limen-testkit`'s `fake_clouds`) only.

```yaml
kind: discovery
version: v1
metadata: { name: gcp-prod }
spec:
  provider: gcp
  accounts:                       # required: the projects to scan
    - project: acme-prod
      service_account: limen-discovery@acme-prod.iam.gserviceaccount.com   # optional
  regions: [europe-west1]         # its zonal clusters are included
  match:
    - type: gke
      labels_from_tags: [env]     # "tags" are the cluster's labels on Google Cloud
---
kind: discovery
version: v1
metadata: { name: azure-prod }
spec:
  provider: azure
  accounts:                       # required: the subscriptions to scan
    - subscription: 0a1b2c3d-0000-1111-2222-333344445555
  regions: [westeurope]
  match:
    - type: aks
      labels_from_tags: [env]
```

**The cluster name is the full one.** GKE names are unique only within a location and AKS names within a resource group, so `kubernetes.cluster_name` is `<project>/<location>/<name>` or `<subscription>/<resource group>/<name>` (the group in lower case). Start the cluster's worker with exactly that `--kube-cluster`.

## Virtual machines on Google Cloud and Azure

`type: gce` finds running Compute Engine instances and `type: azure_vm` running Azure virtual machines. They become `ssh` resources at their primary private address (`ssh.port` changes the port; `private_dns` is for EC2 only), named `<zone>/<name>` or `<resource group>/<name>` unless `name_template` says otherwise.

The worker refuses a host it can't verify, so a machine whose SSH host key isn't known **can't be accepted**, and the proposal says why. To make it known:

| | Turn on | Where the key comes from |
|---|---|---|
| Google Cloud | the metadata `enable-guest-attributes=TRUE`, before the machine boots | the guest agent publishes it as a guest attribute |
| Azure | boot diagnostics, on an image whose cloud-init prints the host keys (most Linux images) | the serial log |

Anyone with root on a machine can change what it publishes there, as on EC2: the key proves the machine is the one discovery saw, not that it is healthy. A serial log can hold whatever the machine printed; the worker reads at most 4 MB, keeps only the key, and logs nothing else. Keys are read for the first 100 machines of each scan.

## Databases on Google Cloud and Azure

`type: cloud_sql` and `alloydb` (Google Cloud) and `azure_database` (PostgreSQL and MySQL flexible servers) become `postgres` or `mysql` resources. The cloud can't say which identity each role uses or which CA to trust, so the matcher does, for everything it finds:

```yaml
  match:
    - type: cloud_sql
      login:
        tls_ca_file: /etc/limen/cloud-sql-ca.pem
        identities:
          limen_read: { service_account: limen-read@acme-prod.iam.gserviceaccount.com }
```

Until both are set, a database shows up with the reason and **can't be accepted**. The same goes for a Cloud SQL instance whose certificate doesn't carry its host name. With identity sign-in off on the server, the resource uses passwords, as RDS does. See [databases](databases.md#google-cloud-and-azure).

## Caches and brokers on Google Cloud and Azure

| `type` | Finds | Becomes |
|---|---|---|
| `memorystore` | Memorystore for Valkey and for Redis | `redis` |
| `managed_kafka` | Managed Service for Apache Kafka | `kafka` |
| `azure_redis` | Azure Managed Redis, Azure Cache for Redis | `redis` |
| `event_hubs` | Event Hubs namespaces, except the Basic tier | `kafka` |

Set `login.identities` as for databases, with the Redis or Kafka user names your roles use; the CA comes from the worker's `--redis-ca-file` and `--broker-ca-file`. These can't be accepted as they are, and the proposal says why:

- a cache in cluster mode, which Limen doesn't support (this is Azure Managed Redis' default policy), with authorization off, or with identity sign-in but no TLS;
- a Managed Kafka cluster whose answer has no bootstrap address. Google's reference doesn't list that field, so this may be every cluster: copy the address from the console and write the resource by hand.

Memorystore for Redis Cluster is not read, since only cluster mode exists there.

## Identity on Google Cloud and Azure

The worker uses the identity it runs as; key files are not supported.

| | Where the token comes from | What to grant |
|---|---|---|
| Google Cloud | the metadata server: Compute Engine, or GKE with Workload Identity Federation | `compute.instances.list`, `compute.instances.getGuestAttributes`, `container.clusters.list`, `cloudsql.instances.list`, `alloydb.instances.list`, `memorystore.instances.list`, `redis.instances.list`, `managedkafka.clusters.list` and `managedkafka.locations.list` on each project, for the sources you use, in a custom role (`roles/container.clusterViewer` has it too, but also lets the holder connect to clusters). With `service_account`, grant it to that account, and give the worker's identity `roles/iam.serviceAccountTokenCreator` on that account only |
| Azure | AKS workload identity when the pod has it, else the VM's managed identity (`AZURE_CLIENT_ID` picks a user-assigned one) | `Microsoft.Compute/virtualMachines/read`, `Microsoft.Compute/virtualMachines/retrieveBootDiagnosticsData/action`, `Microsoft.Network/networkInterfaces/read`, `Microsoft.ContainerService/managedClusters/read`, `Microsoft.DBforPostgreSQL/flexibleServers/read`, `Microsoft.DBforMySQL/flexibleServers/read`, `Microsoft.Cache/redis/read`, `Microsoft.Cache/redisEnterprise/read`, `Microsoft.Cache/redisEnterprise/databases/read` and `Microsoft.EventHub/namespaces/read` on each subscription (a custom role; `Reader` covers all but the boot diagnostics, so machines would have no host key) |

In the Helm chart, set `discovery: true` on the worker group and annotate its `serviceAccount`: `iam.gke.io/gcp-service-account: <account>` on GKE, or `azure.workload.identity/client-id: <client id>` on AKS, which also needs `podLabels: { azure.workload.identity/use: "true" }`.

If the worker may not use `service_account`, the scan fails. It never falls back to its own identity.

Upgrade the control plane and every worker before adding one of these documents: older versions don't know these providers and reject the policy.

## Tag injection

Anyone who can write an EC2 tag could try to steer a resource into a role's selector. So:

- Only tags in `labels_from_tags` become labels, and values must be printable ASCII.
- A **new resource, and any change to an accepted resource's name, labels or target, waits** as pending while the *accepted* values stay in force. Only label keys in `auto_accept` change without an admin (never the name or target), and the change is audited either way (`resource.relabel`).
- `limen policy` warns (and `apply` prints) when a role selects on a label that comes from a tag.
- A report can only add things inside the document's accounts, regions, tag filter and sources; the rest is dropped and counted.
- A worker the document's `worker_selector` doesn't name can't report for it.

## Lifecycle

A resource seen, then missing from `stale_after_cycles` **complete** scans, becomes **stale**: new sessions are refused (fail closed). A scan that failed partway proves nothing about what's missing, so it counts nothing. Stale for `remove_after` with no open session, it is removed; if it reappears it returns as accepted. Removing the discovery document removes its resources from policy at once.

## SSH hosts need a host key

`DescribeInstances` returns no host keys, and the worker refuses hosts it can't verify. For EC2, the worker reads each instance's **console output** (`ec2:GetConsoleOutput`), where cloud-init prints its public host keys, and pins the best one (ed25519, then ECDSA). If the image prints none, the resource shows *host key not known* and **can't be accepted**.

## IAM (AWS)

Create one role per account that your workers can assume. `deploy/terraform/modules/discovery` does it (inputs: the worker role ARNs, the `sources`, an optional `external_id`; outputs: `role_arn` for the document and a policy for cross-account workers), and `examples/complete` shows it wired to a worker group with `discovery = true` (sets `LIMEN_DISCOVERY`). On Kubernetes set `discovery: true` and `serviceAccount.annotations` (the IRSA role) on a worker group in the Helm chart. The module is unverified until it has run against a real account (#123). It only reads:

| Source | Actions |
|---|---|
| ec2 | `ec2:DescribeInstances`, `ec2:GetConsoleOutput` |
| rds | `rds:DescribeDBInstances`, `rds:DescribeDBClusters`, `rds:ListTagsForResource` |
| redshift | `redshift:DescribeClusters` |
| elasticache | `elasticache:DescribeReplicationGroups`, `elasticache:ListTagsForResource` |
| eks | `eks:ListClusters`, `eks:DescribeCluster` |

Also `ec2:DescribeRegions`, for `regions: [all]`, and `sts:GetCallerIdentity`.

Grant only the sources your `match` list uses, on resource `*` (describe calls can't be scoped). No `iam:PassRole`, nothing that reads or writes data. Trust only the roles your workers run as, optionally with an `sts:ExternalId`, and put the role's ARN in `role_arn`.

## Operating

- CLI: `limen admin discovery status [--state pending|accepted|stale|changed]`, `accept`, `reject`.
- Both also show what the last scan **couldn't read** and why: a role that can't be assumed, a missing permission, an API that is off. Resources already known stay as they are until a scan works again.
- Console: **Connect a cloud account** gives the same two files as the CLI, and **Accept several new resources** reviews the ticked ones together.
- Events: `resource.discovered`, `resource.relabel`, `resource.review`, `resource.stale`. Each has `origin: discovered`.
- Resources written in policy leave `resource.created` and `resource.deleted` (`origin: static`), so one search shows both kinds appearing and going. A resource's page links to this history; on the CLI, `limen audit search 'kind:resource.created'` and `'kind:resource.deleted'` show it (kinds are exact there, no `*`). A discovered resource that an admin had accepted also leaves `resource.deleted` when the stale sweep removes it (ADR-0056).
- Metrics: `limen_discovery_scans_total`, `limen_discovered_resources{state}`, `limen_discovered_resources_new_total`.
- Worker flags: `--discovery`; `--discovery-endpoint-url` for a stand-in in development.

**Accepting is bound to what you saw.** The console sends a digest of the name, kind, labels and target on screen with **Accept**. If a scan changed the proposal meanwhile (say a tag was edited), the accept is refused with "it changed since you looked". A scope with more than 50 pages of results is reported as failed, not complete, so nothing in it is wrongly marked stale.
