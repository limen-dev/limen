# Azure

How Limen works with each Azure service, and how to run it there.

> **Unverified:** tested with local stand-ins, not real Azure.

## Connect an account

```sh
limen admin connect azure --subscription 0a1b2c3d-0000-1111-2222-333344445555 \
  --worker-principal 0a1b2c3d-0000-1111-2222-333344445556 \
  --worker-label pool=prod --label-from-tag env
```

`--worker-principal` is the object id of the managed identity the workers run as. Apply the `main.tf` it writes, add `discovery.yaml` to your policy, and start the workers with `--discovery`. Written by hand, the document is:

```yaml
kind: discovery
version: v1
metadata: { name: azure-prod }
spec:
  provider: azure
  accounts:                       # required: the subscriptions to scan
    - subscription: 0a1b2c3d-0000-1111-2222-333344445555
  regions: [westeurope]           # or [all]
  match:
    - type: azure_vm
    - type: aks
      labels_from_tags: [env]
    - type: azure_database        # needs `login`, see Databases
    - type: azure_redis
    - type: event_hubs
```

Every field is in [discover resources](discovery.md#the-document).

### Permissions

The worker uses AKS workload identity when the pod has it, else the virtual machine's managed identity (`AZURE_CLIENT_ID` picks a user-assigned one). In a custom role on each subscription, grant what your sources need:

| Source | Actions |
|---|---|
| `azure_vm` | `Microsoft.Compute/virtualMachines/read`, `Microsoft.Compute/virtualMachines/retrieveBootDiagnosticsData/action`, `Microsoft.Network/networkInterfaces/read` |
| `aks` | `Microsoft.ContainerService/managedClusters/read` |
| `azure_database` | `Microsoft.DBforPostgreSQL/flexibleServers/read`, `Microsoft.DBforMySQL/flexibleServers/read` |
| `azure_redis` | `Microsoft.Cache/redis/read`, `Microsoft.Cache/redisEnterprise/read`, `Microsoft.Cache/redisEnterprise/databases/read` |
| `event_hubs` | `Microsoft.EventHub/namespaces/read` |

`Reader` covers all but the boot diagnostics, so machines would have no host key.

In the Helm chart, set `discovery: true` on the worker group, the annotation `azure.workload.identity/client-id: <client id>` on its `serviceAccount`, and `podLabels: { azure.workload.identity/use: "true" }`.

## Virtual machines

`type: azure_vm` finds running machines. Turn on boot diagnostics, so that the worker can read the SSH host key from the serial log. Without the key a machine [can't be accepted](discovery.md#ssh-hosts-need-a-host-key). Each scan reads the keys of the first 100 machines.

## Kubernetes

AKS works like [any cluster](kubernetes.md#add-a-cluster). The worker runs inside it and needs no Azure identity for access. `type: aks` finds clusters, and names each `<subscription>/<resource group>/<name>`, with the group in lower case: start its worker with exactly that as `--kube-cluster`.

## Databases

Azure Database for PostgreSQL and MySQL (flexible server). Each `limen_*` role has a user-assigned managed identity of its own, and a role without one is refused:

```yaml
spec:
  postgres:
    endpoint: "orders.postgres.database.azure.com:5432"
    cloud: azure
    tls_ca_file: /etc/limen/azure-ca.pem
    identities:
      limen_read: { client_id: 0a1b..., object_id: 9f8e... }
```

| | |
|---|---|
| Turn on | Microsoft Entra authentication |
| Give the worker | each managed identity, assigned to its virtual machine or federated with its AKS service account |
| Give the identity | nothing in Azure |
| Database user | the role's own name, such as `limen_read` |
| Who creates the user | role bootstrap, signed in as an Entra administrator (`admin_user` and `admin_identity`) |

**The MySQL bootstrap has never run.** The PostgreSQL one ran only against a local server.

**With discovery,** say which identities and CA to use for everything it finds. Until you do, a database can't be accepted:

```yaml
  match:
    - type: azure_database
      login:
        tls_ca_file: /etc/limen/azure-ca.pem
        identities:
          limen_read: { client_id: 0a1b..., object_id: 9f8e... }
```

## Redis and Valkey

Azure Managed Redis, or Azure Cache for Redis with Entra on:

```yaml
spec:
  redis:
    endpoint: "cache-prod.westeurope.redis.azure.net:10000"
    region: westeurope
    cloud: azure
    identities:
      read: { client_id: 0a1b2c3d-0000-1111-2222-333344445555, object_id: 0a1b2c3d-0000-1111-2222-333344445556 }
```

- Give the managed identity's object id an access policy on the cache, and assign the identity to the worker.
- `tls` must be on, and `--redis-ca-file` must hold the CA that signs the server's certificate.

`type: azure_redis` finds both; set `login.identities` as for databases. **Cluster mode isn't supported, and it is the default for Azure Managed Redis.**

## Kafka

Event Hubs, through its Kafka endpoint:

```yaml
spec:
  kafka:
    endpoint: "acme-events.servicebus.windows.net:9093"
    region: westeurope
    cloud: azure
    identities:
      consumer: { client_id: 0a1b2c3d-0000-1111-2222-333344445555, object_id: 0a1b2c3d-0000-1111-2222-333344445556 }
```

Give the managed identity `Azure Event Hubs Data Receiver` or `Data Sender` on the namespace, and assign it to the worker. The `endpoint` must be a namespace's own address. Leave `sasl` out, since setting it turns identity sign-in off, and keep `tls` on. The rest is in the [Kafka guide](messaging.md#add-a-broker).

`type: event_hubs` finds namespaces, except in the Basic tier, which has no Kafka endpoint.

## CA keys

With `--ca-backend azure-key-vault`:

```sh
for ca in internal user ssh-user ssh-host; do
  az keyvault key create --vault-name VAULT --name "$ca-ca" --kty EC --curve P-256 --ops sign verify --query key.kid -o tsv
done
```

This prints each key's URL for its [setting](ca-keys.md). Use a vault for Limen alone, with purge protection on and Azure RBAC, and give the control plane's managed identity a custom role with only `Microsoft.KeyVault/vaults/keys/read` and `Microsoft.KeyVault/vaults/keys/sign/action`.

On AKS, the control plane needs the annotation `azure.workload.identity/client-id` on its service account and `podLabels: { azure.workload.identity/use: "true" }`, or it has no identity.

## Audit storage

For `--audit-azure-container`, as `<storage account>/<container>`:

1. Create a storage account used for nothing else, with public access and shared-key access off, and a container with a **container-level** time-based retention policy. Lock it once you are sure of the period.
2. Give the control plane's managed identity `Storage Blob Data Contributor` on that container, or a custom role with only blob read, write and list.
3. Set up read access for [`limen audit verify`](../runbooks/audit-verify.md).

To chart it, use the Grafana dashboards on [Synapse serverless SQL](../../deploy/grafana/README.md#production-on-azure-synapse-serverless-sql).

## Deploy Limen

Read [deploy](deploy.md) first. The Terraform modules have never been applied to a real subscription:

| Module | Creates |
|---|---|
| `azure-foundation` | PostgreSQL flexible server, Key Vault keys and secrets, the audit storage account, the control plane's managed identity |
| `azure-instances` | Limen on virtual machines |
| `azure-identities` | a managed identity for each database, Redis and Kafka user |

- **On AKS** (with workload identity), set `aks` on the foundation and follow the [Kubernetes steps](deploy.md#on-kubernetes). Its `helm_values` output sets the CA keys, the audit store, the service account annotation and the pod label.
- **On virtual machines**, use `azure-instances`.
- The network, the cluster and the load balancers are yours. The load balancer in front of a proxy must pass TCP through.
