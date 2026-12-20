# Azure

How Limen works with Azure. The [other clouds](cloud.md) have the same sections. General behaviour, such as what is audited, is in each service's own guide.

> **Unverified against real Azure**: tested against local stand-ins only.

## Connect an account

```sh
limen admin discovery connect azure --subscription 0a1b2c3d-0000-1111-2222-333344445555 \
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

The other fields are in [discovering resources](discovery.md#the-document). Upgrade the control plane and every worker before you add the document: older versions don't know this provider and reject the policy.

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

`type: azure_vm` finds running machines, as `ssh` resources at their primary private address (`ssh.port` changes the port), named `<resource group>/<name>` unless `name_template` says otherwise.

A machine whose host key isn't known [can't be accepted](discovery.md#ssh-hosts-need-a-host-key). Turn on boot diagnostics, on an image whose cloud-init prints the host keys (most Linux images): the worker reads them from the serial log. That log can hold whatever the machine printed; the worker reads at most 4 MB, keeps only the key, and logs nothing else. Keys are read for the first 100 machines of each scan.

## Kubernetes

AKS works like [any cluster](kubernetes.md#as-an-operator): the worker runs inside it and needs no Azure identity for access. Limen's groups are bound with Kubernetes RBAC; permissions given through Azure RBAC don't apply to them. Private clusters need nothing more.

`type: aks` finds clusters. **The cluster name is the full one**, `<subscription>/<resource group>/<name>` with the group in lower case, because AKS names are unique only within a resource group. Start the cluster's worker with exactly that `--kube-cluster`.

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

Role bootstrap also grants and repairs privileges. A role that exists but belongs to another identity is reported, not changed. A token is never sent without verified TLS.

Bootstrap is tested against a local PostgreSQL with Azure's two functions stubbed. **The MySQL statements have not run anywhere.**

**Discovery.** The cloud can't say which identity each role uses or which CA to trust, so the matcher does, for everything it finds. Until both are set, a database shows up with the reason and can't be accepted:

```yaml
  match:
    - type: azure_database
      login:
        tls_ca_file: /etc/limen/azure-ca.pem
        identities:
          limen_read: { client_id: 0a1b..., object_id: 9f8e... }
```

With Entra sign-in off on the server, the resource uses passwords.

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
- Tokens expire, so the worker logs in again at least three minutes before.
- `tls` must be on, and `--redis-ca-file` must hold the CA that signs the server's certificate.

`type: azure_redis` finds both; set `login.identities` as for databases. A cache in cluster mode can't be accepted, and that is Azure Managed Redis' default policy. Nor can one with authorization off, or with identity sign-in but no TLS.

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

Give the managed identity `Azure Event Hubs Data Receiver` or `Data Sender` on the namespace, and assign it to the worker. The `endpoint` must be a namespace's own address. Leave `sasl` out, since setting it turns identity sign-in off, and keep `tls` on. The rest is in the [Kafka guide](messaging.md#kafka).

`type: event_hubs` finds namespaces, except in the Basic tier, which has no Kafka endpoint.

## CA keys

`--ca-backend azure-key-vault`:

```sh
for ca in internal user ssh-user ssh-host; do
  az keyvault key create --vault-name VAULT --name "$ca-ca" --kty EC --curve P-256 --ops sign verify --query key.kid -o tsv
done
```

The command prints each key's URL with its version. Use a vault for Limen alone, with purge protection on and Azure RBAC, and give the control plane's managed identity a custom role with only `Microsoft.KeyVault/vaults/keys/read` and `Microsoft.KeyVault/vaults/keys/sign/action`. The built-in `Key Vault Crypto User` role works too, but allows more.

On AKS, the control plane needs the annotation `azure.workload.identity/client-id` on its service account and `podLabels: { azure.workload.identity/use: "true" }`, or it has no identity.

## Audit storage

`--audit-azure-container`, as `<storage account>/<container>`:

1. Create a storage account used for nothing else, with public access and shared-key access off, and a container with a **container-level** time-based retention policy. Lock it once you are sure of the period.
2. Give the control plane's managed identity `Storage Blob Data Contributor` on that container, or a custom role with only blob read, write and list. The retention policy is what stops changes.
3. Set up read access for [`limen audit verify`](../runbooks/audit-verify.md).

What is stored is in [audit storage](audit-storage.md); the dashboards use [Synapse serverless SQL](../../deploy/grafana/README.md#production-on-azure-synapse-serverless-sql).

## Deploy Limen

Read [deploying Limen](deploy.md) first. The Terraform modules were planned against a mocked provider, never applied:

| Module | Creates |
|---|---|
| `azure-foundation` | PostgreSQL flexible server, Key Vault keys and secrets, the audit storage account, the control plane's managed identity |
| `azure-instances` | Limen on virtual machines |
| `azure-identities` | a managed identity for each database, Redis and Kafka user |

- **On AKS** (with workload identity), set `aks` on the foundation and follow the [Kubernetes steps](deploy.md#on-kubernetes). Its `helm_values` output sets the CA keys, the audit store, the service account annotation and the pod label.
- **On virtual machines**, use `azure-instances`.
- The network, the cluster and the load balancers are yours. The load balancer in front of a proxy must pass TCP through.
