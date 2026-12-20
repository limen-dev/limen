# Google Cloud

How Limen works with Google Cloud. The [other clouds](cloud.md) have the same sections. General behaviour, such as what is audited, is in each service's own guide.

> **Unverified against real Google Cloud**: tested against local stand-ins only.

## Connect an account

```sh
limen admin discovery connect gcp --project acme-prod \
  --worker-service-account limen-worker@acme-prod.iam.gserviceaccount.com \
  --worker-label pool=prod --label-from-tag env
```

Apply the `main.tf` it writes, add `discovery.yaml` to your policy, and start the workers with `--discovery`. Written by hand, the document is:

```yaml
kind: discovery
version: v1
metadata: { name: gcp-prod }
spec:
  provider: gcp
  accounts:                       # required: the projects to scan
    - project: acme-prod
      service_account: limen-discovery@acme-prod.iam.gserviceaccount.com   # optional
  regions: [europe-west1]         # or [all]. Its zones are included
  match:
    - type: gce
    - type: gke
      labels_from_tags: [env]     # "tags" are labels on Google Cloud
    - type: cloud_sql             # these two need `login`, see Databases
    - type: alloydb
    - type: memorystore
    - type: managed_kafka
```

The other fields are in [discovering resources](discovery.md#the-document). Upgrade the control plane and every worker before you add the document: older versions don't know this provider and reject the policy.

### Permissions

The worker uses the identity it runs as, from the metadata server: Compute Engine, or GKE with Workload Identity Federation. In a custom role on each project, grant what your sources need:

| Source | Permissions |
|---|---|
| `gce` | `compute.instances.list`, `compute.instances.getGuestAttributes` |
| `gke` | `container.clusters.list` |
| `cloud_sql` | `cloudsql.instances.list` |
| `alloydb` | `alloydb.instances.list` |
| `memorystore` | `memorystore.instances.list`, `redis.instances.list` |
| `managed_kafka` | `managedkafka.clusters.list`, `managedkafka.locations.list` |

`roles/container.clusterViewer` has the GKE one too, but also lets the holder connect to clusters. With `service_account`, grant the role to that account, and give the worker's identity `roles/iam.serviceAccountTokenCreator` on that account only. If the worker may not use it, the scan fails; it never falls back to its own identity.

In the Helm chart, set `discovery: true` on the worker group and the annotation `iam.gke.io/gcp-service-account: <account>` on its `serviceAccount`.

## Virtual machines

`type: gce` finds running instances, as `ssh` resources at their primary private address (`ssh.port` changes the port), named `<zone>/<name>` unless `name_template` says otherwise.

A machine whose host key isn't known [can't be accepted](discovery.md#ssh-hosts-need-a-host-key). Set the metadata `enable-guest-attributes=TRUE` before the machine boots, and the guest agent publishes the key as a guest attribute. Keys are read for the first 100 machines of each scan.

## Kubernetes

GKE works like [any cluster](kubernetes.md#as-an-operator): the worker runs inside it and needs no Google identity for access. Limen's groups are bound with Kubernetes RBAC; permissions given through Google IAM don't apply to them. Private clusters need nothing more.

`type: gke` finds clusters. **The cluster name is the full one**, `<project>/<location>/<name>`, because GKE names are unique only within a location. Start the cluster's worker with exactly that `--kube-cluster`.

## Databases

Cloud SQL and AlloyDB, for PostgreSQL and MySQL. Each `limen_*` role has a service account of its own, and a role without one is refused:

```yaml
spec:
  postgres:
    endpoint: "abc.def.europe-west1.sql.goog:5432"
    cloud: gcp
    tls_ca_file: /etc/limen/cloud-sql-ca.pem
    identities:
      limen_read: { service_account: limen-read@acme-prod.iam.gserviceaccount.com }
```

| | |
|---|---|
| Turn on | the flag `cloudsql.iam_authentication` (MySQL: `cloudsql_iam_authentication`; AlloyDB: `alloydb.iam_authentication`) |
| Give the worker | `roles/iam.serviceAccountTokenCreator` on each of those accounts, never on the project |
| Give the account | `roles/cloudsql.instanceUser`, or `roles/alloydb.databaseUser` |
| Database user | the account's email without `.gserviceaccount.com`; on MySQL the part before `@`. The name must start with `limen-` |
| Who creates the user | you, with Terraform or `gcloud sql users create --type=cloud_iam_service_account`: only Google's API can |

Role bootstrap then grants and repairs privileges as on AWS. The admin can be a password login or `admin_identity`.

**The server's certificate must carry its host name.** Cloud SQL's default per-instance CA doesn't do that; use a shared or customer-managed CA (`serverCaMode`). A token is never sent without verified TLS.

**Discovery.** The cloud can't say which identity each role uses or which CA to trust, so the matcher does, for everything it finds. Until both are set, a database shows up with the reason and can't be accepted:

```yaml
  match:
    - type: cloud_sql
      login:
        tls_ca_file: /etc/limen/cloud-sql-ca.pem
        identities:
          limen_read: { service_account: limen-read@acme-prod.iam.gserviceaccount.com }
```

With identity sign-in off on the server, the resource uses passwords.

## Redis and Valkey

```yaml
spec:
  redis:
    endpoint: "10.0.0.9:6379"
    region: europe-west1
    cloud: gcp
    identities:
      read: { service_account: cache-read@acme-prod.iam.gserviceaccount.com }
```

- **Memorystore for Valkey** needs IAM authorization on. Grant `roles/memorystore.dbConnectionUser` to the mapped account, and `roles/iam.serviceAccountTokenCreator` on that account to the worker.
- **Memorystore for Redis** has no IAM sign-in: use `iam_auth: false` and the credentials file, with the user `default`.
- **Every identity logs in as the same Redis user**, so the server can't tell a reader from a writer. Limen's `deny_commands` and `keys` are the only limits.
- `tls` must be on, and `--redis-ca-file` must hold the CA that signs the server's certificate.

`type: memorystore` finds both; set `login.identities` as for databases. A cache in cluster mode, with authorization off, or with identity sign-in but no TLS can't be accepted. Memorystore for Redis Cluster is not read, since only cluster mode exists there.

## Kafka

Managed Service for Apache Kafka:

```yaml
spec:
  kafka:
    endpoint: "bootstrap.events.europe-west1.managedkafka.acme-prod.cloud.goog:9092"
    region: europe-west1
    cloud: gcp
    identities:
      consumer: { service_account: events-app@acme-prod.iam.gserviceaccount.com }
```

Copy the endpoint from the Google Cloud console. Grant the account `roles/managedkafka.client`, and the worker `roles/iam.serviceAccountTokenCreator` on it. Managed Kafka's own ACLs still apply. Leave `sasl` out, since setting it turns identity sign-in off, and keep `tls` on. The rest is in the [Kafka guide](messaging.md#kafka).

`type: managed_kafka` finds clusters, but one whose answer has no bootstrap address can't be accepted. Google's reference doesn't list that field, so this may be every cluster: write the resource by hand.

## CA keys

`--ca-backend gcp-kms`:

```sh
gcloud kms keyrings create limen --location europe-west1
for ca in internal user ssh-user ssh-host; do
  gcloud kms keys create "$ca-ca" --keyring limen --location europe-west1 \
    --purpose asymmetric-signing --default-algorithm ec-sign-p256-sha256 --protection-level hsm
  gcloud kms keys add-iam-policy-binding "$ca-ca" --keyring limen --location europe-west1 \
    --member "serviceAccount:CONTROL_PLANE_SERVICE_ACCOUNT" --role roles/cloudkms.signerVerifier
done
```

Use version `1` of each key. Data access audit logs for Cloud KMS are off by default; turn them on to record every signature.

## Audit storage

`--audit-gcs-bucket`:

1. Create a bucket with uniform bucket-level access and a retention policy. Lock the policy once you are sure of the period: a locked policy can't be shortened.
2. Give the control plane's service account `roles/storage.objectCreator` and `roles/storage.objectViewer` on that bucket. It needs no right to delete or replace objects.
3. Set up read access for [`limen audit verify`](../runbooks/audit-verify.md).

What is stored is in [audit storage](audit-storage.md); the dashboards use [BigQuery](../../deploy/grafana/README.md#production-on-google-cloud-bigquery).

## Deploy Limen

Read [deploying Limen](deploy.md) first. The Terraform modules were planned against a mocked provider, never applied:

| Module | Creates |
|---|---|
| `gcp-foundation` | Cloud SQL, Cloud KMS keys, the audit bucket with a BigQuery table, secrets, the control plane's service account |
| `gcp-instances` | Limen on Compute Engine |
| `gcp-identities` | a service account for each database, Redis and Kafka user |

- **On GKE** (with Workload Identity Federation), set `gke` on the foundation and follow the [Kubernetes steps](deploy.md#on-kubernetes). Its `helm_values` output sets the CA keys, the audit store and the service account annotation.
- **On Compute Engine**, use `gcp-instances`. An instance is powered off 90 seconds after it starts to stop, so a worker has only 50 seconds to drain. Prefer GKE for long sessions.
- The network, the cluster and the load balancers are yours. The load balancer in front of a proxy must pass TCP through.
