# ADR-0057: Google Cloud and Azure

- Status: **Accepted.** The owner asked for Google Cloud and Azure support across every integration on 2026-12-19, then approved these decisions, including one cloud identity per database role, CA keys in Cloud KMS and Key Vault, and a way to connect a whole cloud account. What is built is listed under "As built".
- Date: 2026-12-19

## Context
Limen's protocols are cloud-neutral, but six things around them know only AWS: discovery, sign-in to managed databases, caches and brokers, CA keys (KMS), audit storage (S3), and the Terraform modules. Someone on GKE or AKS can run Limen today only with passwords in files, CA keys on disk, and hand-written resources.

## What maps to what

| Limen today (AWS) | Google Cloud | Azure | Work |
|---|---|---|---|
| EKS | GKE | AKS | Access is impersonation against any API server (ADR-0038), so no new data path. Needs discovery, a guide, and a run on a real cluster |
| EC2 over SSH | Compute Engine | Virtual Machines | Discovery. SSH itself is unchanged |
| RDS and Aurora (PostgreSQL, MySQL) | Cloud SQL, AlloyDB | Azure Database for PostgreSQL and MySQL | Token sign-in, bootstrap, discovery |
| ElastiCache | Memorystore for Valkey and Redis | Azure Managed Redis, Azure Cache for Redis | Token sign-in, discovery |
| MSK | Managed Service for Apache Kafka | Event Hubs (Kafka endpoint) | Token sign-in, discovery |
| DocumentDB | none in the first cut | Cosmos DB for MongoDB (vCore) | SCRAM, which is built; a guide and a run |
| KMS | Cloud KMS | Key Vault | A `Signer` for each |
| S3 | Cloud Storage | Blob Storage | An object store interface with three backends |
| Athena | BigQuery external tables | Data Explorer or Synapse serverless | Table definitions and dashboards |
| ECS, EC2, foundation modules | GKE, Compute Engine | AKS, Virtual Machines | Terraform modules |
| Redshift | no equivalent | no equivalent | BigQuery and Synapse do not speak the PostgreSQL protocol. Out of scope |
| OpenSearch Service, Amazon MQ | no first-party service | no first-party service | Self-hosted and vendor-hosted servers already work with passwords |

## Decisions (proposed)

### 1. One cloud identity per database role
An RDS token names the database user it is for, so one worker role can sign in as `limen_read` or `limen_write`. Google and Azure tokens name the **caller** instead. A worker using its own identity for both would give every user the same database rights, whatever policy says.

So a resource maps each Limen role to a cloud identity, and the worker gets a token for that identity only:

- **Google Cloud:** a service account per role. The worker impersonates it (`iamcredentials.generateAccessToken`). The PostgreSQL user is the account's email without `.gserviceaccount.com`; the MySQL user is the part before `@`.
- **Azure:** a user-assigned managed identity per role. The database user is the name the identity was registered under.

A role with no mapped identity is refused. There is no fallback to the worker's own identity.

### 2. `cloud` on the resource, AWS by default
Targets gain `cloud: aws | gcp | azure` and the identity map. Both are left out of the snapshot when default, because older components reject unknown fields. Existing documents keep their meaning, and `iam_auth` keeps its name.

### 3. Tokens are fetched with small HTTP clients, not SDKs
This follows ADR-0027, which signs AWS calls by hand. Sources: the instance metadata servers, GKE Workload Identity (the same metadata address), and AKS workload identity (a federated token file exchanged at Entra). Key files are not supported. Tokens are `Secret`, requested with the narrowest scope, cached only until shortly before expiry, and never sent to a target without verified TLS.

### 4. Discovery gains providers, not a new model
`provider: gcp | azure`, with projects or subscriptions in place of role ARNs, and sources `gce`, `cloud_sql`, `memorystore`, `gke`, `azure_vm`, `azure_database`, `azure_redis`, `aks`. A matcher whose source belongs to another provider is rejected. Everything ADR-0027 guarantees stays: workers report facts, the control plane makes names and labels, and a new resource waits for an admin. The stored key keeps its `aws:` prefix for AWS, so accepted resources are not found again as new.

A VM whose SSH host key can't be read stays pending with a blocker, as on EC2.

### 5. CA keys
Without this, an install outside AWS signs with AWS KMS or with key files, which are for development only.

`--ca-backend` gains `gcp-kms` and `azure-key-vault`, both P-256 with SHA-256. Key references are versioned (a key version on both), since a CA certificate belongs to one public key. Key Vault is expected to return the JOSE form (`r || s`, RFC 7518), which is converted to DER; the sign response layout is to be confirmed. Every signer checks a signature against its public key at startup and refuses to start if it fails.

### 6. Audit storage
The S3 code in the control plane and `limen-verify` moves behind one interface: put, get, list. The hash chain, manifests, object names and fail-closed behavior do not change. Object names are the same in all three, so `limen-verify` reads any of them.

On Cloud Storage and Blob Storage every upload is **create-only**. Azure's container-level retention refuses overwrites, and Google's documentation is unclear on it, so a retry that had to replace its earlier attempt could block the audit trail for good. If a batch's name is taken, the batch goes under a name that carries its content hash (the manifest records the name). If a manifest is already there, the writer reads the chain again and continues after it. Encryption keys are the bucket's or container's default, not a per-object setting.

### 7. Connecting a cloud account
One command and one console page connect an AWS account, a Google Cloud project or an Azure subscription: they produce the read-only access to create there and a discovery document that covers every source the provider has, in every region in use. It is a front end to discovery, so ADR-0027 still holds: workers make the calls, the control plane never does, and what is found waits for an admin, who can accept many at once. Its details are in [ADR-0058](0058-connect-a-cloud-account.md).

## Order of work
Each stage is its own PR, with tests, docs and a demo, and leaves AWS behavior unchanged.

1. Cloud identity and discovery for GKE and AKS, with guides.
2. CA keys in Cloud KMS and Key Vault.
3. Audit storage.
4. Databases: sign-in, bootstrap, discovery.
5. Redis and Kafka: sign-in, discovery.
6. Virtual machines: discovery.
7. Connecting a cloud account (decision 7). Built ahead of the sources still to come, which it picks up as they land.
8. Terraform modules, then BigQuery and Azure dashboards.

Stages 1 to 3 let someone run Limen on GKE or AKS with no AWS account.

## As built (stage 1)
- Discovery of GKE and AKS clusters (`provider: gcp | azure`, `type: gke | aks`). Access to the clusters needed no code.
- `kubernetes.cluster_name` of a discovered cluster is `<project>/<location>/<name>` or `<subscription>/<resource group>/<name>`, built by the control plane. Short names repeat across locations and groups, and a worker for one `prod` must not be matched to another.
- A GKE answer that reports a missing zone in the region fails the scan, and an AKS page link to another host is refused, since the request carries the token.
- Tokens are fetched for each scan and not cached.
- Tested against a local stand-in (`limen-testkit`'s `fake_clouds`) only. **Unverified against real Google Cloud and Azure.** No demo yet.

## As built (audit storage)
- `--audit-gcs-bucket` or `--audit-azure-container account/container` in place of `--audit-s3-bucket`, and the same for the OCSF projection. Only one store per trail; an S3 KMS key on another store is refused rather than ignored.
- The token clients moved from the worker to a new crate, `limen-cloud`. The store interface is in `limen-verify`, so the verifier and the writer share it.
- The spool still knows this consumer as `s3`, whatever the store, so its position survives.
- `limen audit verify` gets a token of a separate read-only identity: an impersonated service account (at most an hour) or a managed identity. **An Azure token can outlive `--audit-verifier-ttl`**, because Azure sets its lifetime; scope that identity to the one container.
- Tested against a stand-in that never replaces an object and can lose an answer after storing. **Unverified against the real services**, including how each answers a create-only upload under a retention rule.

## As built (CA keys)
- `--ca-backend gcp-kms` or `azure-key-vault`, with the same four key settings as AWS: a Cloud KMS key version's resource name, or a Key Vault key version's URL. A key without a version is refused, because a rotated key would no longer match the stored CA certificate.
- Every signature is checked against the public key before it is used, and once at startup. This also settles Key Vault's signature format, which its documentation does not state outright: DER and `r || s` are both accepted, and only one that verifies is used.
- Only public-cloud vaults (`*.vault.azure.net`). Managed HSM and the sovereign clouds have other addresses and are not supported yet.
- Tested against a stand-in with a real P-256 key. **Unverified against the real services.**

## As built (databases)
- `cloud`, `identities` and `admin_identity` on `postgres` and `mysql` targets, left out when default. Two roles may not share an identity or a database user, since they would share each other's rights.
- **Azure's database user is the role's own name**, not the identity's: the server links a name to the identity's id. On Google Cloud the name comes from the service account, which must start with `limen-`, so that bootstrap still touches only names that are Limen's.
- Google's database users are created outside Limen. Only its Admin API can do it, and giving a worker that right would let it add anyone.
- Tokens are asked for with the databases' login scopes only, and last 15 minutes on Google Cloud. Azure sets its own lifetime.
- Sources `cloud_sql`, `alloydb` (added to the plan) and `azure_database`. A partial answer fails the scan.
- Tested with a stand-in for the clouds and a real PostgreSQL for bootstrap. **Unverified against the real services**; the MySQL statements for Azure come from a 2022 Microsoft blog post, as no reference page gives them.

## As built (Redis and Kafka)
- `cloud` and `identities` on `redis` and `kafka` targets, keyed by the user a role names, left out when default.
- Memorystore takes every identity as the user `default`, so the server can't separate readers from writers; Limen's command and key rules do. Azure's user is the identity's object id.
- Azure logins are renewed 15 minutes before the token expires. Google documents that open Valkey connections outlive their token, so those aren't.
- Managed Kafka uses SASL `PLAIN` with the account's email and a token, Event Hubs `OAUTHBEARER`. An Event Hubs token is made for the namespace in `endpoint`, so that must be one.
- Sources `memorystore`, `managed_kafka` (added to the plan), `azure_redis` and `event_hubs` (added to the plan). Cluster mode is a blocker, as Limen doesn't support it.
- Google's reference doesn't list a bootstrap address on a Managed Kafka cluster; discovery reads `bootstrapAddress`, the name `gcloud` prints, and blocks when it is absent.
- Tested with a stand-in only. **Unverified against the real services.**

## As built (virtual machines)
- Sources `gce` and `azure_vm`: running machines, as SSH resources at their private address.
- The host key comes from guest attributes on Google Cloud, and from the serial log in boot diagnostics on Azure. Without one the machine waits with a blocker.
- Azure's boot diagnostics right is an action, not a read, so `Reader` doesn't have it. The link it returns is a credential: it is followed only to Azure Storage, without the worker's token, and never logged.
- A zone missing from Compute Engine's answer fails the scan.
- No reference page we found gives the format of the host key attributes; the worker expects the key type as the name and its base64 as the value.
- Tested with a stand-in only. **Unverified against the real services.**

## As built (Terraform and dashboards)
- Modules `gcp-foundation`, `gcp-instances`, `gcp-identities` and the same three for Azure. GKE and AKS use the foundation with the Helm chart. Networks, clusters and load balancers stay the operator's.
- The control plane may add and read audit objects, not delete them. Locking the retention is off by default, because it can't be undone.
- Compute Engine cuts an instance off 90 seconds after it starts to stop, so the module refuses a longer drain.
- BigQuery uses the Athena SQL, translated. Azure uses Synapse serverless SQL, chosen over Data Explorer because it charges by query and needs no cluster; its T-SQL is written out.
- The BigQuery queries ran on an open-source emulator. All three dialects, translated to DuckDB, gave the same answers on the same sample events. The T-SQL has not run on a Microsoft engine.
- **Unverified against the real services**: plans ran against mocked providers only.

## Not included
- Joining components with a cloud identity. ADR-0044 is still proposed for AWS; GKE and AKS service account tokens are a better fit for a general OIDC join, decided there.
- Sovereign clouds (Azure Government, Azure China, Google Distributed Cloud).

## Alternatives considered
- **The vendors' Rust SDKs.** More code to trust for a handful of calls. To be reconsidered for Blob Storage uploads of large recordings.
- **Cloud Storage through its S3-compatible API.** Needs long-lived HMAC keys, which this design avoids.
- **Cloud SQL Auth Proxy as a sidecar.** Another process holding the credential, and no Azure equivalent.

## Consequences
- \+ The same policy, audit trail and commands on three clouds.
- − One more service account or managed identity per database role, which the Terraform modules must create.
- − The worker's right to impersonate those identities is as sensitive as its `rds-db:connect` right. It must list each identity, never a whole project or subscription.
- − Three providers to test. There is no Google Cloud or Azure account yet, so every stage ships as **unverified** until it runs on the real service.

## Sources
- [Cloud SQL for PostgreSQL IAM logins](https://docs.cloud.google.com/sql/docs/postgres/iam-logins) and [for MySQL](https://docs.cloud.google.com/sql/docs/mysql/iam-logins)
- [Azure Database for PostgreSQL with a managed identity](https://learn.microsoft.com/en-us/azure/postgresql/security/security-connect-with-managed-identity)
- [Azure Managed Redis with Entra](https://learn.microsoft.com/en-us/azure/redis/entra-for-authentication)
- [Memorystore for Valkey IAM](https://docs.cloud.google.com/memorystore/docs/valkey/manage-iam-auth)
- [Managed Kafka authentication](https://docs.cloud.google.com/managed-service-for-apache-kafka/docs/authentication-kafka)
- [Key Vault sign](https://learn.microsoft.com/en-us/rest/api/keyvault/keys/sign/sign?view=rest-keyvault-keys-7.4)
- [Cloud Storage HMAC keys](https://docs.cloud.google.com/storage/docs/authentication/hmackeys)
