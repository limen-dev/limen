# Cloud providers

What Limen supports in each cloud, and where to read about it. Every provider page has the same sections in the same order.

| | [AWS](cloud-aws.md) | [Google Cloud](cloud-google.md) | [Azure](cloud-azure.md) |
|---|---|---|---|
| Virtual machines | [EC2](cloud-aws.md#virtual-machines) | [Compute Engine](cloud-google.md#virtual-machines) | [Virtual Machines](cloud-azure.md#virtual-machines) |
| Kubernetes | [EKS](cloud-aws.md#kubernetes) | [GKE](cloud-google.md#kubernetes) | [AKS](cloud-azure.md#kubernetes) |
| SQL databases | [RDS, Aurora, Redshift](cloud-aws.md#databases) | [Cloud SQL, AlloyDB](cloud-google.md#databases) | [PostgreSQL, MySQL](cloud-azure.md#databases) |
| Redis and Valkey | [ElastiCache](cloud-aws.md#redis-and-valkey) | [Memorystore](cloud-google.md#redis-and-valkey) | [Managed Redis, Cache for Redis](cloud-azure.md#redis-and-valkey) |
| Kafka | [MSK](cloud-aws.md#kafka) | [Managed Kafka](cloud-google.md#kafka) | [Event Hubs](cloud-azure.md#kafka) |
| RabbitMQ | [Amazon MQ](cloud-aws.md#other-services) | | |
| MongoDB | [DocumentDB](cloud-aws.md#other-services) | | |
| Search | [OpenSearch Service](cloud-aws.md#other-services) | | |
| CA keys | [KMS](cloud-aws.md#ca-keys) | [Cloud KMS](cloud-google.md#ca-keys) | [Key Vault](cloud-azure.md#ca-keys) |
| Audit storage | [S3](cloud-aws.md#audit-storage) | [Cloud Storage](cloud-google.md#audit-storage) | [Blob Storage](cloud-azure.md#audit-storage) |
| Audit dashboards | Athena | BigQuery | Synapse serverless SQL |
| Running Limen | [EKS, ECS, EC2](cloud-aws.md#deploy-limen) | [GKE, Compute Engine](cloud-google.md#deploy-limen) | [AKS, virtual machines](cloud-azure.md#deploy-limen) |

What works with each service, how the worker signs in, and what each part was tested against: [compatibility](compatibility.md).

An empty cell has no managed service that Limen supports there. Self-hosted servers work in any cloud.

> **Nothing here has run against a real AWS, Google Cloud or Azure account.** Each is tested against local stand-ins only. Expect to fix things on the first real run, and tell us what.

## Connect an account

One command per cloud gives workers read-only access to look for resources:

```sh
limen admin connect aws   --account 111122223333 --worker-role arn:aws:iam::111122223333:role/limen-worker
limen admin connect gcp   --project acme-prod    --worker-service-account limen-worker@acme-prod.iam.gserviceaccount.com
limen admin connect azure --subscription 0a1b2c3d-0000-1111-2222-333344445555 --worker-principal 0a1b2c3d-0000-1111-2222-333344445556
```

It calls nothing and writes two files: `main.tf`, the access for you to read and apply, and `discovery.yaml`, for your policy. In the console, **Administration → Cloud accounts → Connect an account** writes the same files, to copy or download, and **Add to policy** saves the document for you. If your policy lives in files, commit `discovery.yaml` with the rest, or apply it with a source of its own: `limen admin apply discovery.yaml --source aws-111122223333`. Applied alone without one, it would replace the rest of the policy you applied from files. What is found waits for an admin: see [discovering resources](discovery.md).

## See where a resource is

The console's resource lists show the service (RDS, GKE) with its logo and filter by provider. AWS services have their own logos; Google Cloud and Azure ones show the provider's, because Google and Microsoft offer their service icons for diagrams and documentation, not for a product's screens. `limen admin discovery status` has the same column. Limen knows it from discovery, else from the address (`*.rds.amazonaws.com`), else from settings such as `cloud: gcp`. Where nothing says, as for a hand-written cluster, the list shows "Other". To fill it in, add the label `limen.io/source` with a [discovery type](discovery.md#what-it-finds), such as `eks`. The name is for people only: it decides no access, unless your own roles select on that label.

## How sign-in differs

| | AWS | Google Cloud and Azure |
|---|---|---|
| Who the worker is to a database, Redis or Kafka | its own IAM role, which may connect as several users | a separate identity for each user that your roles name |
| A user that isn't set up | refused by AWS | refused by the worker, which never uses its own identity instead |
| Setting | `iam_auth: true` (default) | also `cloud: gcp` or `azure`, and `identities` |

There, a token *is* the identity, so one identity for everything would open everything ([ADR-0057](../adr/0057-google-cloud-and-azure.md)). Key files are not supported in any cloud: components use the identity they run as.
