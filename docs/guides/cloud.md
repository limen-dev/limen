# Cloud providers

What Limen works with in each cloud. Servers you run yourself work anywhere.

> **Unverified:** nothing here has run against a real AWS, Google Cloud or Azure account.

| | [AWS](cloud-aws.md) | [Google Cloud](cloud-google.md) | [Azure](cloud-azure.md) |
|---|---|---|---|
| Virtual machines | [EC2](cloud-aws.md#virtual-machines) | [Compute Engine](cloud-google.md#virtual-machines) | [Virtual Machines](cloud-azure.md#virtual-machines) |
| Kubernetes | [EKS](cloud-aws.md#kubernetes) | [GKE](cloud-google.md#kubernetes) | [AKS](cloud-azure.md#kubernetes) |
| SQL databases | [RDS, Aurora, Redshift](cloud-aws.md#databases) | [Cloud SQL, AlloyDB](cloud-google.md#databases) | [PostgreSQL, MySQL](cloud-azure.md#databases) |
| Redis and Valkey | [ElastiCache](cloud-aws.md#redis-and-valkey) | [Memorystore](cloud-google.md#redis-and-valkey) | [Managed Redis, Cache for Redis](cloud-azure.md#redis-and-valkey) |
| Kafka | [MSK](cloud-aws.md#kafka) | [Managed Kafka](cloud-google.md#kafka) | [Event Hubs](cloud-azure.md#kafka) |
| RabbitMQ, MongoDB, search | [Amazon MQ, DocumentDB, OpenSearch](cloud-aws.md#other-services) | | |
| Signing keys | [KMS](cloud-aws.md#ca-keys) | [Cloud KMS](cloud-google.md#ca-keys) | [Key Vault](cloud-azure.md#ca-keys) |
| Audit storage | [S3](cloud-aws.md#audit-storage) | [Cloud Storage](cloud-google.md#audit-storage) | [Blob Storage](cloud-azure.md#audit-storage) |
| Running Limen | [EKS, ECS, EC2](cloud-aws.md#deploy-limen) | [GKE, Compute Engine](cloud-google.md#deploy-limen) | [AKS, virtual machines](cloud-azure.md#deploy-limen) |

How the worker signs in to each service is in [compatibility](compatibility.md).

## How sign-in differs

On **AWS**, the worker uses one IAM role, which may connect as several users.

On **Google Cloud and Azure**, each user that your roles name has its own identity, and a user without one is refused. You set `cloud: gcp` or `cloud: azure`, and list the `identities`.

Key files aren't supported in any cloud.

## The provider shown for a resource

Limen works out the provider from discovery, the address or the resource's settings. If it shows "Other", add the label `limen.io/source` with a [discovery type](discovery.md#what-it-finds), such as `eks`. It is only for people to read.
