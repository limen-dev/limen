# Compatibility

What Limen can reach in each cloud, how the worker signs in, and whether [discovery](discovery.md) finds it. Each cloud's own page ([AWS](cloud-aws.md), [Google Cloud](cloud-google.md), [Azure](cloud-azure.md)) has the details.

> **Unverified on every cloud.** Nothing here has run against real AWS, Google Cloud or Azure. The last column says what each row was tested against instead. The same engines outside a cloud (PostgreSQL, MySQL, Redis, Valkey, Kafka, RabbitMQ, MongoDB, OpenSearch, Kubernetes, SSH) are tested in containers.

## Services

| Service | Reach it as | How the worker signs in | Discovery | Tested against |
|---|---|---|---|---|
| **AWS** | | | | |
| EC2 | SSH | Limen's SSH certificates; host key pinned from the console output | ✅ `ec2` | Moto (discovery) |
| EKS | Kubernetes | the worker runs in the cluster; Kubernetes RBAC | ✅ `eks` | Moto (discovery, unsigned calls) |
| RDS and Aurora (PostgreSQL, MySQL) | database | the worker's IAM role | ✅ `rds` | Moto (discovery) |
| Redshift | database (PostgreSQL relay) | the IAM credential API, or a password | ✅ `redshift` | Moto (discovery) |
| ElastiCache (Redis 7+, Valkey 7.2+) | Redis | the worker's IAM role | ✅ `elasticache`, not cluster mode | Moto (discovery) |
| MSK | Kafka | the worker's IAM role (`aws-msk-iam`), SCRAM or mutual TLS | — | a unit test of the signed login |
| Amazon MQ | RabbitMQ | a password from the credentials file | — | — |
| DocumentDB | MongoDB | the worker's IAM role, or SCRAM | — | — |
| OpenSearch Service and Serverless | search | SigV4 with the worker's credentials | — | local stand-in |
| **Google Cloud** | | | | |
| Compute Engine | SSH | Limen's SSH certificates; host key pinned from guest attributes | ✅ `gce` | local stand-in |
| GKE | Kubernetes | the worker runs in the cluster; Kubernetes RBAC | ✅ `gke` | local stand-in |
| Cloud SQL (PostgreSQL, MySQL) | database | one service account per role | ✅ `cloud_sql` | local stand-in |
| AlloyDB | database | one service account per role | ✅ `alloydb` | local stand-in |
| Memorystore for Valkey | Redis | one service account per user | ✅ `memorystore`, not cluster mode | local stand-in |
| Memorystore for Redis | Redis | a password (no IAM sign-in there) | ✅ `memorystore` | local stand-in |
| Managed Service for Apache Kafka | Kafka | one service account per user | ✅ `managed_kafka`, if the cluster gives a bootstrap address | local stand-in |
| **Azure** | | | | |
| Virtual Machines | SSH | Limen's SSH certificates; host key pinned from the serial log | ✅ `azure_vm` | local stand-in |
| AKS | Kubernetes | the worker runs in the cluster; Kubernetes RBAC | ✅ `aks` | local stand-in |
| Database for PostgreSQL and MySQL (flexible server) | database | one managed identity per role (MySQL bootstrap never run) | ✅ `azure_database` | local stand-in |
| Azure Managed Redis, Azure Cache for Redis | Redis | one managed identity per user | ✅ `azure_redis`, not cluster mode | local stand-in |
| Event Hubs (Kafka endpoint) | Kafka | one managed identity per user | ✅ `event_hubs`, not the Basic tier | local stand-in |

"Local stand-in" is a fake service in the tests that answers the documented calls and refuses anything else ([`fake_clouds`](cloud.md) and the AWS fakes). Moto is an AWS emulator, run in CI. Neither proves the real service behaves the same. A dash means the cloud-specific part has no test of its own.

## Running Limen

| | AWS | Google Cloud | Azure |
|---|---|---|---|
| CA keys | KMS | Cloud KMS | Key Vault |
| Audit storage | S3 | Cloud Storage | Blob Storage |
| Audit dashboards | Athena | BigQuery | Synapse serverless SQL |
| Where it runs | EKS, ECS, EC2 | GKE, Compute Engine | AKS, virtual machines |
| Terraform | written, `terraform validate` only | written, `terraform validate` only | written, `terraform validate` only |

**Not supported yet:** cluster-mode caches (ElastiCache, Memorystore for Redis Cluster, Azure Managed Redis in cluster mode), sovereign clouds, and discovery of MSK, Amazon MQ, DocumentDB and OpenSearch. Anything else that speaks one of Limen's protocols works as a plain resource, written by hand with a password or certificate.
