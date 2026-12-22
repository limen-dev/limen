# Compatibility

What Limen can reach in each cloud, how the worker signs in, and whether [discovery](discovery.md) finds it.

> **Unverified:** nothing here has run against a real cloud. The same engines, run in containers, are tested.

## AWS

| Service | Reach it as | The worker signs in with | Discovery |
|---|---|---|---|
| EC2 | SSH | Limen's SSH certificates | `ec2` |
| EKS | Kubernetes | Its service account in the cluster | `eks` |
| RDS, Aurora (PostgreSQL, MySQL) | database | Its IAM role | `rds` |
| Redshift | database | The IAM credential API, or a password | `redshift` |
| ElastiCache (Redis 7+, Valkey 7.2+) | Redis | Its IAM role | `elasticache` |
| MSK | Kafka | Its IAM role, SCRAM or mutual TLS | |
| Amazon MQ | RabbitMQ | A password | |
| DocumentDB | MongoDB | Its IAM role, or SCRAM | |
| OpenSearch Service, Serverless | search | Its IAM role | |

## Google Cloud

| Service | Reach it as | The worker signs in with | Discovery |
|---|---|---|---|
| Compute Engine | SSH | Limen's SSH certificates | `gce` |
| GKE | Kubernetes | Its service account in the cluster | `gke` |
| Cloud SQL (PostgreSQL, MySQL) | database | One service account per role | `cloud_sql` |
| AlloyDB | database | One service account per role | `alloydb` |
| Memorystore for Valkey | Redis | One service account per user | `memorystore` |
| Memorystore for Redis | Redis | A password | `memorystore` |
| Managed Kafka | Kafka | One service account per user | `managed_kafka`, if it reports an address |

## Azure

| Service | Reach it as | The worker signs in with | Discovery |
|---|---|---|---|
| Virtual Machines | SSH | Limen's SSH certificates | `azure_vm` |
| AKS | Kubernetes | Its service account in the cluster | `aks` |
| Database for PostgreSQL, MySQL (flexible server) | database | One managed identity per role | `azure_database` |
| Managed Redis, Cache for Redis | Redis | One managed identity per user | `azure_redis` |
| Event Hubs, except the Basic tier | Kafka | One managed identity per user | `event_hubs` |

## Not supported

Caches in cluster mode, and sovereign clouds. Anything else that speaks a protocol Limen knows works as a resource you write by hand, with a password or certificate.
