# AWS

How Limen works with AWS. The [other clouds](cloud.md) have the same sections. General behaviour, such as what is audited, is in each service's own guide.

> **Unverified against real AWS**: tested against local stand-ins only.

## Connect an account

```sh
limen admin discovery connect aws --account 111122223333 \
  --worker-role arn:aws:iam::111122223333:role/limen-worker \
  --worker-label pool=prod-vpc --label-from-tag env
```

Apply the `main.tf` it writes, add `discovery.yaml` to your policy, and start the workers with `--discovery`. Written by hand, the document is:

```yaml
kind: discovery
version: v1
metadata: { name: aws-prod }
spec:
  provider: aws
  accounts:                                   # empty = the worker's own account
    - role_arn: arn:aws:iam::111122223333:role/limen-discovery
  regions: [eu-west-1]                        # or [all]: every region the account has enabled
  match:
    - type: ec2
      ssh: { port: 22, address: private_ip }  # or private_dns
    - type: rds            # PostgreSQL and MySQL (Aurora through the cluster endpoint)
    - type: redshift
    - type: elasticache    # replication groups with a primary endpoint (not cluster mode)
    - type: eks
```

The other fields are in [discovering resources](discovery.md#the-document).

### Permissions

Create one role per account that your workers can assume; `connect aws` writes it for you. To keep it in your own Terraform, use `deploy/terraform/modules/discovery` (inputs: the worker role ARNs, the `sources`, an optional `external_id`):

- **On ECS and EC2**, set `discovery = true` on a worker group in `deploy/terraform/examples/complete`. It creates the role and sets `LIMEN_DISCOVERY`. Use the `discovery_role_arn` output as `role_arn`.
- **On Kubernetes**, apply the module with your worker IRSA role in `worker_role_arns`, then set `discovery: true` and `serviceAccount.annotations` on the worker group in the Helm chart.
- **For other accounts**, apply the module once in each, and attach its `assume_policy_arn` to the worker role.

The module is unverified until it has run against a real account (#123). The role only reads:

| Source | Actions |
|---|---|
| ec2 | `ec2:DescribeInstances`, `ec2:GetConsoleOutput` |
| rds | `rds:DescribeDBInstances`, `rds:DescribeDBClusters`, `rds:ListTagsForResource` |
| redshift | `redshift:DescribeClusters` |
| elasticache | `elasticache:DescribeReplicationGroups`, `elasticache:ListTagsForResource` |
| eks | `eks:ListClusters`, `eks:DescribeCluster` |

Also `ec2:DescribeRegions`, for `regions: [all]`, and `sts:GetCallerIdentity`.

Grant only the sources your `match` list uses, on resource `*` (describe calls can't be scoped). No `iam:PassRole`, nothing that reads or writes data. Trust only the roles your workers run as, optionally with an `sts:ExternalId`, and put the role's ARN in `role_arn`.

The parsers follow AWS's documented answers and are tested against a stand-in that insists on signed, read-only calls, and in CI against the Moto emulator (including this role, except its EKS actions). An emulator is not AWS: tracked in #123.

## Virtual machines

`type: ec2` finds running instances, as `ssh` resources. `DescribeInstances` returns no host keys, so the worker reads each instance's **console output** (`ec2:GetConsoleOutput`), where cloud-init prints its public host keys, and pins the best one (ed25519, then ECDSA). If the image prints none, the resource shows *host key not known* and [can't be accepted](discovery.md#ssh-hosts-need-a-host-key).

## Kubernetes

EKS works like [any cluster](kubernetes.md#as-an-operator): the worker runs inside it and needs no AWS identity for access. With a private endpoint the worker has to be in the VPC; its token and CA may differ from other clusters. `type: eks` finds clusters.

## Databases

RDS, Aurora and Redshift use the fields in the [databases guide](databases.md#resources). With `iam_auth: true` (the default), set `region`; the worker signs in with its IAM role, and `tls_ca_file` is the Amazon RDS bundle.

### Aurora

Same code. The cluster **writer** and **reader** endpoints are separate `postgres` or `mysql` resources, each with its own `endpoint`. With IAM, set `region` and use the cluster endpoint.

### Redshift

`redshift` resources use the PostgreSQL relay, with these differences:

- **Login.** Password mode works as for PostgreSQL, with SCRAM or the legacy MD5 exchange. With IAM, the worker calls `GetClusterCredentials` (set `cluster_identifier`) or Serverless `GetCredentials` (set `workgroup`) and logs in as the user the API returns (`IAM:<role>`, `IAMR:<role>`). Policy and audit still show `<role>`.
- **Compatibility.** Only the startup, simple query, extended query, `COPY` and cancel messages are relayed. Features Redshift lacks (`LISTEN`/`NOTIFY`, large objects, many catalog functions) fail on the cluster, not in Limen.
- **Bootstrap** works in password mode. Redshift has no `rds_iam`, so IAM mode creates the user and relies on the credential API.
- **Unverified.** There is no Redshift emulator. The credential APIs and MD5 against a real cluster are untested; the shared PostgreSQL suite runs against vanilla PostgreSQL with the Redshift profile.

## Redis and Valkey

```yaml
spec:
  redis:
    endpoint: "master.cache-prod.abc123.euw1.cache.amazonaws.com:6379"
    region: eu-west-1
    cache_name: cache-prod          # the replication group ID (names the IAM token's host)
    iam_auth: true                  # default
```

Signing in to ElastiCache with IAM needs Redis OSS 7.0+ or Valkey 7.2+ with in-transit encryption; a user created with `authentication-mode Type=iam` whose name equals its ID, in the replication group's user group; and an IAM policy on the worker's role allowing `elasticache:Connect` on the replication group and the user. The worker signs a 15-minute token with its AWS credentials (the SDK's usual chain) and logs in again at 11 hours, because ElastiCache drops IAM connections after 12. Limen doesn't create ElastiCache users; create them in Terraform, since their ACL is your first control. For `--redis-ca-file`, use the [Amazon bundle](https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/in-transit-encryption.html). ElastiCache Serverless is untested.

## Kafka

MSK works as in the [Kafka guide](messaging.md#kafka). Set `sasl: aws-msk-iam` to sign in with the worker's IAM role, or use SCRAM or mutual TLS with the credentials file.

## Other services

**Amazon MQ** (RabbitMQ) works as in the [RabbitMQ guide](messaging.md#rabbitmq), with passwords from the credentials file and the Amazon bundle as `--broker-ca-file`.

**DocumentDB** ([MongoDB guide](mongodb.md#operating-it)). `flavor: documentdb`, the AWS global bundle as `tls_ca_file`, and `auth: scram` (5.0), `scram_sha1` (4.0) or `aws` (the worker's IAM identity, `$external`, instance clusters on 5.0, not the primary user). X.509 isn't supported by DocumentDB. Use the cluster endpoint. DocumentDB implements a subset of commands, so some `mongosh` helpers fail server-side. With `auth: aws`, the worker signs an STS `GetCallerIdentity` request with its IAM identity.

**Amazon OpenSearch Service** ([search guide](search.md#operating-it)), with `aws: true` and `region`. The worker signs each request with SigV4 (service `es`; `serverless: true` for OpenSearch Serverless, service `aoss`) using its own AWS credentials from the SDK's usual chain. With fine-grained access control, map the worker's IAM role as a backend role to an OpenSearch role with the privileges your Limen roles need. One IAM role is one engine-side identity: the Limen roles' classes and index patterns separate people, not several OpenSearch roles. Every request is buffered (up to the body cap) so its body can be hashed. The signature matches an independent implementation and AWS's published examples. For `--search-ca-file`, use the [Amazon bundle](https://docs.aws.amazon.com/opensearch-service/latest/developerguide/encryption-at-rest.html).

## CA keys

`--ca-backend kms`. Create four KMS keys (`ECC_NIST_P256`, `SIGN_VERIFY`), put a key ID or ARN in each [key setting](ca-keys.md), and let the control plane's role use them to sign. The `foundation` module does this.

## Audit storage

`--audit-s3-bucket`. The `audit` module creates the bucket (with Object Lock when you set `object_lock_days`), and Athena and Glue to query it. `--audit-s3-kms-key` encrypts with a key of yours. What is stored is in [audit storage](audit-storage.md); the dashboards use [Athena](../../deploy/grafana/README.md).

## Deploy Limen

Read [deploying Limen](deploy.md) first. On EKS, use its [Kubernetes steps](deploy.md#on-kubernetes) with `deploy/terraform/examples/kubernetes`.

### What Terraform creates

| Part | Terraform (`modules/foundation`) | You |
|---|---|---|
| PostgreSQL (RDS, TLS forced) and its URL secret | creates | |
| Four KMS signing keys (`ECC_NIST_P256`, `SIGN_VERIFY`) | creates | |
| S3 audit store, Athena, Glue (`modules/audit`) | creates | |
| Join tokens for every proxy and worker group, and the control plane's `LIMEN_STATIC_JOIN_TOKENS` | creates (Secrets Manager) | |
| Secret for the internal CA certificate | creates | |
| IAM: control plane can sign with the keys and write audit | creates (role for EKS via IRSA) | |
| VPC, load balancers, services | `deploy/terraform/examples/complete` creates | |
| Identity provider client (OIDC issuer, client id) | | create it; pass issuer and client id |
| Public DNS name of each proxy | | point it at the load balancer |
| A TLS certificate the proxy serves publicly | | get one for the proxy's name; only the Helm chart can mount it so far, see [the public certificate](deploy.md#the-proxys-public-certificate) |
| EKS cluster | | bring your own |

Generated secrets (database password, join tokens) are in Terraform state. Use an encrypted remote backend with restricted access.

### Everything on ECS and EC2

`deploy/terraform/examples/complete`:

```sh
cd deploy/terraform/examples/complete
cp terraform.tfvars.example my.tfvars   # edit: images, OIDC, proxy names, worker VPCs
terraform init
terraform apply -var-file=my.tfvars
```

It creates the VPC, the database, keys, audit store and secrets (foundation), an internal Network Load Balancer for the control planes, a public one per proxy, control planes and proxies on ECS Fargate, and worker groups on EC2 in the VPCs you name. Then point each proxy's public name at the load balancer (`terraform output proxy_dns_names`).

Scale by editing the maps: `desired_count` resizes an ECS service, and a new entry adds a group, such as another worker group in another VPC. On EC2, `desired_capacity` only sets the size at the first apply (Terraform then leaves the live count to your scaling policies); resize later with a scaling policy or `aws autoscaling set-desired-capacity`, and change `min_size` and `max_size` in the map.

**The internal CA.** Proxies and workers must trust the internal CA before they enroll, and only the control plane creates it. The control plane task runs a small sidecar (the AWS CLI image) that copies the exported `internal-ca.pem` into the `.../internal-ca` secret; proxy and worker tasks wait for it (an init container on ECS, a boot loop on EC2) and fail and retry until it is there. So the first apply brings up control planes first and the others settle within a few minutes. Helper image defaults are in `modules/ecs/variables.tf` (`helper_images`).
