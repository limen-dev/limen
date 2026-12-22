# AWS

How Limen works with each AWS service, and how to run it there.

> **Unverified:** tested with local stand-ins, not real AWS.

## Connect an account

```sh
limen admin connect aws --account 111122223333 \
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

Every field is in [discover resources](discovery.md#the-document).

### Permissions

`connect aws` writes a read-only role for you. To keep it in your own Terraform, use `deploy/terraform/modules/discovery`:

- **On ECS and EC2,** set `discovery = true` on a worker group in `examples/complete`, and use the `discovery_role_arn` output as `role_arn`.
- **On Kubernetes,** pass your worker's IRSA role in `worker_role_arns`. In the chart, set `discovery: true` and `serviceAccount.annotations` on the worker group.
- **For other accounts,** apply it once in each, and attach its `assume_policy_arn` to the worker role.

To write the role yourself, allow only what your `match` list needs, on resource `*`, and let only your workers' roles assume it:

| Type | Actions |
|---|---|
| Always | `sts:GetCallerIdentity`, and `ec2:DescribeRegions` for `regions: [all]` |
| `ec2` | `ec2:DescribeInstances`, `ec2:GetConsoleOutput` |
| `rds` | `rds:DescribeDBInstances`, `rds:DescribeDBClusters`, `rds:ListTagsForResource` |
| `redshift` | `redshift:DescribeClusters` |
| `elasticache` | `elasticache:DescribeReplicationGroups`, `elasticache:ListTagsForResource` |
| `eks` | `eks:ListClusters`, `eks:DescribeCluster` |

## Virtual machines

`type: ec2` finds running instances. The worker reads each one's SSH host key from its console output, where cloud-init prints it. If the image prints none, the machine [can't be accepted](discovery.md#ssh-hosts-need-a-host-key).

## Kubernetes

EKS works like [any cluster](kubernetes.md#add-a-cluster). The worker runs inside it and needs no AWS identity for access. `type: eks` finds clusters.

## Databases

Use the fields in the [databases guide](databases.md#add-a-database), with these:

```yaml
spec:
  postgres:
    endpoint: "orders.cluster-xyz.eu-west-1.rds.amazonaws.com:5432"
    region: eu-west-1
    iam_auth: true                                # default
    tls_ca_file: /etc/limen/rds-global-bundle.pem
```

The worker's IAM role needs `rds-db:connect`: see [IAM sign-in](../runbooks/database-onboarding.md#iam-sign-in).

**Aurora:** add the writer and the reader endpoint as separate resources.

**Redshift:** use a `redshift` resource, with `cluster_identifier` for a cluster or `workgroup` for serverless. Features Redshift lacks, such as `LISTEN`, fail in the cluster.

## Redis and Valkey

```yaml
spec:
  redis:
    endpoint: "master.cache-prod.abc123.euw1.cache.amazonaws.com:6379"
    region: eu-west-1
    cache_name: cache-prod          # the replication group ID (names the IAM token's host)
    iam_auth: true                  # default
```

You need:

- Redis OSS 7.0 or Valkey 7.2, or later, with encryption in transit. Not cluster mode.
- A user with `authentication-mode Type=iam` whose name equals its id, in the replication group's user group. Create it in Terraform: Limen doesn't.
- `elasticache:Connect` on the replication group and the user, for the worker's role.
- The [Amazon CA bundle](https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/in-transit-encryption.html) as `--redis-ca-file`.

## Kafka

For MSK, set `sasl: aws-msk-iam` to sign in with the worker's IAM role, or use SCRAM or mutual TLS. The rest is in the [Kafka guide](messaging.md#add-a-broker).

## Other services

**Amazon MQ** works as in the [RabbitMQ guide](messaging.md#add-a-broker), with a password and the Amazon bundle as `--broker-ca-file`.

**DocumentDB** works as in the [MongoDB guide](mongodb.md#add-a-server). Set `flavor: documentdb`, use the cluster endpoint and the AWS global bundle, and choose `auth: scram` (5.0), `scram_sha1` (4.0) or `aws` (5.0, IAM, not for the primary user). DocumentDB has no certificate sign-in. Some `mongosh` helpers fail, because DocumentDB doesn't have every command.

**OpenSearch Service** works as in the [search guide](search.md#add-a-cluster), with IAM instead of a login:

```yaml
spec:
  opensearch:
    endpoint: "search-logs-abc.eu-west-1.es.amazonaws.com:443"
    region: eu-west-1
    aws: true
    # serverless: true        # for OpenSearch Serverless
```

With fine-grained access control, map the worker's IAM role to an OpenSearch role. Pass the [Amazon CA bundle](https://docs.aws.amazon.com/opensearch-service/latest/developerguide/encryption-at-rest.html) as `--search-ca-file`. Everyone shares that one identity, so Limen's `classes` and `indices` are what separate people.

## CA keys

With `--ca-backend kms`, create four KMS keys (`ECC_NIST_P256`, `SIGN_VERIFY`), put each ID or ARN in its [setting](ca-keys.md), and let the control plane's role sign with them. The `foundation` module does this.

## Audit storage

Set `--audit-s3-bucket`. The `audit` module creates the bucket, with Object Lock if you set `object_lock_days`, and Athena to query it. `--audit-s3-kms-key` encrypts with your own key. To chart it, use the [Grafana dashboards](../../deploy/grafana/README.md).

## Deploy Limen

Read [deploy](deploy.md) first.

`modules/foundation` creates PostgreSQL (RDS), the four KMS keys, the audit store, the join tokens and the control plane's IAM role. You bring the identity provider client, the DNS names and, on EKS, the cluster.

### On EKS

Follow the [Kubernetes steps](deploy.md#on-kubernetes) with `deploy/terraform/examples/kubernetes`.

### Everything on ECS and EC2

```sh
cd deploy/terraform/examples/complete
cp terraform.tfvars.example my.tfvars   # images, OIDC, proxy names, worker VPCs
terraform init
terraform apply -var-file=my.tfvars
terraform output proxy_dns_names        # point your public names at these
```

This creates everything: the network, the load balancers, control planes and proxies on Fargate, and workers on EC2. The control planes start first, and the rest retry until its internal CA is there. Give it a few minutes.

To scale, edit the maps in `my.tfvars`. On EC2, `desired_capacity` only counts at the first apply; later, use a scaling policy or `aws autoscaling set-desired-capacity`.
