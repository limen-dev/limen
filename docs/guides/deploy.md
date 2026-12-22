# Deploy

What a Limen deployment needs, and how to install it. For the whole rollout, start with [roll out Limen](rollout.md).

> **Unverified:** the Terraform modules and the Helm chart pass their static checks, and nobody has applied them to a real cloud or cluster.

## What you need

| From Terraform | From you |
|---|---|
| PostgreSQL, with the `pg_trgm` extension allowed | An [identity provider client](okta.md) |
| Four [signing keys](ca-keys.md) | A public DNS name for each proxy |
| An [audit store](audit-storage.md) | [The proxy's public certificate](#the-proxys-public-certificate) |
| Join tokens and other secrets | The network, cluster and load balancers |
| An identity for the control plane | |

| Cloud | On Kubernetes | On machines |
|---|---|---|
| [AWS](cloud-aws.md#deploy-limen) | `examples/kubernetes` | `examples/complete` (ECS and EC2, with the network) |
| [Google Cloud](cloud-google.md#deploy-limen) | `modules/gcp-foundation` | also `modules/gcp-instances` |
| [Azure](cloud-azure.md#deploy-limen) | `modules/azure-foundation` | also `modules/azure-instances` |

**Terraform state holds the generated secrets.** Use an encrypted remote backend with restricted access.

## On Kubernetes

These steps show EKS. On GKE and AKS, only step 1 differs: use that cloud's foundation module, whose outputs have the same names.

1. **Create the dependencies.**
   ```sh
   cd deploy/terraform/examples/kubernetes
   # my.tfvars: vpc_id, database_subnet_ids, node_cidrs, oidc, eks_oidc_provider_arn/url,
   #            proxies = { public = { dns_name = "limen.example.com" } }, worker_groups = ["prod-db"]
   terraform init && terraform apply -var-file=my.tfvars
   terraform output -raw helm_values > limen-values.yaml
   ```
2. **Create the secrets.**
   ```sh
   kubectl create namespace limen
   out=$(terraform output -json kubernetes_secrets)
   kubectl -n limen create secret generic limen-database --from-literal=url="$(jq -r .database_url <<<"$out")"
   kubectl -n limen create secret generic limen-static-join-tokens --from-literal=tokens="$(jq -r .static_join_tokens <<<"$out")"
   kubectl -n limen create secret generic limen-proxy-public  --from-literal=token="$(jq -r '.join_tokens["proxy-public"]' <<<"$out")"
   kubectl -n limen create secret generic limen-worker-prod-db --from-literal=token="$(jq -r '.join_tokens["worker-prod-db"]' <<<"$out")"
   ```
3. **Write `my-values.yaml`.** One entry for each group:
   ```yaml
   controlPlanes:
     core:
       extraEnv:                                  # so that your first admin can sign in
         - { name: LIMEN_BOOTSTRAP_ADMIN_GROUPS, value: limen-admins }
   proxies:
     public: { dnsNames: limen.example.com, joinSecret: limen-proxy-public }
   workers:
     prod-db: { proxy: public, joinSecret: limen-worker-prod-db }
   ```
4. **Install the control plane first.** It creates the internal CA, which the proxies and workers need before they start.
   ```sh
   CHART=oci://ghcr.io/limen-dev/charts/limen
   VERSION=...                                  # the release, without its "v"
   helm install limen "$CHART" --version "$VERSION" -n limen -f limen-values.yaml -f my-values.yaml \
     --set-json 'proxies={}' --set-json 'workers={}'
   kubectl -n limen rollout status statefulset/control-plane-core

   # Publish the CA. The image has no shell, so read it from a debug container.
   kubectl -n limen debug control-plane-core-0 --image=busybox:1.37.0 --target=control-plane-core -q -- \
     cat /proc/1/root/var/lib/limen/ca-public/internal-ca.pem > internal-ca.pem
   kubectl -n limen create configmap limen-internal-ca --from-file=internal-ca.pem
   ```
5. **Install the rest.**
   ```sh
   helm upgrade limen "$CHART" --version "$VERSION" -n limen -f limen-values.yaml -f my-values.yaml
   ```
   If your cluster doesn't allow debug containers, `kubectl cp` won't work either: put the control plane's `ca-public` directory on a volume you can read.
6. **Point your public name** at the address from `kubectl -n limen get svc proxy-public`.

Every chart setting is in the [chart reference](../../deploy/helm/limen/README.md).

## On ECS and EC2

See [everything on ECS and EC2](cloud-aws.md#everything-on-ecs-and-ec2). Two things differ from Kubernetes:

- **It can't mount a public certificate yet**, so people sign in with `--ca-file`.
- **A control plane that dies suddenly can lose** up to a minute of audit events, because its disk goes with it. The verifier reports the gap. On Kubernetes, the events stay on a volume.

## The proxy's public certificate

With a certificate from a public CA, people need no CA file. Set both on the proxy:

| Flag | Holds |
|---|---|
| `--public-cert-file` | The certificate chain in PEM, leaf first |
| `--public-key-file` | The private key in PEM |

**With Helm,** set `publicCertSecret` on the proxy group to a `kubernetes.io/tls` secret:

```yaml
proxies:
  public:
    dnsNames: limen.example.com
    joinSecret: limen-proxy-public
    publicCertSecret: limen-public-tls
```

cert-manager writes that kind of secret. Use a DNS-01 challenge, since nothing listens on port 80.

- **Terminate TLS at the proxy.** A certificate on the load balancer won't work.
- **Cover every name:** the proxy, and your [web apps](web-apps.md), for example with `*.apps.example.com`.
- **Renewal needs no restart.** The proxy reads the files every minute, and keeps the last good certificate if the new one is bad. At start-up, a missing or mismatched file stops the proxy.
- **Alert before it expires,** on `limen_proxy_public_cert_expiry_timestamp_seconds`. The proxy keeps serving an expired one, and people get a trust error.
- **People who signed in before** have the old CA pinned. They run `limen login --system-roots` once.
- **[Verifying the audit trail](../runbooks/audit-verify.md)** still needs Limen's own CA: pass `--ca-file`.
