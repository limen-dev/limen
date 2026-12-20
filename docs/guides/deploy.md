# Deploying Limen

New here? [Roll out Limen to your organisation](rollout.md) gives the whole sequence, from the identity provider to developers logging in, and links back to this page for the infrastructure.

**Unverified.** The Terraform modules and the Helm chart pass `terraform validate`, `helm lint` and `helm template`. Nobody has applied them to a cloud account or installed the chart on a cluster (issues #80, #85). Expect to fix things on the first real run, and tell us what.

## Pick your cloud

A deployment needs a PostgreSQL database, four signing keys, an audit store, secrets (join tokens, the internal CA certificate) and an identity for the control plane. Terraform creates these in each cloud:

| | On Kubernetes | On virtual machines |
|---|---|---|
| [AWS](cloud-aws.md#deploy-limen) | EKS: `examples/kubernetes` | ECS and EC2: `examples/complete` |
| [Google Cloud](cloud-google.md#deploy-limen) | GKE: `modules/gcp-foundation` | Compute Engine: also `modules/gcp-instances` |
| [Azure](cloud-azure.md#deploy-limen) | AKS: `modules/azure-foundation` | Virtual machines: also `modules/azure-instances` |

Everywhere, you bring the identity provider client (pass its issuer and client id), a public DNS name for each proxy, pointed at its load balancer, and [the proxy's public certificate](#the-proxys-public-certificate). Except for `examples/complete`, you also bring the network, the cluster and the load balancers, which must pass TCP through.

Generated secrets (database password, join tokens) are in Terraform state. Use an encrypted remote backend with restricted access.

## On Kubernetes

Terraform creates what is not Kubernetes; the chart installs Limen. You bring the cluster. The steps show EKS; on GKE and AKS, step 1 is the foundation module of that cloud, whose outputs have the same names.

1. **Create the dependencies.**
   ```sh
   cd deploy/terraform/examples/kubernetes
   # my.tfvars: vpc_id, database_subnet_ids, node_cidrs, oidc, eks_oidc_provider_arn/url,
   #            proxies = { public = { dns_name = "limen.example.com" } }, worker_groups = ["prod-db"]
   terraform init && terraform apply -var-file=my.tfvars
   terraform output -raw helm_values > limen-values.yaml
   ```
2. **Create the Kubernetes secrets** from the outputs:
   ```sh
   kubectl create namespace limen
   out=$(terraform output -json kubernetes_secrets)
   kubectl -n limen create secret generic limen-database --from-literal=url="$(jq -r .database_url <<<"$out")"
   kubectl -n limen create secret generic limen-static-join-tokens --from-literal=tokens="$(jq -r .static_join_tokens <<<"$out")"
   kubectl -n limen create secret generic limen-proxy-public  --from-literal=token="$(jq -r '.join_tokens["proxy-public"]' <<<"$out")"
   kubectl -n limen create secret generic limen-worker-prod-db --from-literal=token="$(jq -r '.join_tokens["worker-prod-db"]' <<<"$out")"
   ```
3. **Write your values** next to `limen-values.yaml`: one entry per group, each naming its secret. `limen-values.yaml` already holds `namePrefix` for proxies and workers: the join tokens approve names that start with it, and the control plane refuses any other.
   ```yaml
   # image: the chart runs the release it was published with, from ghcr.io/limen-dev.
   # Set image: { registry: ghcr.io/your-org, tag: "v0.1.0" } to run a mirror or another release
   # (the tag has the v the release workflow gives the images).
   controlPlanes: { core: {} }
   proxies:
     public: { dnsNames: limen.example.com, joinSecret: limen-proxy-public }
   workers:
     prod-db: { proxy: public, joinSecret: limen-worker-prod-db }
   ```
4. **Install the control plane first.** The chart is published as an OCI artifact with each release; set `CHART=oci://ghcr.io/limen-dev/charts/limen` and `VERSION` to the release without its `v` (a pre-release is installable only by naming its version). From a checkout, `CHART=deploy/helm/limen` and leave out `--version`. The proxies and workers need the internal CA, which the control plane creates, so install with only the control plane, publish the CA, then add the rest:
   ```sh
   helm install limen "$CHART" --version "$VERSION" -n limen -f limen-values.yaml -f my-values.yaml \
     --set-json 'proxies={}' --set-json 'workers={}'
   kubectl -n limen rollout status statefulset/control-plane-core
   # The image has no shell: read the file through an ephemeral debug container.
   kubectl -n limen debug control-plane-core-0 --image=busybox:1.37.0 --target=control-plane-core -q -- \
     cat /proc/1/root/var/lib/limen/ca-public/internal-ca.pem > internal-ca.pem
   kubectl -n limen create configmap limen-internal-ca --from-file=internal-ca.pem
   helm upgrade limen "$CHART" --version "$VERSION" -n limen -f limen-values.yaml -f my-values.yaml
   ```
5. **Point the proxy's public name** at its load balancer (`kubectl -n limen get svc proxy-public`).

The `limen-values.yaml` includes the service account annotation, so the control plane can reach its keys and audit store without a secret. The debug-container step is unverified; if your cluster disallows ephemeral containers, `kubectl cp` needs `tar`, which the image lacks, so mount the export directory on a volume instead.

## Discovery

Workers can [find your machines, databases, caches and clusters](discovery.md). The permissions and Helm settings are on each [provider's page](cloud.md#connect-an-account).

## After it runs

- **Scale, replace and upgrade** copies with the [scale-out runbook](../runbooks/scale-out.md). Never roll one replica back after another has migrated the database.
- **Metrics.** Every component serves `/metrics` on its admin port (3081, 3444, 3090), unauthenticated, so keep it private. On ECS and EC2 open it to your scraper or load balancer with `admin_ingress_cidrs` on the service or group; in the chart set `podAnnotations` on a group (`prometheus.io/scrape`, `/port`, `/path`).
- **Register what you build** from Terraform or OpenTofu with the [Limen provider](terraform.md). That is separate from the modules here, which deploy Limen itself. The provider is unreleased and unverified against a real control plane.

## The proxy's public certificate
Users should not need a CA file. Give each proxy a certificate from a public CA (Let's Encrypt, a commercial CA, or an exported ACM certificate) and users run `limen login --server limen.example.com` with nothing else.

| Flag | Environment | |
|---|---|---|
| `--public-cert-file` | `LIMEN_PUBLIC_CERT_FILE` | PEM chain, leaf first |
| `--public-key-file` | `LIMEN_PUBLIC_KEY_FILE` | PEM private key. Mount it read-only, readable by the proxy only |

Either flag needs the other. Without them nothing changes.

- **Helm.** Set `proxies.<key>.publicCertSecret` to a `kubernetes.io/tls` Secret (keys `tls.crt` and `tls.key`; cert-manager writes this shape). The chart mounts it and sets both flags for that group. Renewal updates the mounted files and the proxy picks them up within a minute.
- **Terminate TLS at the proxy, not at a load balancer.** Users present client certificates, so the load balancer must pass TCP through; an ACM certificate attached to a load balancer will not work.
- **Names.** The certificate must cover the name users type, and the console and web app hosts (a wildcard such as `*.apps.example.com` for apps).
- **Who sees which certificate.** The CLI and browsers get the public one. Workers and peer proxies keep getting the one the internal CA issued, and still pin the internal CA, so they need nothing. Upgrade workers before you switch this on: a worker from before ADR-0043 cannot be told from the CLI.
- **Renewal.** The proxy reads both files again every minute and on `SIGHUP`. A file that does not parse, has expired, or whose key does not match the certificate is refused, and the last good certificate stays in use with a warning in the log and `limen_proxy_public_cert_reload_failures_total` counting up. Files that are missing, not PEM, or whose key does not match stop the proxy at start-up rather than serve the wrong certificate. An *expired* certificate does not: the proxy is also how workers and peers reach each other, so it starts, logs an error, and the expiry alert is already firing.
- **Watch the expiry.** `limen_proxy_public_cert_expiry_timestamp_seconds` is the leaf's `notAfter`. Alert when `expiry - time()` drops under about 14 days: the proxy keeps serving an expired certificate it cannot replace, and users then get a trust error.
- **Existing users must drop their pinned CA.** Before this, the CLI refused to connect without a CA, so everyone who has logged in has the internal CA pinned, and a pinned CA wins. `limen logout` keeps it on purpose. Once you switch the certificate on, their commands fail with "the server's certificate isn't trusted". Tell them to run `limen login --server limen.example.com --system-roots` once; it forgets the old pin and checks the system trust store from then on. New users and new CI machines need nothing. Servers that keep their own CA are unaffected.
- **Audit verification still needs the internal CA.** `limen audit verify` checks signatures against Limen's own CA, not the system's: pass `--ca-file`.

## Not covered yet

- **Provisioning the proxy's public TLS certificate.** The proxy takes a PEM chain and key from a public CA (`--public-cert-file`, `--public-key-file`; [ADR-0043](../adr/0043-public-proxy-certificate.md)), but only the Helm chart can mount one so far (`proxies.<key>.publicCertSecret`); the ECS/EC2 Terraform example and the plain Kubernetes manifests do not, and nothing issues the certificate. Until one is mounted, the CLI and browsers need the internal CA (`limen login --ca-file`). See [the public certificate](#the-proxys-public-certificate) above for what to mount and how it renews.
- **Audit durability of control planes on ECS and EC2.** They run with `spool_mode = "ephemeral"`, because neither keeps its disk: a replica that dies before it hands over its spool loses the events not yet in S3 (up to `LIMEN_AUDIT_S3_FLUSH`, 60 s by default). The verifier reports them as gaps. For no loss, use the Kubernetes chart, whose StatefulSet keeps a volume (`durable`). See [running Limen at scale](scale-out.md).
- **First admin.** Set `LIMEN_BOOTSTRAP_ADMIN_GROUPS` (extra environment) so the first admin can log in and apply policy. The [Okta guide](okta.md) shows the identity provider side.
