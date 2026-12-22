# Kubernetes

Use `kubectl` through Limen with your own login. Every request is audited, and `kubectl exec` is recorded.

> **Unverified:** tested on kind and k3s, not on EKS, GKE or AKS.

## Connect

```sh
limen kube config
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}:$HOME/.limen/kubeconfig"   # once, in your shell profile
kubectl --context limen-eks-staging get pods
```

`~/.limen/kubeconfig` has one context for each cluster you can reach, and is rewritten at every login. It holds no secret, and your current context stays as it was. For a single cluster, use `limen kube login eks-staging`.

`Forbidden` comes from the cluster's own permissions, not from Limen. `kubectl auth whoami` shows the groups you have.

## Add a cluster

1. **Describe it**, and say which Kubernetes groups a role gets:

   ```yaml
   kind: resource
   version: v1
   metadata: { name: eks-staging, labels: { env: staging } }
   spec:
     kubernetes: { cluster_name: staging }
     worker_selector: { pool: staging }
   ---
   kind: role
   version: v1
   metadata: { name: sre }
   spec:
     allow:
       - resources: { kind: [kubernetes], labels: { env: [staging] } }
         kube: { groups: ["limen:edit"] }
   ```

2. **Prepare the cluster.** Apply [`limen-kube-worker.yaml`](../../deploy/kubernetes/access/limen-kube-worker.yaml), a service account that can only impersonate. Then bind your groups to Kubernetes roles, as in [`limen-groups.yaml`](../../deploy/kubernetes/access/limen-groups.yaml).

3. **Run a worker in the cluster.** One worker serves one cluster:

   ```sh
   limen-worker --proxy-addr limen.example.com:443 --join-token … --kube-cluster staging
   ```

   `--kube-cluster` must equal `cluster_name`. Outside the cluster, also pass `--kube-api-server`, `--kube-ca-file` and `--kube-token-file`.

Group and user names can't start with `system:`. A person gets every group that their roles grant on the cluster. Cloud IAM permissions don't apply to Limen's groups: use the cluster's own RBAC. For managed clusters, see [EKS](cloud-aws.md#kubernetes), [GKE](cloud-google.md#kubernetes) and [AKS](cloud-azure.md#kubernetes).

## What is audited

| Action | Audited | Recorded |
|---|---|---|
| Any API request | Who, verb, resource, namespace, name, status | |
| `exec`, `attach`, `cp`, `debug` | Command, pod, exit code | The output, not what was typed |
| `port-forward` | Ports and bytes | |

In the console, see **Audit trail → Kubernetes**. Locking someone ends their open `exec`, `logs -f` and `get -w` within seconds.

## Limits

- Policy chooses groups, not verbs or namespaces. Use RBAC for those.
- `--as` and tokens in your kubeconfig are ignored: you are always yourself.
- A worker handles about 1,700 requests a second. That suits people, not controllers.
