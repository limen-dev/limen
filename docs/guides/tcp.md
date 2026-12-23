# TCP services

For a service that speaks a protocol Limen doesn't know, `limen tcp` forwards a local port to one fixed address.

```sh
limen tcp cache-admin --listen 127.0.0.1:9000
nc 127.0.0.1 9000
```

Without `--listen`, it picks a free port and prints it. Ctrl-C stops it.

## Add a service

```yaml
kind: resource
version: v1
metadata: { name: cache-admin, labels: { env: staging } }
spec:
  tcp: { address: "cache.internal.example:9000" }
  worker_selector: { pool: staging-vpc }
---
kind: role
version: v1
metadata: { name: staging-ops }
spec:
  allow:
    - resources: { kind: [tcp], labels: { env: [staging] } }
      tcp: {}
```

The worker connects only to `address`. People can't choose another host or port.

## Limits

**Limen can't see inside the connection.** It records who connected, for how long and how many bytes, but not what was sent. Policy applies when the connection opens, not to each command. If Limen has a resource type for your protocol, use that instead.
