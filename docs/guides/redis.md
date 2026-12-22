# Redis and Valkey

`limen redis connect` gives `redis-cli` and any Redis or Valkey client a local address that needs no password. Every command is checked against your role and audited.

> **Unverified:** tested with Redis 7.4 and Valkey 8.0, not with ElastiCache, Memorystore or Azure.

## Connect

```sh
limen redis connect cache-staging
# Listening for cache-staging as read.
redis-cli -h 127.0.0.1 -p 51234 GET app:greeting
```

`--user write` picks the Redis user when you may use several. A refused command answers `-NOPERM Limen: ...`. More in [local addresses](cli.md#local-addresses).

## Add a cache

```yaml
kind: resource
version: v1
metadata: { name: cache-prod, labels: { env: prod } }
spec:
  redis:
    endpoint: "cache.internal:6379"
    engine: valkey                  # only the name people see; default redis
    iam_auth: false                 # default true: sign in with a cloud identity
  worker_selector: { pool: prod-vpc }
```

Give the worker a CA file and the passwords:

| Worker flag | Holds |
|---|---|
| `--redis-ca-file` | The CA that signed the server's certificate. Needed unless `tls: false` |
| `--redis-credentials-file` | `{"cache-prod": {"read": "<password>"}}`. Mount it as a secret, mode 0400 |

Create one ACL user on the server for each user your roles name:

```text
user read on >... ~* +@read +@connection +command
```

`+@connection` and `+command` are always needed. For managed caches, see [AWS](cloud-aws.md#redis-and-valkey), [Google Cloud](cloud-google.md#redis-and-valkey) and [Azure](cloud-azure.md#redis-and-valkey).

## Limit what a role can do

```yaml
- resources: { kind: [redis], labels: { env: [staging] } }
  redis:
    users: [read]
    keys: ["app:*", "session:*"]      # only these keys; empty means any
    deny_commands: [KEYS]
    allow_commands: ["CONFIG GET"]    # open one that is refused by default
    databases: [0]                    # empty means only 0
```

- **Refused unless you allow them:** commands that administer the server or wipe data (`FLUSHALL`, `CONFIG`, `SHUTDOWN`, `ACL`, `MIGRATE` and similar), and scripting (`EVAL`, `FCALL`).
- **Never allowed:** `MONITOR`, `SYNC`, `PSYNC`, `REPLCONF`, `RESET`, `CLIENT REPLY`, `CLIENT PAUSE`.
- **With `keys` set,** commands that see every key (`KEYS`, `SCAN`, `FLUSHALL`, scripts) are refused even if you allow them. **`keys` doesn't limit Pub/Sub channels**: a role that can subscribe can subscribe to any of them, except the ones that announce key changes.

The server's own ACL still applies underneath.

## What is audited

Each command, its key names and its outcome, before it runs. **Values are not recorded.** On the resource, `audit: { redact_keys: true }` hashes key names and `audit: { log_values: true }` records arguments. An event lists at most 100 keys, with the total.

Limen doesn't record the server's reply, so a command that the server's ACL rejects still shows as allowed.

## Limits

- **Cluster mode isn't supported.** Use a standalone or replication-group endpoint.
- After `SUBSCRIBE`, use another connection for commands.
- Connections start in database 0. A role for `[3]` only must run `SELECT 3` first.
- Each command waits for its audit record, a few milliseconds on a normal disk. Pipelines pay once per batch.
- A request or reply over 256 MiB ends the session.
