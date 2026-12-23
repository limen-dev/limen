# MongoDB

`limen mongo connect` gives `mongosh` and any MongoDB driver a local address that needs no password. It works with MongoDB, Atlas and DocumentDB.

> **Unverified:** not tested with a real Atlas or DocumentDB cluster, or with IAM sign-in.

## Connect

```sh
limen mongo connect catalog-staging
# Listening for catalog-staging as read in orders.
mongosh "mongodb://127.0.0.1:51234/orders?directConnection=true"
```

`--role` and `--database` choose when you may use several. Connect **without** a user and password: a connection string that has them is refused. More in [local addresses](cli.md#local-addresses).

## Add a server

Create the MongoDB users with the [onboarding runbook](../runbooks/mongodb-onboarding.md), then describe the server:

```yaml
kind: resource
version: v1
metadata: { name: catalog-prod, labels: { env: prod } }
spec:
  mongodb:
    endpoint: "mongo-0.internal:27017"      # any replica set member
    default_database: shop
    auth: scram                             # scram | scram_sha1 | x509 | aws
    credentials_dir: /etc/limen/mongo/catalog-prod
    tls_ca_file: /etc/limen/mongo/ca.pem
  worker_selector: { pool: prod }
```

| Field | Meaning |
|---|---|
| `credentials_dir` | One file per role on the worker: `<role>` holds the password, or `<role>.pem` the certificate and key |
| `flavor` | `atlas` or `documentdb` for those services |
| `hosts` | Other hosts the worker may follow to find the primary, such as `["*.db.example.com"]`. By default, only the same domain as `endpoint`. Needed when that domain is shared by many customers, such as `amazonaws.com` |
| `tls_server_name` | The name in the certificate, if it isn't the one in `endpoint` |
| `full_commands` | `true` keeps values in the audit trail |
| `max_commands_per_second` | Slows a session down past this rate. Default 500; 0 for no limit |

**Atlas:** use one member's `host:27017`, not the `mongodb+srv://` address, and allow the worker's IP in Atlas. **DocumentDB:** see [AWS](cloud-aws.md#other-services).

## Limit what a role can do

```yaml
- resources: { kind: [mongodb], labels: { env: [staging] } }
  mongo:
    roles: [read]                       # names the worker has a credential for
    databases: [orders]                 # "*" for all
    deny_commands: [dropDatabase, drop]
```

A command that touches another database is refused, including `$out`, `$merge` and `$lookup` into one. **The server's own grants are the real boundary**, so give each MongoDB user the least it needs.

## What is audited

Each command is recorded before it runs, and its outcome after. **Values are hidden by default.** You see the shape:

```text
find orders.customers  {"filter":{"email":"?","age":{"$gt":"?"}},"limit":10}
```

Field names are shown, so a collection that uses data as field names will reveal it. Results are never recorded. On the server, each connection shows as `limen:<session id>`.

## Limits

- No transactions or retryable writes, no sharded clusters, no `mongodb+srv://`.
- After a failover, reconnect: the worker finds the new primary.
- Passwords must be ASCII.
- A command still running when you disconnect keeps running on the server. Set `maxTimeMS`.
