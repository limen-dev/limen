# SQL databases

`limen db connect` gives `psql`, `mysql` and any driver a local address that needs no password. It works with PostgreSQL, MySQL, Aurora and Redshift.

> **Unverified:** tested with PostgreSQL 18 and MySQL 8.4. RDS and Aurora IAM sign-in, and Redshift, have not met the real services.

## Connect

```sh
limen db connect orders-staging
# Limen is ready for orders-staging as limen_read. In another terminal:
psql "host=127.0.0.1 port=54623 user=limen_read dbname=orders sslmode=disable"
```

| Option | Meaning |
|---|---|
| `--db-role ROLE` | Who to be in the database. Needed when you may use several |
| `--database NAME` | Another database than the default |
| `--listen 127.0.0.1:5433` | A fixed port, for tools such as DBeaver or DataGrip |
| `--socket PATH` | A Unix socket instead of a port. Prefer it on shared machines |

Turn TLS off in your client (`sslmode=disable`, or `--ssl-mode=DISABLED` for MySQL). That covers only the hop on your own machine: everything after it is encrypted. More in [local addresses](cli.md#local-addresses).

## Add a database

Prepare the database first with the [onboarding runbook](../runbooks/database-onboarding.md), then describe it:

```yaml
kind: resource
version: v1
metadata: { name: orders-staging, labels: { env: staging, team: payments } }
spec:
  postgres:                        # or mysql, or redshift
    endpoint: "orders.internal:5432"
    default_database: orders
    tls_ca_file: /etc/limen/db-ca.pem
    iam_auth: false                # sign in with a password file per role
    password_dir: /run/limen/db-secrets
    admin_user: limen_admin
    admin_password_file: /run/limen/db-secrets/.admin
    bootstrap:                     # the roles Limen creates
      - role: limen_read
        grants: [{ database: orders, access: read }]
  worker_selector: { pool: staging-vpc }
```

Then let a role use it:

```yaml
allow:
  - resources: { kind: [postgres], labels: { env: [staging] } }
    db: { roles: [limen_read], databases: [orders] }   # "*" for any database
```

Database role names must start with `limen_`. Limen never touches any other role.

| Field | Meaning |
|---|---|
| `endpoint` | `host:port`, as the **worker** reaches it |
| `tls_ca_file` | **Required.** The CA that signed the database's certificate |
| `tls_server_name` | The name in the certificate, if it isn't the one in `endpoint` |
| `iam_auth` | `true` (default) signs in with a cloud identity; `false` uses `password_dir` |
| `cloud`, `region`, `identities` | Cloud sign-in: see [AWS](cloud-aws.md#databases), [Google Cloud](cloud-google.md#databases), [Azure](cloud-azure.md#databases) |
| `cluster_identifier`, `workgroup` | Redshift with IAM: the cluster, or the serverless workgroup |
| `normalize_literals` | `true` (default) hides values in the audited SQL |
| `insecure_dev` | Local development only: no TLS to the database. The worker also needs `--allow-insecure-db-targets` |

## What Limen controls

Policy decides **who may use which role on which database**. Inside the session, the database's own grants for that role decide. Limen doesn't block individual statements: a role that can `DROP TABLE` lets people do it, on the record. Keep roles narrow.

Limen also refuses replication, switching user, MySQL's `LOCAL INFILE`, PostgreSQL startup `options` (use `SET` after connecting), and switching to a database that wasn't granted.

People who share a database role can cancel each other's queries. Use separate roles where that matters.

## What is audited

Every statement is written down **before** it runs. If it can't be recorded, it doesn't run.

- **Recorded:** the statement, who ran it, the database and role, how long it took, the row count and any error code.
- **Hidden by default:** values in the SQL. `email = 'a@b.c'` is stored as `email = ?`.
- **Never recorded:** result rows, bound parameters, `COPY` data and passwords.

Statements over 256 KiB are cut short, with a hash of the whole. A statement can still hold a secret in a place Limen doesn't hide, so protect the audit store.

The database's own logs carry the session too: `application_name` is `limen:<session id>` on PostgreSQL, and `limen_session` is a connection attribute on MySQL.

## Limits

- Not supported: MySQL cursors and compression, and PostgreSQL GSSAPI encryption.
- Sessions end after an hour of silence, or at the role's `max_session_ttl`.
- The bootstrap admin's password comes from a file; Secrets Manager isn't supported.
