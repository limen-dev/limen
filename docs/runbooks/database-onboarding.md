# Prepare a database

Get a PostgreSQL, MySQL, Aurora or Redshift database ready for [`limen db connect`](../guides/databases.md). You create one admin login, and Limen creates and maintains the `limen_*` roles that people use.

## 1. Give a worker access

Run a [worker](worker-enrollment.md) that can reach the database, and put the database's CA certificate on it. For AWS, that is the [RDS bundle](https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem).

## 2. Create the admin login

**Never give Limen the master user.** Create `limen_admin`:

```sql
-- PostgreSQL
CREATE ROLE limen_admin LOGIN CREATEROLE PASSWORD '<generated>';
ALTER DATABASE orders OWNER TO limen_admin;           -- simplest, or:
GRANT ALL ON ALL TABLES IN SCHEMA public TO limen_admin WITH GRANT OPTION;
-- RDS with IAM sign-in, as the master user:
GRANT rds_iam TO limen_admin WITH ADMIN OPTION;
```

```sql
-- MySQL
CREATE USER 'limen_admin'@'%' IDENTIFIED BY '<generated>' REQUIRE SSL;
GRANT CREATE USER ON *.* TO 'limen_admin'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON orders.* TO 'limen_admin'@'%' WITH GRANT OPTION;
-- With IAM sign-in:
GRANT SELECT ON mysql.* TO 'limen_admin'@'%';
```

On Redshift, create a user with `CREATEUSER` and the privileges it will pass on, `WITH GRANT OPTION`.

Give the worker the password as a file, mode `0400`.

## 3. Describe the database

Write the resource as in [add a database](../guides/databases.md#add-a-database), with `admin_user`, `admin_password_file` and the `bootstrap` roles. Add a role that lets people use them, then run `limen admin apply`.

`access: read` gives `SELECT`. `write` adds `INSERT`, `UPDATE` and `DELETE`. Both cover every table in `schemas` (default `public`), including tables that `limen_admin` creates later. For tables another role creates, run the bootstrap again. On MySQL, they cover the whole database.

## 4. Create the roles <a id="bootstrap"></a>

```sh
limen-worker --db-bootstrap-once --db-bootstrap-check <the worker's usual flags>   # show what would change
limen-worker --db-bootstrap-once <the worker's usual flags>                        # do it
```

The check exits 0 for no changes, 2 for some, 1 for a failure. Run this as a separate task, with its own secret, so the admin password stays out of the long-running worker. To have the worker do it on a schedule instead, set `--db-bootstrap-interval 10m`.

It creates missing roles and passwords, grants exactly what you declared, and **removes anything extra**. It only touches roles whose name starts with `limen_`. You can run it again at any time to repair changes someone made by hand. Each change is audited first, as `db.bootstrap`; if that fails, nothing changes.

## 5. Check it

```sh
limen db connect orders-prod --db-role limen_read
```

## IAM sign-in

On RDS and Aurora, set `iam_auth: true` and `region`, and allow the worker's role to connect:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Action": "rds-db:connect",
      "Resource": "arn:aws:rds-db:eu-west-1:111122223333:dbuser:cluster-ABCDEFGHIJKL/limen_*" }
  ]
}
```

- **Redshift clusters:** `redshift:GetClusterCredentials` on `dbuser:<cluster>/IAM:limen_*` and `dbname:<cluster>/<database>`. Set `cluster_identifier` on the resource.
- **Redshift Serverless:** `redshift-serverless:GetCredentials` on the workgroup. Set `workgroup` on the resource.

**Unverified** against the real services.

## Change a password

Delete `password_dir/limen_read` and run the bootstrap: it makes a new password, saves it and sets it on the database. If you edited the file yourself, just run the bootstrap. Open sessions carry on.

## When something is wrong

| Message | What to do |
|---|---|
| `Limen couldn't connect to the database` | Check that the worker can reach `endpoint`, and that `tls_ca_file` signed its certificate. If the name differs, set `tls_server_name` |
| `could not authenticate to the database as limen_x` | Run the bootstrap |
| `the worker has no credential for this database role` | Run the bootstrap, or mount the password files |
| `this session is for the database role …` | Connect with the user that `limen db connect` printed |
| `Limen can't record this session right now` | See [audit spool full](audit-spool-full.md) |
| `tls_ca_file is required` | Set it. For local development only: `insecure_dev: true`, and `--allow-insecure-db-targets` on the worker |
| `permission denied`, in a session | The role lacks the grant. Change `bootstrap` and run it again |
