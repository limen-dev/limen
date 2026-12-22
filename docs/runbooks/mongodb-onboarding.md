# Prepare a MongoDB server

Get MongoDB, Atlas or DocumentDB ready for [`limen mongo connect`](../guides/mongodb.md). You create one MongoDB user for each role your policy names, with the least it needs.

## 1. Give a worker access

Run a [worker](worker-enrollment.md) that can reach every member of the replica set, and put the CA certificate on it:

- **Atlas:** the system bundle, `/etc/ssl/certs/ca-certificates.crt`. Allow the worker's IP in the project.
- **DocumentDB:** the [AWS bundle](https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem). The worker must be in the VPC.

## 2. Create the users

**With a password**

```js
db.getSiblingDB("admin").createUser({
  user: "read", pwd: passwordPrompt(),
  roles: [{ role: "read", db: "orders" }],
});
```

Put the password on the worker in `<credentials_dir>/read`, mode `0400`. Use ASCII only.

**With a certificate** (`auth: x509`)

```js
db.getSiblingDB("$external").runCommand({
  createUser: "CN=limen-x509,O=Limen",
  roles: [{ role: "read", db: "orders" }],
});
```

Put the certificate, then its key, in `<credentials_dir>/<role>.pem`.

**With AWS IAM** (`auth: aws`): map the worker's IAM role to a `$external` user. **Unverified.**

## 3. Describe and check it

Write the resource as in [add a server](../guides/mongodb.md#add-a-server), run `limen admin apply`, then:

```sh
limen mongo connect catalog-prod
mongosh "mongodb://127.0.0.1:<port>/shop?directConnection=true" --eval 'db.runCommand({connectionStatus: 1}).authInfo'
```

`authenticatedUsers` should name the MongoDB user, not a person.

## When it doesn't work

| Symptom | Likely cause |
|---|---|
| `couldn't connect to the MongoDB server` | The worker's log has the reason: network, a certificate name (`tls_server_name`), a missing CA or password file, or the Atlas access list |
| `Authentication failed`, in the worker's log | A wrong password, the wrong `auth_source`, or a server that needs `auth: scram_sha1` |
| `not authorized on <db>` | Your policy doesn't grant that database, or the MongoDB user can't use it |
| A transaction or retryable write fails | Not supported |
| Sessions end during a failover | Expected. Connect again |
| Several sessions for one `mongosh` | Normal: it opens a few connections |
