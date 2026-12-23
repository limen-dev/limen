# Policy reference

Policy says who can reach what. It is YAML that you keep in Git and apply with the CLI:

```sh
limen admin apply policy/ --dry-run
limen admin apply policy/
```

| Kind | Says |
|---|---|
| [`role`](#role) | What people with this role can reach |
| [`role_mapping`](#role_mapping) | Which groups get which roles |
| [`resource`](#resource) | A server, database, cluster or app |
| [`bot`](#bot) | A CI job or workload that can sign in |
| [`policy_test`](#policy_test) | What must stay true |
| [`discovery`](#discovery) | Which cloud accounts to look in |
| [`resource_profile`, `policy_writer`](#delegated-writes-resource_profile-and-policy_writer) | What a pipeline may write by itself |

Working examples are in [`examples/policy/`](../examples/policy/), and each kind's JSON Schema is in [`policy-schema/`](policy-schema/). A field Limen doesn't know is an error. Names and label keys use `a-z`, `0-9`, `.`, `_` and `-`.

**An apply replaces everything you applied before from files.** To keep separate sets, give each a name with `--source team-a`. A document that another source owns can't be changed.

## Evaluation

**Everything is denied unless a rule allows it.**

1. If a `deny` rule in any of the person's roles matches, the answer is no.
2. Otherwise, if an `allow` rule matches both the resource and who they want to be on it (an SSH login, a database role), the answer is yes.

A rule matches a resource when the `kind` is listed, **every** label matches one of its values, and `names`, if you give it, includes the resource. `"*"` as a value means any value. `"*": ["*"]` matches every resource. A `deny` rule that names no login, database role or other identity refuses the resource entirely.

**When changes apply:** roles and resources, within seconds. Role mappings and group changes, when the person next signs in. To cut someone off now, [lock them](runbooks/lock-user.md).

## `role`

```yaml
kind: role
version: v1
metadata: { name: staging-developer }
spec:
  cert_ttl: 30m            # how long a login lasts
  max_session_ttl: 8h      # how long one session may last
  allow:
    - resources: { kind: [ssh], labels: { env: [staging] } }
      ssh: { logins: [ubuntu] }
    - resources: { kind: [postgres, mysql], labels: { env: [staging] } }
      db: { roles: [limen_read], databases: ["*"] }
  deny:
    - resources: { kind: [ssh], labels: { tier: [bastion] } }
```

If someone has several roles, the shortest `cert_ttl` and `max_session_ttl` win. Without a `cert_ttl`, a login lasts an hour (`--default-cert-ttl` on the control plane), and never longer than `--max-cert-ttl` (12 hours).

### What a rule grants

| Resource kind | Grant | Guide |
|---|---|---|
| `ssh` | `ssh: { logins: [ubuntu] }` | [CLI](guides/cli.md#plain-ssh-scp-rsync-and-git) |
| `postgres`, `mysql`, `redshift` | `db: { roles: [limen_read], databases: [orders] }` | [Databases](guides/databases.md) |
| `kubernetes` | `kube: { groups: ["limen:view"] }` | [Kubernetes](guides/kubernetes.md) |
| `redis` | `redis: { users: [read], keys: ["app:*"] }` | [Redis](guides/redis.md#limit-what-a-role-can-do) |
| `mongodb` | `mongo: { roles: [read], databases: [orders] }` | [MongoDB](guides/mongodb.md#limit-what-a-role-can-do) |
| `opensearch`, `elasticsearch` | `search: { roles: [read], classes: [read], indices: ["app-*"] }` | [Search](guides/search.md#limit-what-a-role-can-do) |
| `rabbitmq` | `mq: { users: [consumer], classes: [read] }` | [RabbitMQ](guides/messaging.md#limit-what-a-role-can-do) |
| `kafka` | `kafka: { users: [consumer], topics: ["orders.*"] }` | [Kafka](guides/messaging.md#limit-what-a-role-can-do) |
| `web` | `web: { methods: [GET], path_prefixes: ["/"] }` | [Web apps](guides/web-apps.md) |
| `tcp` | `tcp: {}` | [TCP](guides/tcp.md) |

- Database roles must start with `limen_`. The other names are whatever exists on the target.
- **Defaults differ.** `search` and `kafka` allow only `read` unless you list `classes`; `mq` allows `read` and `write`. An empty `web: {}` allows every method and path.
- If several rules cover the same thing, a request must fit entirely within one of them.
- **Web paths are case-sensitive.** `/admin` covers `/admin/users` but not `/ADMIN` or `/administrator`. If the app ignores case, deny both spellings. Denying `GET` doesn't deny `HEAD`.

### Requestable roles and break-glass

With a `request` block, a role grants nothing until someone asks and an approver agrees. The access is for one resource and ends by itself. See [access requests](guides/access-requests.md).

| Field | Default | Meaning |
|---|---|---|
| `request.who` | required | Groups that may ask |
| `request.approvers`, `request.approver_users` | one is required | Groups and people who may approve |
| `request.approvals_required` | 1 | Different approvers needed, up to 5 |
| `request.max_duration` | `2h` | Longest grant, up to `7d`, or `1h` for break-glass |
| `request.require_reason` | `true` | Always on for break-glass |
| `request.ticket_pattern` | none | A regular expression the reason must match |
| `break_glass` | `false` | `true` grants at once, for up to an hour, without approvers |
| `notify_observed` | `false` | Tell people on SSH that an [admin may watch](guides/watching-sessions.md) |

### Shadow mode

Find out what a new `deny` would break before you enforce it. A shadow rule only logs `policy.shadow_deny`, and lets the request through:

```yaml
deny:
  - name: no-root-in-prod          # required
    mode: shadow
    shadow_until: 2027-01-31       # required, at most 90 days ahead
    resources: { kind: [ssh], labels: { env: [prod] } }
    ssh: { logins: [root] }
```

When the log stays quiet, remove `mode` and `shadow_until` to enforce it.

- **Upgrade every component before your first shadow rule**, if any is older than this feature. Older ones can't read a policy that has one.
- **Renew or enforce it before `shadow_until`.** After that date, every policy change is refused until you do. Watch `limen_policy_shadow_days_left`. Locks and revocations still work.
- `mode: shadow` on a whole role shadows its `deny` rules and **ignores its `allow` rules**.
- Going from enforced to shadow, or moving `shadow_until` later, needs a second admin.
- A shadow role needs a `name` on every `deny` rule, and can't be requestable or break-glass. An `allow` rule can't be shadowed.
- Kubernetes groups, and the database a MongoDB command names, aren't reported yet.

## `role_mapping`

```yaml
kind: role_mapping
version: v1
metadata: { name: okta }
spec:
  - { idp_group: payments-eng, roles: [staging-developer] }
  - { idp_group: limen-admins, roles: ["limen:admin"] }
  - { idp_group: auditors, roles: ["limen:auditor"] }
```

Two roles are built in:

- **`limen:admin`** manages Limen. It gives no access to resources.
- **`limen:auditor`** reads the audit trail, recordings, requests and reviews, and changes nothing.

`--bootstrap-admin-group` on the control plane makes a group admins before any policy exists.

## `resource`

```yaml
kind: resource
version: v1
metadata: { name: orders-prod, labels: { env: prod, team: payments } }
spec:
  postgres: { endpoint: "orders.internal:5432", tls_ca_file: /etc/limen/db-ca.pem }
  worker_selector: { pool: payments-vpc }
```

`worker_selector` chooses the workers that may serve it. Every label must match one the worker got from its [join token](runbooks/worker-enrollment.md). An empty selector lets any worker serve it.

Set exactly one target. The guides list the fields:

| Target | Required | More |
|---|---|---|
| `ssh` | `address`, `host_key` | [Add an SSH host](runbooks/ssh-target-onboarding.md) |
| `postgres`, `mysql`, `redshift` | `endpoint`, `tls_ca_file` | [Databases](guides/databases.md#add-a-database) |
| `redis` | `endpoint` | [Redis](guides/redis.md#add-a-cache) |
| `mongodb` | `endpoint` | [MongoDB](guides/mongodb.md#add-a-server) |
| `opensearch`, `elasticsearch` | `endpoint` | [Search](guides/search.md#add-a-cluster) |
| `rabbitmq`, `kafka` | `endpoint` | [RabbitMQ and Kafka](guides/messaging.md#add-a-broker) |
| `kubernetes` | `cluster_name` | [Kubernetes](guides/kubernetes.md#add-a-cluster) |
| `web` | `address`, `host` | [Web apps](guides/web-apps.md#add-an-app) |
| `tcp` | `address` | [TCP](guides/tcp.md#add-a-service) |

## `bot`

A CI job or workload that signs in with its platform's token. See [CI jobs](guides/bots.md).

```yaml
kind: bot
version: v1
metadata: { name: deploy-staging }
spec:
  join:
    method: github_actions      # github_actions | gitlab | oidc
    issuer: https://...         # required for oidc, and for self-managed GitHub or GitLab
    match:                      # all must be equal; a list means "any of these"
      repository: acme/infra
      ref: [refs/heads/main, refs/heads/release]
      environment: staging
  roles: [deployer]
  max_ttl: 15m                  # default 15m, at most 1h
```

A rule that is too broad is refused:

| Method | `match` must have |
|---|---|
| `github_actions` | `repository`, and `ref` or `environment`. Never a pull request |
| `gitlab` | `project_path`, and `ref` with `ref_protected: "true"`, or `environment` with `environment_protected: "true"` |
| `oidc` | An exact `sub` |

There are no wildcards, and a bot can't hold a built-in role. **A token that matches two bots is refused**, so keep their rules apart.

## `policy_test`

Cases that must hold. See [test and explain policy](guides/policy-tooling.md).

```yaml
kind: policy_test
version: v1
metadata: { name: prod-is-locked-down }
spec:
  cases:
    - name: developers cannot ssh to prod as root
      who: { groups: [developers] }       # or bot: name, or roles: [..]
      resource: web-prod
      principal: { login: root }
      expect: deny                        # allow | request | deny
```

- `principal` is one of `login`, `db_role`, `mongo_role`, `kube_group`, `redis_user`, `search_role`, `mq_user`, `kafka_user`, `web` or `tcp`. Database and MongoDB roles also take `database`.
- With `expect: allow`, `via_role` checks which role allowed it, and `shadow_deny: [role/rule]` checks that a shadow rule would match.

## `discovery`

Finds resources in your cloud accounts and holds them for an admin. See [discover resources](guides/discovery.md#the-document).

## Delegated writes: `resource_profile` and `policy_writer`

Let a team's pipeline register its own resources, without making it an admin. A person writes both documents: a **profile**, which fixes the sensitive settings, and a **grant**, which says which bot may use it.

```yaml
kind: resource_profile
version: v1
metadata: { name: payments-postgres }
spec:
  template:                       # the pipeline can't change these
    postgres: { iam_auth: true, region: eu-west-1, tls_ca_file: /etc/limen/rds-ca.pem }
    worker_selector: { network: payments-vpc }
  settable:                       # it may set only these, within these bounds
    postgres.endpoint:
      hosts: ["*.c9xk2p.eu-west-1.rds.amazonaws.com"]
      cidrs: ["10.20.0.0/16"]     # for IP addresses
      ports: [5432]
    postgres.default_database: {}
  labels:
    fixed: { team: payments }
    allowed: { env: [dev, staging] }
---
kind: policy_writer
version: v1
metadata: { name: payments-terraform }
spec:
  bot: payments-terraform
  namespace: payments
  names: ["payments-*"]
  kinds: [resource]          # also role, role_mapping, policy_test
  profiles: [payments-postgres]
  max_documents: 50          # default 200
  approvers: { groups: [security] }
```

- **Keep `hosts` as narrow as the team's own.** A pattern that also covers another team's database lets this team reach it.
- **What can be settable:** addresses and endpoints, `ssh.host_key`, and `default_database`. Everything else stays in the template. An endpoint needs `ports`, and `hosts` or `cidrs`. A field is in the template or settable, not both.
- **A pipeline can only touch its own documents.** It can't write built-in, requestable or break-glass roles, or map a role it doesn't own.
- **New standing access waits for a person:** see [changes held for approval](guides/management-api.md#changes-held-for-approval).
- A worker never follows such a resource to loopback or cloud metadata addresses. Addresses the target hands back, such as Kafka brokers or a MongoDB primary, must be within the bounds too, or they won't be reached.
- A web profile can back only one resource, because each `web.host` must be unique.
- Give each team its own namespace. Writers that share one can change each other's documents.

**Upgrading from before Phase 14:** upgrade every proxy and worker before anyone uses a profile. Older ones refuse the whole policy, and after the grace period they stop serving **every** resource.
