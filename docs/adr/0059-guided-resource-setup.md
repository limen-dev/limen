# ADR-0059: Guided resource setup in the console

- Status: Accepted. Approved by the owner on 2026-12-20, the connection test included, and built in one pull request.
- Date: 2026-12-20. Amended 2026-12-21 by the owner: every type in every cloud, and groups for the new role.

## Context
The console can create a resource, but only as YAML typed into *Policy → New document*. The *Resources* page has no way to add one. Someone who writes YAML by hand is better served by Git, and someone who came to the console to avoid it gets an empty text box.

The YAML is also the smaller part of the job. A resource works only when a connected worker's labels match its `worker_selector`, the target trusts Limen (the SSH user CA, database roles), and a role selects its labels. Those steps are spread over the Workers page, runbooks and guides, and a missing one shows up as a failed session.

Teleport leads people through this step by step: choose a type, deploy what reaches it, prepare the target, set up access, test. This ADR takes that process.

It needs a decision because ADR-0017 says the console "doesn't author policy in forms". ADR-0042 since let the console edit documents it owns, through the same write path as every other channel. Guided forms go one step further.

## Decision
### Where it lives
- **An *Add resource* button on the *Resources* page** (admins) opens a catalogue of target types. Each type asks where it runs, if that is a question, then starts a guided setup. **Every resource type has one**: SSH, PostgreSQL, MySQL, Redshift, Redis, MongoDB, OpenSearch, Elasticsearch, RabbitMQ, Kafka, Kubernetes, web apps and TCP services.
- **Not the *Integrations* page.** That page shows deploy-time settings (identity provider, KMS, audit sinks), read only, and stays that way.
- **The YAML editor stays on the *Policy* page, labelled *Advanced*.** Roles, mappings, tests and a resource's expert fields still need it.

### The steps
1. **Target.** Name, labels and the fields of that type in that place, with hints and defaults. Only what the chosen login needs is shown. All mistakes are reported at once. Fields that weaken a check (`insecure_dev`) are not offered; they need the YAML.
2. **Worker.** Lists connected workers with their labels and fills `worker_selector` from the choice. If none fits, it links to creating a join token with the labels the resource needs.
3. **Prepare the target.** Commands to copy, filled in with this resource's values: for SSH, trusting the user CA and reading the host key; for PostgreSQL, creating the admin login and bootstrapping roles; the other types take theirs from their guides. Limen runs none of them.
4. **Access.** Lists the roles whose selectors already match the labels, so nobody grants access by accident. If none does, it can add one new role, and give it to groups of the identity provider: a `role_mapping` with the role's name. It never changes a mapping that exists.
5. **Review.** The exact YAML, who would gain access, the policy test results, and whether the write would wait for approval (today's *Preview impact*). Then one of two endings:
   - **Save and test connection**: the console owns the documents, and a connection test starts once they apply. A change held for approval starts none.
   - **Copy for Git**: nothing is stored, and the files go through `limen admin apply`.

### Rules it keeps
- **One write path.** Saving uses `policy_store` as the console's owner, like the editor. Validation, ownership, required tests, `--widening-approval=all`, rate limits and audit apply unchanged. A resource, its new role and that role's mapping are one atomic write, so with widening approval on, the grant to a group waits with the rest.
- **The form is a front end to the document, not a second format.** It builds the same typed spec the YAML parser reads. A test checks, for every `ResourceKind`, place and way to log in, that a form exists, that its result parses back to the same spec, and that an edit that touches nothing changes nothing.
- **No secret is asked for or shown**, except the join token, shown once as today. Database passwords stay files on the worker; the form takes their path.
- **Host keys are not fetched and trusted.** The guide gives the command to read the key and asks the admin to check it another way, as the onboarding runbook does.
- **No draft is stored.** Earlier answers travel in the form and are checked again on every step. Leaving loses them.
- **Server-rendered, no inline script** (ADR-0017). It works without JavaScript: CSS hides the fields the chosen login doesn't need, and the server decides which ones count.
- **What another owner manages stays read-only.** A console resource can be edited through the same form; one from files or a pipeline can't.

### Where it runs
Self-managed, AWS, Google Cloud or Azure. The place decides the fields, the ways to log in and the commands of step 3.

| Type | AWS | Google Cloud | Azure |
|---|---|---|---|
| SSH | EC2 | Compute Engine | Virtual Machines |
| Kubernetes | EKS | GKE | AKS |
| PostgreSQL | RDS, Aurora | Cloud SQL, AlloyDB | Database for PostgreSQL |
| MySQL | RDS, Aurora | Cloud SQL | Database for MySQL |
| Redis | ElastiCache | Memorystore | Managed Redis, Cache for Redis |
| Kafka | MSK | Managed Service for Apache Kafka | Event Hubs |
| MongoDB | DocumentDB | - | - |
| OpenSearch | OpenSearch Service, Serverless | - | - |
| RabbitMQ | Amazon MQ | - | - |
| Redshift | Redshift | - | - |

A dash means Limen supports no managed service there. Self-managed servers, Elasticsearch, web apps and TCP services take the same form in any cloud.

The place isn't stored. It is read back from the settings (`cloud`, `iam_auth`, `aws`, `flavor`), the `limen.io/source` label or the host name. SSH and Kubernetes have no such setting, so the form fills in that label. Moving a resource to another place drops the settings of the old one.

Google Cloud and Azure identities (ADR-0057) are typed one per line, `role = service account` or `role = client id object id`. They are names, not secrets.

### Cloud accounts
The catalogue's AWS, Google Cloud and Azure entries open *Connect a cloud account* (ADR-0058) for that cloud. What it does is unchanged: it writes the read-only Terraform and the discovery document, Limen never holds a credential that can create that access, and what a scan finds waits for an admin.

### Connection test
On a resource's page, *Test connection* asks a worker whether it can reach the target.
- **Only a resource in the policy in force can be tested, by name.** The request carries no address; the worker takes the target from its own signed policy snapshot. So the button can't make a worker dial something policy doesn't already name. A change held for approval can't be tested until it is applied.
- **The worker asks for work.** It polls the control plane for pending tests every 2 seconds (`limen.v1.ConnectionTests`, relayed by the proxy). Tests live in the database, so any control plane replica can hand them out. No new inbound path to workers.
- **It checks the path and the target's identity, not a login**: name resolution, TCP, then the pinned host key (SSH) or the TLS certificate (types that use TLS). A plain TCP service has no identity to check, and the result says so. It opens no session. A pass doesn't prove that a user can log in.
- **Bounded.** Admins only, 20 a minute per person, one at a time per resource, 15 seconds at the worker. A test no worker takes within 15 seconds says so. The worker returns a fixed set of outcomes, never text from the target. Delegated resources keep their dial guard (ADR-0042).
- **Audited** before it runs; if the audit trail is unavailable, it is refused.

## What is proven
| Claim | Checked by |
|---|---|
| Every type, in every place it can run, goes from an empty form to a saved resource, role and mapping | `tests/console_setup.rs`, against a real control plane and PostgreSQL |
| An SSH resource added in the console passes its test and serves a session | `limen-e2e` `console`, with a real proxy, worker and SSH server |
| No worker, a wrong host key and a closed port each give their own answer | the same test |
| An untrusted, expired or misnamed certificate each give their own answer | unit tests in `limen-worker` `probe.rs`, against local TLS servers |

**Unverified:** the connection test against real MySQL, Redshift, Redis, MongoDB, OpenSearch, Elasticsearch, RabbitMQ, Kafka, Kubernetes and web targets, and against any AWS, Google Cloud or Azure service. The target instructions, `aws`, `gcloud` and `az` commands included, come from the guides and runbooks; only the SSH path was run.

## Alternatives
- **Remove the YAML editor.** It is the only way to edit roles, mappings and tests in the console.
- **Generate forms from the JSON Schema** (`docs/policy-schema/`). Every type at once, but the result is the YAML with boxes around it: no order, no target steps, and expert fields beside the required ones.
- **Only generate YAML, never save.** Closest to ADR-0017, but people without a policy repository would still have to install the CLI and apply a file.
- **Test the address before saving.** More convenient, but the form would become a way to probe a worker's network.

## Consequences
- \+ Adding a resource no longer requires knowing the YAML or which guides to read.
- \+ Git stays a first-class path: the same guide produces the files.
- − Thirteen types, 34 forms with their places, whose forms and instructions need maintaining, and a new resource type now needs one too. The instructions repeat runbook content. They should share one source where possible.
- − More documents will be owned by the console. Moving one to Git later means transferring its ownership (ADR-0042).
- − The connection test adds an RPC, short-lived shared state (`connection_tests`, kept 7 days) and an audit event (`resource.test`). The threat model covers it and the forms (TB7).
- − A worker older than this version never takes a test, so its resources answer "no worker".
- ADR-0017's "doesn't author policy in forms" has a note pointing here.

## Decided by the owner (2026-12-20)
1. The console may author resources in forms. This amends ADR-0017.
2. The guide may create a role, because a resource nobody can reach looks broken. Amended 2026-12-21: it may also give that new role to groups, in a `role_mapping` of its own.
3. Every resource type gets a guide, not only SSH and PostgreSQL.
4. Every type can be added for each cloud that Limen supports for it (2026-12-21).
5. The connection test ships with the guides, not later. It stops before a login: for SSH a login would need a certificate with no user behind it.
