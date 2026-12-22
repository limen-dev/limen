---
title: How it works
description: Certificates, the three programs, policy and the audit trail, on one page.
---
When you run `limen ssh web-1`, four things happen:

1. **You are signed in.** `limen login` sent you to your identity provider and gave you a certificate that lasts an hour. Its key never leaves your machine.
2. **Policy decides.** Your groups give you roles, and your roles say what you can reach. Without a rule that allows it, the answer is no.
3. **A worker connects you.** It runs next to the server and signs in for you. You never see the server's credentials.
4. **It is written down.** The session is recorded. If it can't be, it doesn't start.

## The three programs

| Program | Does | Runs |
|---|---|---|
| **Control plane** | Signs people in, issues certificates, holds policy, and keeps the audit trail and the console | Centrally, with PostgreSQL |
| **Proxy** | The one public address. Checks each connection and sends it to a worker | At the edge |
| **Worker** | Connects to your servers and records what happens | In your private network |

**Workers only connect outward**, to the proxy. Your servers need no open inbound port.

## Policy

Policy is YAML that you keep in Git. This lets developers use `ubuntu` on staging servers, and nothing else:

```yaml
kind: role
version: v1
metadata: { name: staging-shell }
spec:
  allow:
    - resources: { kind: [ssh], labels: { env: [staging] } }
      ssh: { logins: [ubuntu] }
---
kind: role_mapping
version: v1
metadata: { name: my-idp }
spec:
  - { idp_group: developers, roles: [staging-shell] }
```

You can [test it, preview who gains access, and ask why someone was refused](../guides/policy-tooling/). Every field is in the [policy reference](../reference/policy/).

## More access, for a while

Some roles grant nothing until you ask. You give a reason, someone approves, and the access ends by itself, along with the sessions it allowed. See [access requests](../guides/access-requests/).

## People, CI jobs and agents

- **People** come from your identity provider. [Deactivate someone there](../guides/offboarding/), and Limen ends their access within minutes.
- **CI jobs** sign in with the token their platform gives them, so you store no secret. See [CI jobs](../guides/bots/).
- **AI agents** use the login of wherever they run. See [AI agents](../guides/ai-agents/).

## The audit trail

Events go to a bucket you own. Each batch is signed and linked to the one before, so [one command](../runbooks/audit-verify/) shows whether anything was removed or changed.

Values that are likely to be secret, such as Redis values, message contents and the values in SQL, are left out by default.

## If the control plane goes down

Open sessions keep working. New ones, except SSH, still work for 5 minutes, because proxies and workers hold a signed copy of the policy. After that they are refused. See [control plane down](../runbooks/control-plane-outage/).

## Words you will meet

| Word | Means |
|---|---|
| **Resource** | Something you can reach: a server, database, cluster or app |
| **Role** | What someone can reach, and as whom |
| **Grant** | Access that was asked for and approved, and ends by itself |
| **Bot** | A CI job or workload with its own login |
| **Lock** | Stops someone at once, and ends their sessions |
