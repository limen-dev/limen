---
title: Security
description: What Limen protects against, what it doesn't, and how to report a problem.
---
What Limen does to keep access safe, and what it can't do.

## What it does

- **Logins expire.** A stolen certificate is useless once it expires, an hour by default, or as soon as you [lock the person](../runbooks/lock-user/).
- **Limen's own connections use mutual TLS.** The CLI, proxy, workers and control plane each prove who they are.
- **The worker checks what it connects to.** An SSH host needs a known key, and a database a certificate from a known CA.
- **No record, no session.** If Limen can't write the audit event, it refuses the action.
- **The trail can be checked.** Batches are signed and chained, and [verified on your machine](../runbooks/audit-verify/).
- **Signing keys stay in a key service.** In production, [KMS or its equivalent](../guides/ca-keys/) signs, and never gives the key out.
- **People can't approve themselves**: not an access request, a review or a policy change.
- **It is written in Rust**, with no `unsafe` code.

## What it can't do

- **It doesn't check your device.** Anyone who can use your signed-in laptop can use your access until it expires.
- **It doesn't judge what people do.** Inside a session, the target's own permissions decide. Give the accounts Limen uses as little as you can.
- **It can't spot an agent that was tricked.** It limits what the agent can reach, and records what it did.
- **It can't protect against its own control plane being taken over.** Whoever controls that can issue access. Guard it, its database and its keys.
- **Audited text can hold secrets** that someone typed into a command. Protect the audit store.

Limen hasn't had an outside penetration test, and [hasn't been verified in a real cloud](../status/).

## Read more

- [Threat model](https://github.com/limen-dev/limen/blob/main/docs/threat-model.md): each risk, and what is done about it
- [Design](https://github.com/limen-dev/limen/blob/main/docs/design.md) and [decision records](https://github.com/limen-dev/limen/tree/main/docs/adr)

## Report a problem

Report a vulnerability [privately on GitHub](https://github.com/limen-dev/limen/security), not in a public issue.
