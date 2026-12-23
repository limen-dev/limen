# Security principles

What Limen protects, what it accepts, and how to decide. Written for contributors and coding agents, so that effort goes to the risks that matter here. The full analysis is the [threat model](threat-model.md), which wins if the two disagree. To report a vulnerability, see the root [`SECURITY.md`](../SECURITY.md).

## What we protect most
1. **CA private keys.** Whoever can sign can be anyone.
2. **Policy.** Changing it grants access.
3. **The audit trail and recordings.** They must be complete and tamper-evident.
4. **Target credentials**, which only workers hold, and **session content**, which can contain customer data.

## Who we defend against
An attacker on the internet, a malicious insider with a valid login, code running on a user's laptop, **one** compromised component (proxy, worker or target), an attacker in a target's network, and the supply chain.

Out of scope for v1: a compromised identity provider, a compromised AWS root account or KMS itself, and physical attacks.

## Never weaken
These hold even when it costs convenience, and never bend to make a test pass:
- **Deny by default**, and an explicit `deny` always wins.
- **Every component connection uses mTLS.** Workers only dial out.
- **Audit fails closed** by default. Nothing is dropped silently.
- **Secrets are never logged.** Wrap them in `limen_core::secret::Secret`, and keep them out of URLs, traces, metrics and audit events.
- **The server decides.** Check access on every request, in the control plane, proxy or worker. A client's claim or a hidden link is not a control.
- **Clients name resources, never addresses.** Workers take the destination from signed policy.
- **No `unsafe`.** Input from the network has size limits and strict parsing.

## Accepted, so don't build around it
Raise it if a change makes one of these worse. Otherwise leave it alone. The complete list is in [threat model §6](threat-model.md#6-accepted-residual-risks-v1).
- A compromised worker sees the sessions it serves and can use its resources' database roles.
- A compromised proxy can replay user certificates it observed until they expire.
- A local process can use an open loopback listener while it is open.
- A stolen live console cookie works until it expires or is ended. There is no device binding.
- Existing sessions continue when the control plane is down, and new non-SSH sessions are allowed for a short grace period ([design §9](design.md#9-failure-semantics-adr-0011)).
- Admins are trusted with a lot, including naming any address in policy. We make their actions attributable and can require a second person for changes that widen access.
- **The dev stack is insecure on purpose.** Static users, the password `password` and fixed tokens in `deploy/compose` and `demos/` are not findings. They must never become defaults elsewhere.

## Deciding
- **Does it cross a trust boundary?** If not, prefer the simple version. Code that only handles data its own component produced doesn't need a second layer of validation.
- **Fail closed** when identity, policy or audit is in doubt. A convenience, such as a refreshed list or a hint, may fail with a warning.
- **Name the attacker.** A new control should say who it stops, from the list above. If it stops nobody on it, leave it out.
- **Say what remains.** Record the residual risk instead of implying there is none.
- **Ask the owner** before accepting a new risk, relaxing anything under "Never weaken", or adding friction for every user.

A new entry point, credential type or data store updates the [threat model](threat-model.md) in the same PR.
