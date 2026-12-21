# ADR-0061: a brake on mass IdP refusals, and unlocking a user from the server

- Status: Accepted (the owner asked for both on 2026-12-21)
- Date: 2026-12-21

## Context
The IdP check (ADR-0047) locks a person when the IdP refuses their refresh token. A broken or re-created OIDC client, a wiped token store or a changed signing setup refuses everyone, which looks the same as everyone leaving: within one interval every person is locked and every session ended, admins included. ADR-0047 listed a brake as not built.

Separately, a lock an admin placed is lifted only by another admin. If none is left who can sign in, the only way out was to edit the database by hand, unaudited.

## Decision
**A brake.** `--idp-mass-refusal` (default 5, `0` off). When that many people were refused among the last four times as many people checked, the next refusal does not end the login or lock the person. They are shown as "refused along with many others", asked about again at the usual interval, and one `idp.check_failed` event (`kind: mass_refusal`) is raised when the brake goes on. `limen_idp_checks_total{outcome="held"}` counts them. The brake goes off by itself when the IdP vouches for people again.

- Up to four people are locked before it goes on. Their locks lift when they next sign in, as any lock by the IdP check does.
- Answers count for as long as a login can live (`--max-cert-ttl`), so in a small team the brake does not wear off and lock the last person.
- An IdP that cannot be reached is not a refusal; `--idp-check-failure` decides that case, as before.
- SCIM deactivations are explicit, so the brake does not apply to them.

**An unlock from the server.** `limen-control-plane unlock-user <username> --reason <why>` needs only the database URL, which the control plane's container already has. It writes a request that a running replica carries out within seconds, because the audit spool belongs to that process and an unlock must not stand without its event. The event is `user.unlock` by `system:server-recovery`, `via: server`, with the reason. A request no replica takes in 30 seconds is withdrawn, and none older than ten minutes is ever carried out.

## Consequences
- \+ An IdP fault no longer locks a whole company out.
- − When five or more people really leave at once (or in a team of under 20, within one login lifetime), the later ones keep the access they have until their login expires, at most `--max-cert-ttl`. They cannot sign in again. Lock them by hand to end it at once; the alert says to look.
- − Whoever holds the control plane's database credentials can unlock anyone. They already could, by editing the row; now there is a way that is audited.
- − The unlock does not help when the IdP itself is down: people still sign in through it.

## Alternatives
- **Root users outside the IdP:** a permanent password that skips the IdP is the account attackers look for. Rejected.
- **A share of everyone signed in** instead of the last few checked: a quarter of 1,000 people would be locked before it went on.
- **Unlocking directly from the command:** the audit event would be missing or come from a process with no spool.
