# ADR-0060: How long the database keeps history

- Status: Proposed. The owner asked on 2026-12-21 for periodic cleanup with periods an admin can configure; the shape below is not yet accepted.

## Context
A cleanup job already deleted events, SQL statements, Kubernetes and web requests after 30 days and decided policy changes after 90, but the periods were fixed in the code. Ended sessions, access requests, grants, reviews, overrides and lifted locks were never deleted, so those tables only grew.

## Decision
- **Four periods, as control plane flags**, next to the existing `--search-retention` and `--idp-purge-after`:

  | Flag | Default | Covers |
  |---|---|---|
  | `--activity-retention` | 30 days | recent events, SQL statements, Kubernetes and web requests |
  | `--session-retention` | 400 days | ended sessions |
  | `--evidence-retention` | 400 days | finished access requests, grants, reviews, overrides, lifted locks, self-test runs |
  | `--policy-change-retention` | 90 days | decided policy changes |

  `0s` keeps that history for ever. 400 days is the longest evidence pack and the audit bucket's default in Terraform.
- **Flags, not a page in the console.** Whoever can shorten the periods can make their own history disappear from the console. A flag needs access to the deployment, which leaves its own trail. The audit bucket keeps the record either way.
- **The audit trail is not deleted by Limen.** The control plane can add to the bucket and not delete from it; the bucket's own rule (`retention_days`, `object_lock_days` in Terraform) decides.
- **Nothing in use is deleted:** open sessions, pending requests, grants that have not ended, open reviews, active locks and overrides stay whatever their age. A session with no recorded end goes 30 days after its period, since its end was lost.
- **Shorter history must not give wrong answers.** `--session-retention` is at least 90 days, because access reviews call access unused after 90. Policy suggestions and replay refuse a window longer than what is kept. An evidence pack says when its period starts before it. Activity is never kept longer than sessions.
- **In batches, on one replica at a time,** for at most about 20 seconds per table a minute, so a large first cleanup catches up without long locks.

## Consequences
- **Upgrading deletes history older than 400 days** that was kept until now. Set the flags to `0s` first to keep it.
- \+ The database stops growing with age, only with use.
- − Old recordings outlive the session row that links to them; find them by session id in the bucket.

## Alternatives considered
- **Editable in the console**, audited and with a floor. More convenient, but it needs a settings store that does not exist, and the point above.
- **Partitioned tables**, dropped by month. Cheaper deletes at large scale; worth it only if the batches cannot keep up.
