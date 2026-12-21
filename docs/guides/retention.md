# How long Limen keeps things

Limen deletes old history from its database every minute, in small batches. You set how long each kind stays with flags on the control plane ([ADR-0060](../adr/0060-history-retention.md)). Use the same values on every replica.

| What | Flag (environment) | Default | Limits |
|---|---|---|---|
| Recent events, SQL statements, Kubernetes and web requests | `--activity-retention` (`LIMEN_ACTIVITY_RETENTION`) | `30d` | at least `1d`, not longer than sessions |
| Ended sessions | `--session-retention` (`LIMEN_SESSION_RETENTION`) | `400d` | at least `90d` |
| Finished access requests, grants, reviews, overrides, lifted locks, self-test runs | `--evidence-retention` (`LIMEN_EVIDENCE_RETENTION`) | `400d` | |
| Decided policy changes | `--policy-change-retention` (`LIMEN_POLICY_CHANGE_RETENTION`) | `90d` | |
| Searchable events and recording text | `--search-retention` (`LIMEN_SEARCH_RETENTION`) | `30d` | |
| People the identity provider disabled | `--idp-purge-after` (`LIMEN_IDP_PURGE_AFTER`) | `90d` | [offboarding](offboarding.md#deleting-the-record) |

`0s` keeps that kind for ever, except for search. The control plane refuses to start with a value outside the limits.

Open sessions, pending requests, active grants, open reviews and active locks are never deleted, whatever their age.

## The audit trail and recordings

These are in your bucket, and Limen never deletes from it. Set how long they stay on the bucket itself. With the Terraform `audit` module on AWS:

| Variable | Default | Meaning |
|---|---|---|
| `retention_days` | `400` | Delete audit objects and recordings after this. `0` keeps them for ever |
| `object_lock_days` | `0` | Nobody can delete an object before this, not even the account root. Can only be turned on when the bucket is created |

For the other clouds, see [Google Cloud](cloud-google.md#audit-storage) and [Azure](cloud-azure.md#audit-storage).

Keep the bucket at least as long as the database, so what the console shows can always be checked against the record.

## What a shorter period changes

- **Access reviews** call access unused after 90 days without a session, which is why sessions stay at least that long.
- **`limen policy suggest`** and **policy replay** refuse a window longer than what is kept.
- **Evidence packs** say so when their period starts before what is kept.

## Watching it

`limen_retention_deleted_total` counts deleted rows by `table`. After you shorten a period, it rises until the backlog is gone.
