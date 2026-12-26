# How long Limen keeps things

Limen deletes old history from its database for you. Set how long with flags on the control plane, the same on every replica.

| What | Flag | Default |
|---|---|---|
| Recent events, SQL statements, Kubernetes and web requests | `--activity-retention` | `30d`, at least `1d` |
| Ended sessions | `--session-retention` | `400d`, at least `90d` |
| Finished access requests, reviews, lifted locks, self-tests | `--evidence-retention` | `400d`, at least `--review-interval` and `--selftest-interval` |
| Decided policy changes | `--policy-change-retention` | `90d` |
| What [search](audit-search.md) finds | `--search-retention` | `30d` |
| People your identity provider disabled | `--idp-purge-after` | `90d` |

`0s` keeps that kind for ever, except for search. Activity can't be kept longer than sessions, and the control plane won't start with a value outside these limits. Open sessions, active grants and active locks are never deleted.

Requests to a web app count as one session per login and app, like `kubectl` requests to a cluster. The requests themselves are activity: after `--activity-retention` the session stays and its list of requests is empty.

A shorter period also limits how far back [`policy suggest`](policy-tooling.md#remove-access-nobody-uses), [replay](policy-tooling.md#replay-recorded-sessions) and [evidence packs](access-reviews.md#evidence-packs) can look.

## The audit trail and recordings

These are in your own bucket, and **Limen never deletes from it**. Set the period on the bucket, at least as long as the database's. With the Terraform `audit` module on AWS:

| Variable | Default | Meaning |
|---|---|---|
| `retention_days` | `400` | Delete after this. `0` keeps everything |
| `object_lock_days` | `0` | Nobody can delete before this, not even the account root. Only when the bucket is created |

For other clouds, see [Google Cloud](cloud-google.md#audit-storage) and [Azure](cloud-azure.md#audit-storage).
