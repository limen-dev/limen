# Control plane down

What still works when every control plane is down, and what to do.

| | First 5 minutes | After that |
|---|---|---|
| Open sessions | Keep working | Keep working |
| New database, Redis, Kubernetes and TCP sessions | Work, if the person is already signed in | Refused |
| New SSH sessions | Refused | Refused |
| Logins, the console, locks, approvals, policy changes | Unavailable | Unavailable |
| Audit events | Queued on disk | Queued, until the [spool is full](audit-spool-full.md) |

**Anyone whose login expires during the outage is out** until a control plane is back. Logins last an hour by default.

The 5 minutes are a grace period: `LIMEN_POLICY_GRACE_SECS` on proxies, `LIMEN_POLICY_GRACE` on workers.

## Notice it

- `limen_policy_snapshot_age_seconds` climbs on every proxy and worker. Alert at half the grace period.
- People see "control plane unreachable". `limen doctor` names the failing step.

## What to do

1. **Bring one control plane back.** One is enough. Check its logs, the database and the key service: it needs both.
2. **Don't restart proxies or workers.** That ends open sessions and helps nothing.
3. **Watch `limen_policy_snapshot_age_seconds` fall** back to a few seconds.
4. **Afterwards,** wait for `limen_audit_spool_pending` to reach 0, then [verify the audit trail](audit-verify.md).

**Must you stop someone during the outage?** You can't lock them. Stop the proxy or worker they connect through.

**Will it last longer than the grace period?** You can raise the grace settings and restart the proxies and workers, which ends their open sessions. Locks and removed access then stay unnoticed for longer, so put it back afterwards.
