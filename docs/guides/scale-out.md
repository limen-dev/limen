# Scale out

Run several control planes, proxies and workers, and add, replace or remove them without ending sessions or losing audit events.

> **Unverified:** tested on a local Docker stack, not behind a cloud load balancer or on a real cluster.

## What to know first

| Component | Copies share | Each copy keeps |
|---|---|---|
| Control plane | PostgreSQL and the signing keys | Its audit spool |
| Proxy | Nothing | Its tunnels and audit spool |
| Worker | Nothing | Its sessions, and recordings until they are uploaded |

The **audit spool** is the disk queue for events that haven't reached your audit store yet. Where that disk lives decides what you can lose:

| `--spool-mode` | Use it when | If the control plane is killed |
|---|---|---|
| `durable` (default) | The disk outlives the process, such as a volume | Nothing is lost. It continues when it restarts |
| `ephemeral` | The disk goes too, such as on Fargate | Events not yet shipped are lost, up to 60 seconds of them. The verifier shows the gap |

`LIMEN_AUDIT_S3_FLUSH` shortens that window.

## Grace periods

A component finishes its work after SIGTERM. **Give it longer than its drain time before you kill it:**

| Component | Drain setting | Default | Grace period |
|---|---|---|---|
| Control plane | `--drain-timeout` | 20 s | drain + 10 s |
| Proxy | `--drain-timeout-secs` | 20 s | drain + 10 s |
| Worker | `--drain-timeout-secs` | 600 s | drain + 20 s |

That is `terminationGracePeriodSeconds` on Kubernetes and `stopTimeout` on ECS. Auto Scaling groups need a lifecycle hook.

## Control planes

**Add one.** Give it its own id (`LIMEN_ID`, or the host name) and the same database, keys and audit settings. Check that `limen_control_plane_replicas` goes up by one. It gets traffic within about 5 minutes (`--max-connection-age-secs`), as proxies and workers reconnect.

**Remove one.** Send SIGTERM, and wait for `limen_control_plane_replicas` to recover before the next.

**One was killed.** Restart it with the same id and volume. If it was `ephemeral`, [verify the audit trail](../runbooks/audit-verify.md) to see what was lost.

**One is gone for good, but its volume is left.** Mount the volume where nothing else uses it, with the control plane's environment, and send its events through another:

```sh
limen-spool-adopt --dir /path/to/spool --expect-id control-plane-3
```

It exits 0 when nothing is left. Some events may arrive twice; none are lost.

## Proxies

**Add one** with a [join token](../runbooks/worker-enrollment.md). **Remove one** with SIGTERM: workers reconnect through another proxy, and open sessions get the drain time to finish.

Give a proxy a volume if you can't accept losing audit events it hasn't sent.

## Workers

**Add one** with a [join token](../runbooks/worker-enrollment.md). Sessions go to the less loaded workers that can serve the resource.

**Remove one** with SIGTERM. It takes no new sessions and waits for the open ones, up to its drain time. **Then it ends the rest.** To end none, first wait for `limen_worker_sessions_active` to reach 0.

A worker takes 200 sessions by default (`--max-sessions`). Add workers when `limen_worker_sessions_active / limen_worker_sessions_max` passes about 60%.

**Names.** `--name` gives a component a readable name, if its join token allows it. To reuse the name of one that lost its disk, revoke the old one first with `limen admin revoke`.

## Many people behind one address

Limen limits each IP address. If an office shares one, raise these:

| Symptom | Raise | On |
|---|---|---|
| "too many requests; slow down" (30 logins a minute) | `--unauthenticated-rate-per-minute`, `--unauthenticated-burst` | Control plane |
| Connections reset at once (50 a second) | `--accept-rate-per-second`, `--accept-burst` | Proxy |

## Database connections

Each control plane uses up to 16 (`--database-max-connections`). Check that against your database's limit.

## When something looks wrong

| Symptom | What to do |
|---|---|
| "no capacity" | Every worker is full. Add workers, or raise `--max-sessions` |
| "another live replica uses this id" | Two control planes share an id. If the old one just died, wait 15 seconds |
| The spool grows on one replica | See [audit spool full](../runbooks/audit-spool-full.md) |
| A new control plane gets no traffic | The name that proxies dial must resolve to it |

Limen is designed for about 500 people.
