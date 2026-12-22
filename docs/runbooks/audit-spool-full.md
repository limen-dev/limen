# Audit spool full

Each component queues audit events on disk (the *spool*) until they are delivered. If the audit store can't be reached, the queue grows. **Nothing is lost while it has room. When it is full, new sessions and logins are refused.**

## Notice it

- `limen_audit_spool_pending` rises: events are waiting.
- `limen_audit_ship_errors_total` rises: deliveries fail. The `consumer` label says which one (`s3`, `datadog`, `jsonl`, `ocsf`, `console`).
- The control plane logs `audit sink failing`, with the reason.

## Fix it

1. **Find the reason** in the log, and fix it:
   - **S3:** the control plane's permissions, the KMS key, the bucket policy, or the network.
   - **Datadog:** the API key (`DD_API_KEY`) or the address.
   - **A proxy or worker:** its connection to the control plane, or an expired certificate.
2. **Wait.** The queue empties by itself. Watch `limen_audit_spool_pending` fall to 0.
3. **[Verify the audit trail](audit-verify.md).**

**Don't delete spool files.** They hold events that exist nowhere else.

Need room while you fix it? Raise `--audit-spool-max-bytes` (default 512 MiB) and restart the component. The queue survives the restart, but restarting a proxy or worker ends its open sessions.

**Don't set `LIMEN_AUDIT_FAILURE_MODE=degrade` to get past an outage** unless you accept losing audit events.
