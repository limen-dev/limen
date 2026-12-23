# Export to a SIEM

Limen can write a copy of its audit trail in [OCSF](https://schema.ocsf.io), a format that Splunk, Microsoft Sentinel, Google Chronicle and similar tools can read.

> **Unverified:** no SIEM has read these files yet. Check your first import before you build detections on it.

It is a copy for searching. To prove what happened, use the original trail and [`limen audit verify`](../runbooks/audit-verify.md).

## Turn it on

1. Create a **separate** bucket and key. The audit bucket also holds session recordings, which your SIEM shouldn't see. On AWS, set `ocsf = { enabled = true }` on the [`audit` Terraform module](../../deploy/terraform/modules/audit/README.md).
2. Start the control plane with the bucket. It refuses to start if this is the audit bucket or key, or if there is no other audit store:

| Flag | Meaning |
|---|---|
| `--audit-ocsf-s3-bucket` | The bucket on S3 |
| `--audit-ocsf-gcs-bucket` | Or on Google Cloud Storage |
| `--audit-ocsf-azure-container` | Or on Azure, as `<storage account>/<container>` |
| `--audit-ocsf-s3-kms-key` | S3 only: the key. With the Terraform module it is required, as the full ARN in `ocsf_kms_key_arn` |
| `--audit-ocsf-s3-prefix` | A prefix that ends in `/` |
| `--audit-ocsf-s3-endpoint` | Another S3 endpoint than the audit bucket's |
| `--audit-ocsf-s3-flush` | Write a file at least this often. Default `60s` |
| `--audit-ocsf-max-lag-bytes` | How far behind it may fall before it skips (below). Default 256 MiB. Must be below `--audit-spool-max-bytes` |

3. Give the SIEM read access to that bucket only. The module's `reader_policy_json` output does that.

Files are gzipped, one JSON event per line, at `dt=YYYY-MM-DD/hour=HH/`. A record can arrive twice with the same `metadata.uid`.

## What a record holds

Each record is OCSF 1.9.0:

- `metadata.uid` is the original event's id.
- `unmapped.limen` holds the original event's kind, session and data.
- `actor.user`, `src_endpoint.ip`, `status_id` and the HTTP fields are set when the event has them.

**Commands and queries are included as people typed them**, with the same hiding rules as the [original trail](databases.md#what-is-audited). Fields whose *name* looks like a secret are replaced with `[redacted]`, but a password typed into a command is not. Protect the SIEM as you protect the audit bucket.

## If the bucket is down

Limen retries. If the export falls too far behind, it skips records so that it can't fill the spool and stop sessions. The skipped events are still in the original trail. **Alert on any increase in `limen_audit_ocsf_skipped_total`**, since the SIEM shows no sign of the gap.

## Not built

Amazon Security Lake (it needs Parquet), and pushing over HTTPS.

## Mapping

Where the activity depends on the event, it comes from the HTTP method, the Kubernetes verb or the kind of SQL statement.

<!-- BEGIN_OCSF_MAPPING -->
| Limen event | OCSF class (uid) | Activity (id) | Severity |
|---|---|---|---|
| `auth.login` | Authentication (3002) | Logon (1) | Informational |
| `auth.logout` | Authentication (3002) | Logoff (2) | Informational |
| `auth.denied` | Authentication (3002) | Logon (1) | Low |
| `session.start` | Network Activity (4001) | Open (1) | Informational |
| `session.end` | Network Activity (4001) | Close (2) | Informational |
| `ssh.exec` | SSH Activity (4007) | exec (99) | Informational |
| `db.query` | Datastore Activity (6005) | by statement class | Informational |
| `db.query.end` | Datastore Activity (6005) | Other (99) | Informational |
| `db.bootstrap` | Datastore Activity (6005) | Other (99) | Informational |
| `search.request` | HTTP Activity (4002) | by method | Informational |
| `search.response` | HTTP Activity (4002) | by method | Informational |
| `redis.command` | Datastore Activity (6005) | Other (99) | Informational |
| `mongo.command` | Datastore Activity (6005) | Other (99) | Informational |
| `mongo.command.end` | Datastore Activity (6005) | Other (99) | Informational |
| `mq.operation` | API Activity (6003) | Other (99) | Informational |
| `mq.summary` | API Activity (6003) | Other (99) | Informational |
| `kafka.request` | API Activity (6003) | Other (99) | Informational |
| `kafka.summary` | API Activity (6003) | Other (99) | Informational |
| `kube.request` | API Activity (6003) | by verb | Informational |
| `web.request` | HTTP Activity (4002) | by method | Informational |
| `web.response` | HTTP Activity (4002) | by method | Informational |
| `web.websocket` | HTTP Activity (4002) | by method | Informational |
| `policy.change` | Entity Management (3004) | Update (3) | Informational |
| `policy.suggest` | API Activity (6003) | Read (2) | Informational |
| `policy.shadow_deny` | Base Event (0) | shadow deny (99) | Medium |
| `policy.replay` | Base Event (0) | policy replay (99) | Informational |
| `policy.write_denied` | Base Event (0) | policy write denied (99) | Low |
| `policy.ownership_transfer` | Entity Management (3004) | Move (5) | Informational |
| `policy.change_pending` | Entity Management (3004) | policy change review (99) | Informational |
| `policy.change_decided` | Entity Management (3004) | policy change review (99) | Informational |
| `worker.enroll` | Entity Management (3004) | Enroll (6) | Informational |
| `join_token.create` | Entity Management (3004) | Create (1) | Informational |
| `session.recording` | API Activity (6003) | Create (1) | Informational |
| `user.lock` | Entity Management (3004) | Suspend (12) | Low |
| `user.unlock` | Entity Management (3004) | Resume (13) | Informational |
| `user.delete` | Entity Management (3004) | Delete (4) | Informational |
| `user.provision` | Entity Management (3004) | Create (1) | Informational |
| `user.groups_change` | Entity Management (3004) | Update (3) | Informational |
| `idp.offboard` | Entity Management (3004) | Suspend (12) | Low |
| `idp.check_failed` | Base Event (0) | idp check failed (99) | Medium |
| `session.kill` | Network Activity (4001) | Close (2) | Low |
| `component.revoke` | Entity Management (3004) | Unenroll (7) | Low |
| `access.request` | Entity Management (3004) | access request (99) | Informational |
| `access.approve` | Entity Management (3004) | access approve (99) | Informational |
| `access.deny` | Entity Management (3004) | access deny (99) | Informational |
| `access.grant` | Authorize Session (3003) | Assign Roles (3) | Informational |
| `access.revoke` | Entity Management (3004) | access revoke (99) | Informational |
| `access.expire` | Entity Management (3004) | access expire (99) | Informational |
| `access.break_glass` | Authorize Session (3003) | Assign Roles (3) | High |
| `access.cancel` | Entity Management (3004) | access cancel (99) | Informational |
| `audit.search` | API Activity (6003) | Read (2) | Informational |
| `audit.verify_access` | API Activity (6003) | Read (2) | Informational |
| `resource.created` | Entity Management (3004) | Create (1) | Informational |
| `resource.deleted` | Entity Management (3004) | Delete (4) | Informational |
| `resource.discovered` | Entity Management (3004) | Create (1) | Informational |
| `resource.relabel` | Entity Management (3004) | Create (1) | Informational |
| `resource.review` | Entity Management (3004) | Other (99) | Informational |
| `resource.stale` | Entity Management (3004) | Other (99) | Informational |
| `resource.test` | Entity Management (3004) | Other (99) | Informational |
| `review.start` | Entity Management (3004) | access review (99) | Informational |
| `review.decide` | Entity Management (3004) | access review (99) | Informational |
| `review.complete` | Entity Management (3004) | access review (99) | Informational |
| `access.deny_override` | Entity Management (3004) | access deny override (99) | Informational |
| `evidence.export` | API Activity (6003) | Create (1) | Informational |
| `selftest.run` | Base Event (0) | controls self-test (99) | Informational |
| `session.watch.start` | Base Event (0) | session watch (99) | Informational |
| `session.watch.stop` | Base Event (0) | session watch (99) | Informational |
<!-- END_OCSF_MAPPING -->
