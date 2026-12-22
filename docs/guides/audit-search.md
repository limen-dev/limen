# Search the audit trail

Find who did what, from the command line or the **Audit trail** page in the console.

```sh
limen audit search 'drop table user:alice@example.com after:7d'
limen audit search '"systemctl restart" resource:web-prod kind:ssh.exec' --json
```

Results link to the recording at that moment.

## Filters

Every word must appear. Put a phrase in quotes.

| Filter | Example |
|---|---|
| `user:` | `user:alice@example.com`, `user:bot:deploy-staging` |
| `resource:` | `resource:orders-prod` |
| `kind:` | `kind:ssh.exec`, `kind:db.query`, `kind:kube.request`, `kind:auth.denied` |
| `session:` | `session:<id>` |
| `after:`, `before:` | `after:7d`, `before:2026-10-01`. Also `90m`, `24h`, `2w` |
| `outcome:` | `outcome:ok`, `outcome:denied` |

## Who can search

Admins, and people with the built-in `limen:auditor` role. Auditors can read events and play recordings, and change nothing:

```yaml
kind: role_mapping
version: v1
metadata: { name: auditors }
spec:
  - { idp_group: auditors, roles: ["limen:auditor"] }
```

**Every search is audited too**, with who looked for what.

## What is searched

The last 30 days of events, commands and queries. Set `--search-retention` on the control plane to change that. For older events, set `--search-history-url` to link results to the same search in another tool; it can use `{query}`, `{user}`, `{resource}`, `{kind}`, `{after}` and `{before}`.

Common secrets are masked before anything becomes searchable, but **not every secret will be caught**.

**Text inside SSH recordings isn't searched** unless you start the control plane with `--search-recordings`. It then keeps the first 256 KiB of each session's output, including whatever was on the screen.

This is a copy for finding things. To prove that nothing was changed, [verify the audit trail](../runbooks/audit-verify.md).
