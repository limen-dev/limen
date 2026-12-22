# Access reviews

Check on a schedule who can reach what, remove what isn't needed, and hand an auditor signed evidence of it.

## Run a review

```sh
limen admin review start --name "Q4 access review" --due-days 14
```

One also starts by itself every 90 days (`--review-interval` on the control plane; `0` turns that off).

Each item is one person (or bot) and one role, with how much they used it in the last 90 days. It goes to the role's owner, so label your roles first. Without an owner, items go to the admins.

```yaml
metadata: { name: dba, labels: { owner: dba-lead@example.com } }
```

## Decide

```sh
limen review ls
limen review items <review> --mine --open
limen review certify <item> -m "still on the team"
limen review flag <item> -m "moved to another team"
```

Or use **Reviews** in the console. Nobody reviews their own access. Items still open after the due date go to the admins.

## Deny overrides

Flagging needs a comment. It takes the role away within seconds, and ends all of the person's open sessions on the resources that role reaches. Limen can't change your identity provider's groups, so **ask the group's owner to remove the person too**. The override lifts itself when their next login shows the change, or after 30 days (`--override-days` when you start the review). **If the group is still there after that, so is the access.**

```sh
limen admin review overrides                       # what is withheld
limen admin review lift <id> --reason "…"          # give it back
```

The built-in `limen:admin` and `limen:auditor` roles can be reviewed but not withheld here. Remove those in your identity provider.

## Evidence packs

```sh
limen admin evidence --from 2026-07-01 --to 2026-10-01 --out q3.json
limen audit verify --evidence q3.json --ca-file internal-ca.pem
```

The pack is one signed file. An auditor checks it offline with only your CA certificate, and an edited pack fails. It covers at most 400 days and 50,000 rows in each section, and says so if it had to cut one.

| You are asked for | Look at |
|---|---|
| Access is approved, for a reason (SOC 2 CC6.1, CC6.2; ISO 27001 A.5.15, A.5.18) | `access_requests`, `access_grants` |
| Access is reviewed (SOC 2 CC6.2, CC6.3; ISO 27001 A.5.18) | `reviews`, `deny_overrides` |
| Access is removed (SOC 2 CC6.3; ISO 27001 A.5.18, A.8.2) | Grants' `expires_at` and `revoked_at`, `locks` |
| Emergency access is watched (ISO 27001 A.8.2) | Break-glass grants and their reviews |
| Rule changes are controlled (SOC 2 CC8.1) | `policy_changes` |
| Activity is logged and protected (SOC 2 CC7.2; ISO 27001 A.8.15) | `sessions`, and the [verified audit trail](../runbooks/audit-verify.md) |

This is guidance, not certification: your auditor decides what satisfies a control. Killed sessions and revoked workers aren't in the pack; find those in the audit trail.
