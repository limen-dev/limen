# Access requests

Let people ask for access they don't normally have. An approver agrees, the access lasts a limited time, and then it ends, along with the sessions it allowed.

## Ask

```sh
limen request orders-prod --for 30m --reason "INC-123: orders table is locked" --wait
limen requests                 # yours
limen requests cancel <id>
```

`limen ls` shows what you can ask for. In the console, use **Request access** on a resource. Access starts within about 20 seconds of approval.

## Approve

```sh
limen requests --approvals
limen requests approve <id> -m "ok for 30 minutes"
limen requests deny <id> -m "use staging"
```

In the console, **Access → Waiting for me** also shows what the person did on that resource in the past 30 days. You can't approve your own request.

## Make a role requestable

```yaml
kind: role
version: v1
metadata: { name: prod-db-readonly }
spec:
  allow:
    - resources: { kind: [postgres], labels: { env: [prod] } }
      db: { roles: [limen_read], databases: ["*"] }
  request:
    who: [developers]                     # groups that may ask
    approvers: [sre-leads]                # groups that may approve
    approver_users: [alice@example.com]   # and named people
    approvals_required: 2                 # different people; default 1
    max_duration: 2h                      # default 2h, at most 7d
    ticket_pattern: '^(INC|OPS)-[0-9]+'   # the reason must match
```

A reason is always asked for, unless you set `require_reason: false`. The role grants nothing until a request is approved, and then only on the one resource that was asked for. Requesters and approvers can sign in even if they hold no other role.

## Emergencies

A `break_glass` role is granted at once, with a reason and no approver, for at most an hour:

```yaml
spec:
  break_glass: true
  allow: [ ... ]
  request: { who: [developers] }
```

```sh
limen request web-prod --break-glass --for 20m --reason "prod is down"
```

**It grants access without asking anyone**, so send its alerts to a channel people watch. Afterwards, `limen audit search 'user:alice after:2h'` shows what was done.

## End access early

```sh
limen admin revoke-grant <id> --reason "…"
```

Sessions end within about 10 seconds. To cut someone off entirely, [lock them](../runbooks/lock-user.md).

## Notifications

Set these on the control plane:

| Flag | Sends |
|---|---|
| `--notify-slack-url` | A Slack message |
| `--notify-webhook-url`, `--notify-webhook-secret` | A signed JSON POST |
| `--break-glass-slack-url`, `--break-glass-webhook-url` | Emergencies only, marked critical |
| `--notify-include-details` | Adds who, what and why. Without it, a message holds only an id and a link |

To check a webhook, compare `X-Limen-Signature` with `sha256=HMAC(secret, X-Limen-Timestamp + "." + body)`, and reject old timestamps. Messages only notify: approval always happens signed in to Limen. URLs must be `https`. A message that can't be sent is dropped after a few tries, so alert on `limen_notifications_total{outcome="failed"}`. **Unverified** with real Slack or a real webhook.

## Limits

- A pending request lapses after 24 hours. One person can have 20 waiting.
- [Bots](bots.md) can't ask. Give them the role directly.
