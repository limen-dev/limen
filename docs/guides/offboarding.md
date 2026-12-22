# Offboarding

Deactivate someone in your identity provider, and Limen ends their logins and sessions within minutes. You turn this on once.

> **Unverified:** tested with Dex and a stand-in, not with Okta, Entra or another hosted provider.

To cut someone off **right now**, [lock them](../runbooks/lock-user.md).

## Turn it on

Give the control plane a key. Limen uses it to encrypt the refresh tokens it checks with:

```sh
LIMEN_IDP_TOKEN_KEY=$(openssl rand -base64 32)     # keep it in your secret store
```

In your identity provider, allow `offline_access` and refresh tokens for the CLI's client, and include the groups claim in refreshed tokens. Make refresh tokens last at least as long as `--max-cert-ttl`: an expired one reads as a deactivated person.

## What happens

Limen asks your identity provider about each login every 5 minutes:

| In your identity provider | In Limen |
|---|---|
| The person is deactivated | Their logins and sessions end, and they are locked. The lock lifts itself if they can sign in again, but an admin's lock never does |
| They lose a group that gave them a role | That login ends. They can sign in again with what they have left |
| It can't be reached | Sessions continue, and `idp.check_failed` is raised |

New groups apply at the next sign-in. Bots aren't checked.

**A login without a refresh token isn't checked.** That includes logins from before you turned this on. The **Users** page shows them as "not checked", and they last until they expire.

## Settings

| Flag | Default | Meaning |
|---|---|---|
| `--idp-check-interval` | `5m` | How often to check. `0s` turns it off |
| `--idp-check-failure` | `open` | `closed` ends logins that can't be confirmed within `--idp-check-grace` (`1h`) |
| `--idp-mass-refusal` | `5` | Stop locking people after this many refusals (below). `0` turns it off |
| `--idp-purge-after` | `90d` | Delete the record of someone disabled this long ago. `0s` keeps it |
| `--idp-ignore-groups` | off | For providers that leave groups out of refreshed tokens |

## When many people are refused at once

A broken client looks like everyone leaving. After 5 people are refused among the last 20 checked, Limen stops locking, raises an alert, and marks the rest on the **Users** page.

- **If the provider is broken,** fix it. People already locked are unlocked when they next sign in.
- **If they really left,** [lock them](../runbooks/lock-user.md). Otherwise they keep access until their login expires.

In a team smaller than five, set the number lower. The smallest is 2.

## Deleting the record

Limen deletes the record of someone your identity provider disabled after 90 days. To do it sooner, use **Delete** on their page in the console. Their sessions, recordings and audit events stay. Someone an *admin* disabled is never deleted automatically. The clean-up needs `LIMEN_IDP_TOKEN_KEY` too.

## What to watch

- `limen_idp_checks_total{outcome="failed"}` rising means offboarding has stopped working.
- `limen_idp_checks_total{outcome="held"}` above zero means the mass-refusal brake is on.
- `limen_idp_checks_total{outcome="groups_missing"}` means a refreshed token had no groups claim. Limen keeps that login, so losing the **last** matching group isn't noticed. [SCIM](scim.md) closes that gap.

**Refresh tokens are valuable.** Someone with both the database and the key could use them. Keep their lifetime short.

## With Dex

**Removing someone from Dex's configuration doesn't offboard them.** Dex answers with a server error, which Limen treats as an outage, so their login continues. [Lock them](../runbooks/lock-user.md) as well.

Give Dex PostgreSQL storage: with memory or SQLite, a refresh request hangs.

**Signing in twice as the same person locks them.** Dex cancels the first login's refresh token, which looks like a deactivation. Run `limen logout` before you sign in again. If you are locked, signing in to the console lifts it.
