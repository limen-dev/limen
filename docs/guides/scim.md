# SCIM

With SCIM, people appear in Limen before they first sign in, and deactivating them locks them within seconds. It is optional.

> **Unverified:** built from Okta's published requests, never run against a real Okta.

SCIM grants nothing by itself. Roles still come from the person's groups when they sign in.

## Turn it on

```sh
LIMEN_SCIM_TOKEN=$(openssl rand -base64 36)     # on the control plane; at least 32 characters
```

The address is `https://limen.example.com/scim/v2`. Okta needs a [publicly trusted certificate](deploy.md#the-proxys-public-certificate) on it.

**Protect the token.** Whoever holds it can create, lock and delete people, though not give them roles. Alert on `limen_scim_requests_total{outcome="unauthorized"}`: someone is trying a wrong one.

## Set up Okta

1. Add a **SCIM 2.0** app with that address, unique field `userName`, and HTTP Header authentication with the token.
2. Enable Create Users, Update User Attributes, Deactivate Users and Push Groups.
3. **Assign only the people who should have Limen.** Okta pushes nobody else.
4. Push the groups that your `role_mapping` names.

`userName` must match the name in the person's ID token (the control plane's `--username-claim`).

## What happens

| In Okta | In Limen |
|---|---|
| Someone is assigned | They appear on the **Users** page |
| They join a pushed group | The page shows what they will get at their next sign-in |
| They leave a pushed group | Logins that relied on it end at once. Needs [offboarding](offboarding.md) turned on |
| They are deactivated | They are locked and their logins end. Reactivating them lifts it, but never an admin's lock |

Okta doesn't send deletions, so a deactivated person stays listed until you delete them or the [90-day clean-up](offboarding.md#deleting-the-record) does, if offboarding is on.

## Limits

Built for what Okta sends: no bulk operations, sorting or schema endpoints. Other providers may not work.
