# Connect your identity provider

People sign in to Limen through your identity provider. Any provider that speaks OpenID Connect works. This page uses Okta as the example.

> **Unverified:** tested with Dex, not with a real Okta. The Okta steps come from its documentation.

Limen needs three things: an **issuer** URL, a **client** for the CLI, and an ID token with a verified **email** and the person's **groups**.

## 1. Find the issuer

In Okta, go to Security → API → Authorization Servers and use `default` or your own. Copy the issuer exactly, such as `https://<org>.okta.com/oauth2/default`.

## 2. Add the groups claim

On that authorization server:

1. **Scopes → Add Scope:** `groups`.
2. **Claims → Add Claim:** name `groups`, in the **ID Token**, always, type **Groups**. Filter with "Starts with" `limen-` to send only the groups that matter.

## 3. Create the CLI client

Applications → Create App Integration → **OIDC** → **Native Application**:

- **Grants:** Authorization Code, Refresh Token, and Device Authorization for machines without a browser.
- **Redirect URI:** `http://127.0.0.1/callback`. The CLI uses a random port. If Okta insists on an exact match, use `limen login --device`, which needs no redirect.
- **Assignments:** the people who may sign in.

There is no client secret.

## 4. Create the console client

Only if you want the console. Create a **Web Application** with Authorization Code and the redirect URI `https://limen.example.com/console/callback`. Then follow [set up the console](../runbooks/console.md).

## 5. Configure Limen

On the control plane:

```sh
LIMEN_OIDC_ISSUER=https://<org>.okta.com/oauth2/default
LIMEN_OIDC_CLIENT_ID=<the native app's client id>
LIMEN_BOOTSTRAP_ADMIN_GROUPS=limen-admins      # so the first admin can sign in
```

Then map groups to roles in your policy:

```yaml
kind: role_mapping
version: v1
metadata: { name: okta }
spec:
  - { idp_group: limen-db-readonly, roles: [db-readonly] }
```

A change to someone's groups applies the next time they sign in.

If your provider never sends `email_verified` but verifies addresses itself, set `LIMEN_OIDC_ALLOW_UNVERIFIED_EMAIL=true`. A token that says `false` is always refused. To use another claim as the user name, set `LIMEN_OIDC_USERNAME_CLAIM`.

Limen asks for the scopes `openid,email,profile,groups`. If your provider rejects `groups`, set `LIMEN_OIDC_SCOPES` without it, and have the provider always send the claim.

## 6. Check it

```sh
limen login
limen status      # your name and roles
```

**No roles?** The token has no `groups` claim, or no `role_mapping` matches. Check that the claim goes in the ID token, that the `groups` scope exists, and that the filter lets the group through.

## Next

- [Offboarding](offboarding.md): end someone's access when you deactivate them.
- [SCIM](scim.md): have people appear in Limen before they sign in.
