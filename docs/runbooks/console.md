# Set up the console

Turn on the [web console](../guides/console.md) at `https://limen.example.com/console/`.

## 1. Create a client in your identity provider

A **confidential** web client, separate from the CLI's:

- Redirect URI: `https://limen.example.com/console/callback`, exactly.
- Authorization code with PKCE, and the scopes `openid email profile groups`.

## 2. Configure the control plane

Set these on every replica:

| Setting | Value |
|---|---|
| `LIMEN_CONSOLE_PUBLIC_URL` | `https://limen.example.com`, with no path. Without it, the console is off |
| `LIMEN_CONSOLE_OIDC_CLIENT_ID` | Default `limen-console` |
| `LIMEN_CONSOLE_OIDC_CLIENT_SECRET` | From your secret store |
| `LIMEN_CONSOLE_SESSION_TTL` | How long a sign-in lasts. Default `8h` |

## When something is wrong

| Symptom | What to do |
|---|---|
| Sign-in loops, or "login state does not match this browser" | Start again from `/console/` in the same browser, and allow its cookies |
| "Sign-in unavailable" | The control plane can't reach the identity provider (check `LIMEN_OIDC_INTERNAL_URL`) or the database |
| `redirect_uri` mismatch | The redirect URI must match exactly |
| A resource shows "no worker" | No worker has the labels its `worker_selector` asks for |
| A recording "failed its integrity check" | It doesn't match the hash taken when the session ended. **Treat it as an incident**, and [verify the audit trail](audit-verify.md) |
| A recording is "unavailable" | Check the control plane's access to the bucket |
| A session shows as "unknown" | Its proxy died before it ended. The audit trail has the details |
| The player is blank | Something between the proxy and the browser changed the `Content-Security-Policy` header |
