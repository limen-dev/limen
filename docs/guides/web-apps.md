# Web apps

Put an internal web app such as Grafana behind your single sign-on, on its own HTTPS address. Every request is checked and audited.

> **Unverified:** tested with a local identity provider and test apps only.

## Open an app

```sh
limen web open grafana-staging        # --no-browser prints the address instead
```

Or go straight to its address and sign in.

## Add an app

Point the app's host name at the proxy, and make sure the [proxy's certificate](deploy.md#the-proxys-public-certificate) covers it. The [console](../runbooks/console.md) must be on, since it handles the sign-in.

```yaml
kind: resource
version: v1
metadata: { name: grafana-staging, labels: { env: staging } }
spec:
  web:
    host: grafana.apps.example.com             # what people open
    address: "grafana.internal.example:443"    # where the worker finds it
    tls_ca_file: /etc/limen/upstream-ca.pem
  worker_selector: { pool: staging-vpc }
---
kind: role
version: v1
metadata: { name: grafana-users }
spec:
  allow:
    - resources: { kind: [web], names: [grafana-staging] }
      web: { methods: [GET, HEAD], path_prefixes: ["/"] }
```

| Field | Meaning |
|---|---|
| `tls_server_name` | The name in the app's certificate, if it isn't the one in `address` |
| `health_path` | A path to check, such as `/api/health` |
| `identity_headers` | `true` tells the app who the user is (below) |
| `insecure_dev` | Local development only: plain HTTP to the app. The worker also needs `LIMEN_ALLOW_INSECURE_WEB_TARGETS=true` |

`web: {}` allows everything. `methods` and `path_prefixes` narrow it, and are checked on every request.

## Tell the app who is signed in

With `identity_headers: true`, the proxy sends the user and their roles in `X-Limen-*` headers, and a signed token in `X-Limen-Identity`.

**Have the app verify the token.** It is an ES256 JWT with issuer `urn:limen:control-plane` and the app's host as audience. The keys are at `/console/web/jwks.json`. Don't trust the plain headers alone.

## What is audited

Each request, with its status, size and duration. Query values, bodies and cookies are not recorded. WebSockets are logged when they open and close.

## Limits

- [Bots](bots.md) can't open web apps.
- WebSockets work over HTTP/1.1, only from the app's own pages: another app on the same domain is refused. They close when the sign-in expires. `CONNECT` isn't supported.
