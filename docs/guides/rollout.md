# Roll out Limen

The whole path, from nothing to your team running `limen login`. Each step says how to check it before you go on.

> **Unverified:** nobody has run the Terraform or the Helm chart against a real cloud yet. Do your first rollout in staging, and [tell us](https://github.com/limen-dev/limen/issues) what was wrong.

## Before you start, decide

| Decision | Recommendation |
|---|---|
| Where it runs | Kubernetes. The Helm chart can mount your public certificate; the ECS example can't yet |
| Identity provider | The one your people already use |
| Public name | One name, such as `limen.example.com` |
| First admins | A small group in your identity provider, such as `limen-admins` |

## 1. Connect your identity provider

Follow [connect your identity provider](okta.md). You need an issuer URL and a client id.

**Check:** a test user's ID token has `email`, `email_verified: true` and `groups`.

## 2. Install Limen

Follow [deploy](deploy.md). Set `LIMEN_BOOTSTRAP_ADMIN_GROUPS` on the control plane to your admin group, and keep the admin ports (3081, 3444, 3090) private.

**Check:** `kubectl -n limen rollout status statefulset/control-plane-core` returns.

## 3. Set up the public name

Point the name at the proxy's load balancer. **The load balancer must pass TCP through**, because the proxy needs to see client certificates. Then choose how people will trust the proxy:

| Option | People do | Choose it when |
|---|---|---|
| **A public certificate** (best) | Nothing | You can get one for the name |
| **Your company's certificate** | Nothing | Your company CA is already on every laptop |
| **Limen's own certificate** | `limen login --ca-file internal-ca.pem`, once. The file isn't secret: send them the one from the [install](deploy.md#on-kubernetes), or on ECS from the `internal-ca` secret | You can't get one yet |

To install the first two, see [the proxy's public certificate](deploy.md#the-proxys-public-certificate).

**Check:** from another machine, `limen doctor --server limen.example.com` passes the TLS check without a CA file.

## 4. Sign in and write policy

```sh
limen login --server limen.example.com
limen status                                # limen:admin should be there
```

Nobody can reach anything yet. Start from `examples/policy/` and the [policy reference](../policy.md), then:

```sh
limen admin apply policy/ --dry-run
limen admin apply policy/ --require-tests
```

Keep policy in Git, and apply it from CI with a [bot](bots.md).

**Check:** `limen policy who-can <resource> --active` lists the people you expect.

## 5. Add workers and resources

A worker runs next to what you want to reach, and only connects **out**. Add workers in the chart, or [by hand](../runbooks/worker-enrollment.md).

**Check:** `limen admin components` shows each worker with its tunnels up.

Then add your resources: [SSH hosts](../runbooks/ssh-target-onboarding.md), [databases](databases.md), [Kubernetes](kubernetes.md), [web apps](web-apps.md) and the rest. [Discovery](discovery.md) can find them in your cloud accounts.

## 6. Bring in your team

Send them this:

> ```sh
> brew install limen-dev/tap/limen
> limen login --server limen.example.com
> limen ls
> ```
>
> If something is wrong, run `limen doctor`.

Without Homebrew, download the archive for Linux or macOS from the [releases](https://github.com/limen-dev/limen/releases) and check it against `SHA256SUMS`. There is no Windows build.

## 7. Keep it running

- [Monitoring](metrics.md): what to alert on.
- [Upgrading](../runbooks/upgrading.md).
- [Offboarding](offboarding.md), so that leavers lose access by themselves.
- [Verify the audit trail](../runbooks/audit-verify.md) regularly.

## When something goes wrong

| What you see | What to do |
|---|---|
| `the server's certificate isn't trusted` | Give the proxy a certificate the laptop trusts, or pass `--ca-file` |
| The same, for someone who used Limen before | An old CA is pinned. Run `limen login --system-roots` once |
| `certificate expired` from the server | Delete the proxy's data directory and [enroll it again](../runbooks/worker-enrollment.md) |
| `certificate in … expired at …` from a worker | It was offline too long. Delete its data directory and enroll it again |
| `limen status` shows no roles | See [check it](okta.md#6-check-it) |
| `no server selected` | Pass `--server` |
