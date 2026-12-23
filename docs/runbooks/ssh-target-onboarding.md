# Add an SSH host

Your host trusts Limen's SSH certificate authority, and nobody needs a key on it. Limen signs in with a one-minute certificate for each session.

## 1. Trust Limen on the host

Get `ssh-user-ca.pub` from the control plane's exported CA directory. Then, on the host:

```sh
sudo install -m 0644 ssh-user-ca.pub /etc/ssh/limen-user-ca.pub
sudo tee /etc/ssh/sshd_config.d/limen.conf >/dev/null <<'CONF'
TrustedUserCAKeys /etc/ssh/limen-user-ca.pub
LogLevel VERBOSE
CONF
sudo sshd -t && sudo systemctl reload sshd
```

`LogLevel VERBOSE` puts the Limen session and user in the host's own log. The logins that policy grants must exist on the host.

If people reach the host only through Limen, you can also set `AuthorizedKeysFile none` and `PasswordAuthentication no`.

## 2. Describe the host

```sh
ssh-keyscan -t ed25519 web-1.internal 2>/dev/null | cut -d' ' -f2,3
```

**Check that key another way**, such as in your cloud console, before you trust it. Then:

```yaml
kind: resource
version: v1
metadata: { name: web-1, labels: { env: prod } }
spec:
  ssh: { address: "web-1.internal:22", host_key: "ssh-ed25519 AAAA..." }
  worker_selector: { pool: prod-vpc }
---
kind: role
version: v1
metadata: { name: prod-shell }
spec:
  allow:
    - resources: { kind: [ssh], labels: { env: [prod] } }
      ssh: { logins: [ubuntu] }
```

If you rebuild the host, update `host_key`.

## 3. Check it

```sh
limen ls
limen ssh ubuntu@web-1 -- hostname
```

| Message | What to do |
|---|---|
| `resource has no pinned host_key` | Add `host_key` |
| `the target rejected the session certificate` | Check `TrustedUserCAKeys`, and that the login exists on the host. Some systems refuse an account disabled with `!` in `/etc/shadow`; use `*` |
| `target host key doesn't match the pinned key` | The host changed, or the address points elsewhere. **Find out why** before you update the key |
| `no worker is connected that can reach web-1` | No worker's labels match `worker_selector` |
| `access denied to root@web-1` | Policy doesn't grant that login |
| `subsystem request failed`, from `scp` | The host has no SFTP subsystem. Add `Subsystem sftp internal-sftp`, or use `scp -O` |
