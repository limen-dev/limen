# Lock a user

Cut someone off now: a lost laptop, a compromised account, or a session that looks wrong.

```sh
limen admin lock alice@example.com --reason "laptop stolen"
limen admin locks                     # who is locked, by whom and why
limen admin unlock alice@example.com
```

New logins, SSH sessions and API calls are refused at once. Other new sessions are refused, and open ones end, within about 10 seconds. Recordings are kept. For a CI job, lock `bot:<name>`.

To end one session and leave the person signed in:

```sh
limen admin kill-session <session id> --reason "unexpected command"
```

The session id is in the console and the audit trail.

## If nobody can unlock

A locked admin can't unlock themselves, so **keep at least two admins**. If you are stuck, run this where the control plane runs:

```sh
kubectl -n limen exec control-plane-core-0 -- \
  limen-control-plane unlock-user alice@example.com --reason "the only admin was locked"
```

It takes effect within seconds and is audited.

## Good to know

- **You can't lock anyone while the control plane is down.** Locks made earlier still apply.
- **A process they left running on a server keeps running.** So may a database statement that has already started.
- **"The change was applied but audit is unavailable"** means the lock works but wasn't recorded. Fix the [audit queue](audit-spool-full.md), and note the lock yourself.
- **Locks are by user name.** If your identity provider renames someone, lock the new name too.
- Someone deactivated in your identity provider is locked for you: see [offboarding](../guides/offboarding.md).
