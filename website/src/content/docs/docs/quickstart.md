---
title: Quickstart
description: Run Limen on your laptop, open a recorded SSH session, and replay it.
---
Run all of Limen on your laptop, with a sign-in page, a server to reach and some made-up data.

**This is only for trying it out.** Every password is `password`.

## What you need

| | |
|---|---|
| Docker with Compose 2.24 or later | [OrbStack](https://orbstack.dev) or Docker Desktop, running |
| Rust and `protoc`, to build the CLI | [rustup](https://rustup.rs), and `brew install protobuf` |
| `curl` and an SSH client | macOS has both |

It is tested on macOS, and not on Linux or Windows.

## 1. Start it

```sh
git clone https://github.com/limen-dev/limen && cd limen
deploy/compose/setup.sh --yes --stacks ssh,db
```

This starts Limen with an SSH server and two databases. The first build takes several minutes. Without options, it asks what to include.

## 2. Sign in

```sh
scripts/install-cli.sh
limen --server localhost:3443 login --ca-file deploy/compose/.state/internal-ca.pem
```

This builds the CLI into `~/.local/bin`. A browser opens: sign in as `admin@example.com` with the password `password`.

`--ca-file` is only for this local setup. With a real server you run `limen login --server limen.example.com`.

## 3. Look around

```sh
limen ls
```

```text
NAME                  KIND        ACCESS AS                LABELS
orders-mysql-staging  ● mysql     limen_read, limen_write  env=staging team=payments …
orders-staging        ● postgres  limen_read, limen_write  env=staging team=payments …
web-staging-1         ● ssh       ec2-user, ubuntu         env=staging …
```

**ACCESS AS** is who you can be there: a login on a server, or a role in a database.

## 4. Connect

```sh
limen ssh ubuntu@web-staging-1
```

Run a few commands, then `exit`. Try a database too:

```sh
limen db connect orders-staging --db-role limen_read
```

It prints a `psql` command to run in another terminal.

## 5. Replay it

Open `https://localhost:3443/console/` and sign in as the same person. Go to **Sessions**, open the one you just had, and play it.

Your browser warns about the certificate, because it is a local one. That is expected here. Don't add it to your system's trusted certificates.

## Try being someone else

Run `limen logout` first, then sign in again. The password is always `password`.

| User | Can reach |
|---|---|
| `developer@example.com` | Read-only databases, and a shell on staging |
| `auditor@example.com` | Read-only SQL, and no shell |
| `oncall@example.com` | The same as the admin, but the login lasts 15 minutes |
| `guest@example.com` | Nothing: the login is refused, and audited |

## If something goes wrong

- **"user locked":** you signed in twice as the same person. Run `limen logout` and sign in again. If it stays, sign in to the console, which lifts it.
- **Anything else:** run `limen doctor`.

To stop it and delete its data, run `deploy/compose/setup.sh down`.

## Next

- [How it works](../concepts/)
- [The CLI](../guides/cli/)
- [Roll out Limen](../guides/rollout/) for your team
- [Everything in the local stack](../reference/compose-stack/)
