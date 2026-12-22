# The CLI

`limen` signs you in and connects you to things.

```sh
limen login --server limen.example.com   # opens your browser; --device if there is none
limen ls                                 # what you can reach
limen show orders-staging                # how to connect to one resource
limen connect orders-staging             # open it, whatever its type
limen logout
```

You give `--server` once; later commands remember it. Your login is a certificate in `~/.limen/` that lasts an hour by default. When it expires, run `limen login` again. `limen logout` also ends the sessions that login opened.

## Everyday commands

| To | Run |
|---|---|
| See who you are, your roles and the time left | `limen status` |
| Filter what you can reach | `limen ls --type postgres --label env=staging` |
| Open a shell, or run one command | `limen ssh ubuntu@web-1`, `limen ssh ubuntu@web-1 -- uptime` |
| Connect to a [database](databases.md) | `limen db connect orders-staging` |
| Connect to [Redis](redis.md), [MongoDB](mongodb.md) or [search](search.md) | `limen redis connect`, `limen mongo connect`, `limen search connect` |
| Connect to [RabbitMQ or Kafka](messaging.md) | `limen mq connect`, `limen kafka connect` |
| Use [Kubernetes](kubernetes.md) | `limen kube config` |
| Open a [web app](web-apps.md) or [TCP service](tcp.md) | `limen web open`, `limen tcp` |
| [Ask for access](access-requests.md) | `limen request orders-prod --for 30m --reason "INC-123" --wait` |
| Find out why you can't reach something | `limen explain orders-prod` |
| Find out what is broken | `limen doctor` |

Every command and option is in the [CLI reference](../cli-reference.md).

## Plain ssh, scp, rsync and git

```sh
limen config ssh --install

ssh ubuntu@web-staging-1
scp build.tar.gz web-staging-1:/tmp/
git clone web-staging-1:/srv/repo.git
```

This adds one `Include` line to `~/.ssh/config`. The included file lists your SSH resources and is rewritten at every login. It holds no key. `limen config ssh --uninstall` removes it.

- A Limen resource with the same name as one of your own `Host` entries takes its place.
- **SSH port forwarding is refused**, so VS Code Remote-SSH and JetBrains Gateway don't work.
- `scp` needs an SFTP subsystem on the host. Without one, use `scp -O`.

## Local addresses

`limen db`, `redis`, `mongo`, `search`, `mq`, `kafka` and `tcp` open an address on your machine that needs no password. Point your usual client at it.

```sh
limen db connect orders-staging --listen 127.0.0.1:5433 --detach   # a fixed port, in the background
limen conns ls
limen conns stop <id>
```

- **Anyone who can reach the address acts as you.** It listens on your machine only; don't forward the port. On a shared machine, use `--socket PATH` where the command has it.
- Each connection is its own audited session, so a client with a pool opens several.
- Ctrl-C stops it. Commands with `--idle-timeout` also stop after an hour without a connection.
- `--detach` works on macOS and Linux, and ends when your login does.

## When something fails

`limen doctor` checks the proxy, certificate, network, clock and login in order, and says how to fix what failed. Add a resource name to check that too:

```text
$ limen doctor
✔ proxy    localhost:3443 (from the last login)
✔ ca       1 CA certificate pinned
✔ network  [::1]:3443 accepts connections
✔ tls      the proxy's certificate is signed by the pinned CA
✔ clock    in step with the proxy
✖ login    the login for developer@example.com expired 12m ago
           → `limen login`
```

A refused connection tells you which role to ask for, who approves it, and the command to run.

## Private certificates

The CLI trusts what your operating system trusts. If your server uses a private CA, pass it once with `limen login --ca-file internal-ca.pem`; it stays pinned, even after `limen logout`. If the server later gets a public certificate, run `limen login --system-roots` once.

`limen audit verify` always needs Limen's own CA. Once you use a public certificate, pass it with `--ca-file`.

## Scripts and settings

- `limen ls --json` gives stable output for scripts, and `limen ls -q` prints only names.
- `LIMEN_SERVER` sets the server and `LIMEN_HOME` moves `~/.limen`.
- `NO_COLOR=1` turns colour off. `limen config animations --off` stops the animations.
- `limen config completions zsh > ~/.zfunc/_limen` installs shell completions.
- `limen config mcp` lets an [AI assistant](ai-agents.md) see what you can reach.
