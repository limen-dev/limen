# AI agents

An agent isn't a kind of user in Limen. It is a program that works with somebody's login, and which login depends on where it runs.

| The agent runs | It uses | The audit trail shows |
|---|---|---|
| On your laptop: Claude Code or another harness in your terminal | Your own login, through the `limen` command | You |
| In a CI job | The job's login ([bots](bots.md)) | `bot:<name>`, with the repository, run and commit |
| On a server or in a cluster that issues OIDC tokens | A login for that workload, set up the same way as a CI job's | `bot:<name>` |

In all three, policy decides what it can reach, SSH sessions are recorded, and database statements are audited.

**Unverified:** none of these has been run with a real agent runtime. Logins with a platform token were tested against a stand-in issuer ([bots](bots.md)).

## On your laptop

Sign in with `limen login`, then let the agent run `limen` commands, such as `limen ssh web-staging-1 -- systemctl status nginx`. Two things to know first:

- **It can do what you can do.** Limen can't tell the agent from you, so it has your whole access until your login expires, and its work is recorded under your name. Sign in as someone with a narrow role if you can, and have your agent ask before it runs commands.
- **To let it look without connecting,** add the [read-only MCP server](#let-your-assistant-ask-what-you-can-reach) and don't let it run `limen` itself.

## In a CI job

Nothing changes because the job runs an agent: it signs in with the job's token. Follow [bots](bots.md), and give the job the narrowest role that does the work.

## On a server or in a cluster

The agent's workload gets a `bot` document, as a CI job does. It names the one token that may sign in, and the roles it gets. This example is for an agent in a Kubernetes pod, on a cluster whose OIDC issuer the control plane can reach over https:

```yaml
kind: role
version: v1
metadata: { name: staging-diagnose, description: What the incident agent may do. }
spec:
  cert_ttl: 15m
  allow:
    - resources: { kind: [ssh], labels: { env: [staging] } }
      ssh: { logins: [ubuntu] }
---
kind: bot
version: v1
metadata: { name: incident-agent, description: Looks at failing staging servers. }
spec:
  join:
    method: oidc
    issuer: https://oidc.cluster.example.com
    match:
      sub: system:serviceaccount:agents:incident-agent
  roles: [staging-diagnose]
  max_ttl: 15m
```

Mount a projected service account token with the audience `limen` in the pod. Then the agent, or the script that starts it, runs:

```sh
limen login --bot oidc --token-file /var/run/secrets/limen/token
limen ssh web-staging-1 -- systemctl status nginx
```

For what each refusal means, see [bots](bots.md).

### What you get

- **A short login.** 15 minutes by default, an hour at most. Each token signs in once, so a longer task needs a fresh token to sign in again.
- **Limits from policy.** The agent reaches what its roles list and nothing else. It can't hold a built-in role such as `limen:admin`, ask for access or approve a request. It can't open internal web apps.
- **Its own name in the audit trail.** Sessions and statements carry `bot:incident-agent`, with `actor_type: bot`. SSH sessions are recorded. Find them with `limen audit search user:bot:incident-agent`.
- **A way to stop it.** `limen admin lock bot:incident-agent --reason "…"`, or **Disable** in the console, stops new logins and ends its open sessions.

### What to plan for

- **An agent can be talked into things.** Text it reads, such as a log line or a web page, can carry instructions. Limen doesn't detect that. It limits what the agent can reach and records what it did, so give it the narrowest role that does the job, and a read-only database role where you can.
- **The login is on the agent's machine.** Anything else running there can use it until it expires.
- **The trail names the login, not the agent.** If a person or another script uses the same login, their work looks the same as the agent's.

### Not built yet

[ADR-0032](../adr/0032-ai-agents-as-principals.md) holds the proposal: mark each session with the agent that ran it, give that agent less access than the person it works for, and ask a person to approve single actions.

## Let your assistant ask what you can reach

`limen config mcp serve` is a [Model Context Protocol](https://modelcontextprotocol.io) server built into the CLI. It lets an assistant on your machine ask what you can reach through Limen, and why you can't reach something. It is **read-only** and uses your own login, so it grants nothing you don't already have.

### Set it up

Install the CLI as usual, then sign in and add the server to your agent:

```sh
limen login
limen config mcp
```

`limen config mcp` prints the command for Claude Code, which looks like `claude mcp add --scope user limen -- /path/to/limen config mcp serve`, and a JSON block for other clients. Run the command it prints. The `limen config mcp serve` inside it is what your agent starts; you don't type it yourself.

`--scope user` makes it available in every project. Without it, Claude Code adds the server only to the directory you ran the command in.

For any other client that reads an `mcpServers` block (a `.mcp.json`, for example), run `limen config mcp`. It prints the Claude Code command and a JSON block with the full path of your `limen`, and changes no file. If you use a proxy other than the last one you signed in to, run `limen --server host:port config mcp` so the snippet carries it.

Logins are short-lived. When yours expires, every tool answers `run limen login`. The agent cannot sign in for you, and that is deliberate.

### What the assistant can do

| Tool | Runs | Answers |
|---|---|---|
| `limen_status` | `limen status --json` | Who you are, your roles, when the login expires |
| `limen_ls` | `limen ls --json` | The resources you may reach, optionally by text, type or labels |
| `limen_show` | `limen show --json` | One resource: type, labels, how you may access it |
| `limen_explain` | `limen explain --json` | Why you can or cannot reach a resource, and what would let you |
| `limen_requests` | `limen requests --json` | Your own access requests, optionally by status |

There is no tool that connects, requests, approves, locks or changes anything. To get access you run `limen request` yourself, and a person approves it in the console.

### What to know before you enable it

- **The assistant sees what you see.** If you hold `limen:admin`, so does the assistant's read access. Results (resource names, labels, request reasons) are sent to whichever model provider the agent uses.
- **Audit shows you, not the assistant.** It has no identity of its own here; its calls are your calls.
- **Treat results as data.** A label or a reason is text someone typed. The server tells the model so, but that is advice, not a control.
- **Limits.** Each call is cut off after 30 seconds and its output after 256 KiB.

The design and its threats are in the [threat model](../threat-model.md) (TB15) and [ADR-0032](../adr/0032-ai-agents-as-principals.md).
