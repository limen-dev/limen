# AI agents

An AI agent uses the login of wherever it runs. Your policy decides what it can reach, and its work is on the record.

| The agent runs | It uses | The audit trail shows |
|---|---|---|
| On your laptop, such as Claude Code | Your login | You |
| In a CI job | The job's login ([bots](bots.md)) | `bot:<name>`, with the repository, run and commit |
| On a server or in a cluster | A login for that workload | `bot:<name>` |

> **Unverified:** none of this has been run with a real agent runtime.

## On your laptop

Sign in with `limen login`, and let the agent run `limen` commands:

```sh
limen ssh web-staging-1 -- systemctl status nginx
```

**It can do whatever you can do**, until your login expires, and it is recorded as you. Use a narrow role if you can, and have the agent ask before it runs commands.

## In a CI job

Follow [bots](bots.md), and give the job the narrowest role that does the work.

## On a server or in a cluster

Give the workload its own `bot` document. This one is for a Kubernetes pod, on a cluster whose OIDC issuer the control plane can reach over https:

```yaml
kind: role
version: v1
metadata: { name: staging-diagnose }
spec:
  allow:
    - resources: { kind: [ssh], labels: { env: [staging] } }
      ssh: { logins: [ubuntu] }
---
kind: bot
version: v1
metadata: { name: incident-agent }
spec:
  join:
    method: oidc
    issuer: https://oidc.cluster.example.com
    match:
      sub: system:serviceaccount:agents:incident-agent
  roles: [staging-diagnose]
  max_ttl: 15m
```

Mount a service account token with the audience `limen` in the pod, then:

```sh
limen login --bot oidc --token-file /var/run/secrets/limen/token
limen ssh web-staging-1 -- systemctl status nginx
```

The login lasts 15 minutes by default and an hour at most. Each token signs in once, so a longer task needs a fresh one. The agent can't ask for more access, approve requests, open web apps or be an admin.

To stop it, run `limen admin lock bot:incident-agent --reason "…"`.

## Let your assistant see what you can reach

`limen config mcp` sets up a **read-only** [MCP](https://modelcontextprotocol.io) server. Your assistant can then answer "what can I reach?" and "why can't I reach this?".

```sh
limen login
limen config mcp      # prints the command for Claude Code, and JSON for other clients
```

It can list resources, show one, explain a refusal and list your requests. It can't connect, request, approve or change anything.

**Results go to the assistant's model provider.** That includes resource names, labels and request reasons. The assistant sees what you see, so an admin's assistant sees everything.

## Before you rely on it

- **An agent can be talked into things.** A log line or a web page can carry instructions. Limen doesn't detect that; it limits what the agent can reach.
- **The login is on the agent's machine.** Anything else running there can use it until it expires.
- **The trail names the login, not the agent.** Two programs sharing a login look the same.

Marking sessions by agent, and asking a person to approve single actions, are [planned](../adr/0032-ai-agents-as-principals.md), not built.
