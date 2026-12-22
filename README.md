<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" alt="Limen" width="320">
  </picture>
</p>

<p align="center"><b>Your engineers and their AI agents. One door, on the record.</b><br>Short-lived, recorded access to your infrastructure. Open source and self-hosted.</p>

<p align="center">
  <a href="https://github.com/limen-dev/limen/actions/workflows/rust.yml"><img alt="CI" src="https://github.com/limen-dev/limen/actions/workflows/rust.yml/badge.svg?branch=main"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-14B8A6"></a>
  <img alt="Written in Rust" src="https://img.shields.io/badge/written%20in-Rust-DEA584?logo=rust&logoColor=white">
  <a href="https://github.com/limen-dev/limen/milestones"><img alt="Roadmap" src="https://img.shields.io/badge/roadmap-milestones-5319e7"></a>
</p>

<p align="center">
  <a href="https://limen-dev.github.io/limen/docs/"><b>Docs</b></a> ·
  <a href="#try-it-on-your-laptop">Try it</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#what-is-not-verified-yet">What is not verified yet</a>
</p>

# Limen

Limen gives people, CI jobs and AI agents short-lived access to your servers, databases and clusters, and records what they do there.

You sign in with the identity provider you already have, and keep using `ssh`, `psql`, `kubectl` and the rest:

```sh
$ limen login --server limen.example.com      # sign in with your browser
$ limen ls                                    # what you can reach
$ limen ssh ubuntu@web-staging-1              # a recorded session
$ limen db connect orders-staging             # a local address for psql, with no password
$ limen request orders-prod --for 30m --reason "INC-123: orders table is locked"
```

Then replay the session in the console:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="website/public/console/replay-dark.jpg">
  <img src="website/public/console/replay-light.jpg" alt="The Limen console replaying a recorded SSH session on web-staging-1">
</picture>

> [!WARNING]
> **Limen is not ready for production.** Only release candidates exist, and it has only been tested against local stand-ins. See [what is not verified yet](#what-is-not-verified-yet).

## Why you might want it

| | Without it | With Limen |
|---|---|---|
| **Getting onto a server** | An SSH key that works until someone removes it | A certificate that expires in an hour |
| **Getting into a database** | A password that people copy and share | A login checked against policy. No person sees the password |
| **An AI agent needs data** | Your own key, pasted into its environment | Your short-lived login, only what policy allows, all on record |
| **A CI job deploys** | A long-lived secret in the CI settings | The job's own token becomes a 15-minute login |
| **Someone leaves** | Find every key and password they had | Deactivate them in your identity provider, and Limen ends their sessions within minutes ([once turned on](docs/guides/offboarding.md)) |
| **"Who ran that `DELETE`?"** | Depends on what the database logged | The statement, and the login that ran it, in a trail you can verify |

## What it connects to

<table>
  <tr>
    <td align="center" width="16%"><br><img src="assets/icons/terminal.svg" height="36" alt=""><br><br><b>SSH</b><br><br></td>
    <td align="center" width="16%"><br><img src="https://cdn.simpleicons.org/postgresql" height="36" alt=""><br><br><b>PostgreSQL</b><br><br></td>
    <td align="center" width="16%"><br><img src="https://cdn.simpleicons.org/mysql" height="36" alt=""><br><br><b>MySQL</b><br><br></td>
    <td align="center" width="16%"><br><img src="https://cdn.simpleicons.org/redis" height="36" alt=""><br><br><b>Redis, Valkey</b><br><br></td>
    <td align="center" width="16%"><br><img src="https://cdn.simpleicons.org/mongodb" height="36" alt=""><br><br><b>MongoDB</b><br><br></td>
    <td align="center" width="16%"><br><img src="https://cdn.simpleicons.org/kubernetes" height="36" alt=""><br><br><b>Kubernetes</b><br><br></td>
  </tr>
  <tr>
    <td align="center" width="16%"><br><img src="https://cdn.simpleicons.org/opensearch" height="36" alt=""><br><br><b>OpenSearch</b><br><br></td>
    <td align="center" width="16%"><br><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/elasticsearch/white"><img src="https://cdn.simpleicons.org/elasticsearch" height="36" alt=""></picture><br><br><b>Elasticsearch</b><br><br></td>
    <td align="center" width="16%"><br><img src="https://cdn.simpleicons.org/rabbitmq" height="36" alt=""><br><br><b>RabbitMQ</b><br><br></td>
    <td align="center" width="16%"><br><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/apachekafka/white"><img src="https://cdn.simpleicons.org/apachekafka" height="36" alt=""></picture><br><br><b>Kafka</b><br><br></td>
    <td align="center" width="16%"><br><img src="assets/icons/globe.svg" height="36" alt=""><br><br><b>Web apps</b><br><br></td>
    <td align="center" width="16%"><br><img src="assets/icons/network.svg" height="36" alt=""><br><br><b>Any TCP</b><br><br></td>
  </tr>
</table>

People sign in through any OIDC provider, such as Okta, Entra ID or Keycloak. CI jobs use their GitHub Actions or GitLab token. The audit trail goes to a bucket you own, and to Datadog or your SIEM if you like.

## Try it on your laptop

You need Docker, [Rust](https://rustup.rs), `protoc` (`brew install protobuf`), `curl` and an SSH client. The first build takes several minutes.

```sh
git clone https://github.com/limen-dev/limen && cd limen
deploy/compose/setup.sh --yes --stacks ssh,db        # Limen, a server and two databases
scripts/install-cli.sh                               # the CLI, into ~/.local/bin

# Sign in as admin@example.com, with the password "password"
limen --server localhost:3443 login --ca-file deploy/compose/.state/internal-ca.pem
limen ls
limen ssh ubuntu@web-staging-1
```

Then replay your session at `https://localhost:3443/console/`. Your browser warns about the local certificate: that is expected, and you shouldn't add it to your trusted certificates. The [quickstart](https://limen-dev.github.io/limen/docs/quickstart/) explains each step.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/how-it-works.dark.svg">
  <img src="docs/diagrams/how-it-works.light.svg" alt="You connect to the proxy, the one public address. A worker in your private network dials out to the proxy, signs in to your server for you and records the session. The control plane signs people in, holds policy, issues certificates and keeps the audit trail.">
</picture>

- **The control plane** signs people in, issues certificates, holds the policy and keeps the audit trail. It needs PostgreSQL.
- **The proxy** is the one public address. It checks each connection and passes it to a worker.
- **The worker** runs in your network, signs in to the target and records the session. It only connects outward, so your servers need no open inbound port.

Policy is YAML that you keep in Git, and nothing is allowed until a rule says so. If Limen can't record a session, it refuses it. [More on how it works](https://limen-dev.github.io/limen/docs/concepts/), or see it [in detail on AWS](docs/diagrams/README.md#1-how-limen-works).

## What is not verified yet

**Nothing has been verified against real AWS, Google Cloud, Azure, Okta or Datadog, or with a real AI agent.** Limen is tested against containers and local stand-ins for those services. The Helm chart and the Terraform modules have never been applied to a real cluster or cloud account, and there has been no penetration test.

Until that changes, evaluate Limen, but don't put it in front of production. The [status page](https://limen-dev.github.io/limen/docs/status/) goes item by item, and the [verification milestone](https://github.com/limen-dev/limen/milestone/21) tracks the work. What comes next is in the [milestones](https://github.com/limen-dev/limen/milestones).

## Documentation

**<https://limen-dev.github.io/limen/docs/>**

- [Connect to things](https://limen-dev.github.io/limen/docs/guides/cli/) with the CLI
- [Roll out Limen](https://limen-dev.github.io/limen/docs/guides/rollout/) for your team
- [Policy reference](https://limen-dev.github.io/limen/docs/reference/policy/)
- [Security](https://limen-dev.github.io/limen/docs/security/): what it protects against, and what it doesn't

Working on Limen itself? Start with [CONTRIBUTING.md](CONTRIBUTING.md), then the [design](docs/design.md), [decision records](docs/adr/README.md) and [threat model](docs/threat-model.md). Coding agents should read [AGENTS.md](AGENTS.md).

Found a vulnerability? Report it privately: see [SECURITY.md](SECURITY.md).

## Why "Limen"

*Limen* is Latin for "threshold", the root of the English word *liminal*. A threshold is where you stop until you're allowed in. That is the job: you prove who you are, Limen lets you across for a short, recorded visit, and the door closes behind you.

It's also short enough to type all day (`limen login`, `limen ssh`). Say it "LIE-men" or "LEE-men"; both are common.

## License

[Apache-2.0](LICENSE). Icons are from [Simple Icons](https://simpleicons.org) (CC0) and [Lucide](https://lucide.dev) (ISC). Product names and logos belong to their owners and appear here only to say what Limen works with.
