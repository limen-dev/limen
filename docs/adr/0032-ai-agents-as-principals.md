# ADR-0032: AI agents as principals

- Status: Proposed (a direction from ADR-0031; to be designed properly before anything is built)
- Date: 2026-10-15

## Context
Automation is no longer only CI jobs. Software agents, driven by language models, now run commands, query databases, and call tools on people's behalf, often with far more freedom than a pipeline step and with credentials handed to them in a prompt or an environment variable. The risks are different from a CI job's: the agent's actions aren't fixed in a script, its input can be attacked (prompt injection), and "who authorised this?" is often a person who isn't watching.

Machine identities (ADR-0019) already give automation its own audited principal with short-lived credentials and no stored secret. An agent should be a kind of that, not a loophole around it.

## Decision (direction, not a contract)
- **An agent is a bot with a `kind: agent` flavour**, named `agent:<name>`, with everything a bot has (no long-lived secret, a short lifetime, exact join rules, lock, kill, recordings, the CI-run style context) and some things a bot doesn't need.
- **It joins on behalf of a person or a team.** The join names who is accountable (a user, or an IdP group), and the audit trail records it on every event, next to the agent's own identity and, where the platform provides one, the run or conversation id.
- **Narrow by default.** Agent roles can only be granted what is listed, never through group mappings; lifetimes are shorter than a bot's (minutes); sessions are recorded with the full transcript.
- **Approval per action.** Through ADR-0025 an agent's role can require a person's approval for specific actions (an elevated database role, a destructive statement, access to production), with the agent's stated reason shown to the approver. Routine reads stay automatic.
- **Tool access, not just shells.** Whatever Limen brokers (SSH, databases, later Kubernetes, web apps) can be offered to an agent as a tool, for example through the Model Context Protocol, so access goes through policy, audit, and recording instead of around them.
- **Detection.** Dashboards separate people, bots, and agents; an agent acting outside its usual pattern is an alert in the same way a person's would be.

## What is deliberately not decided
How an agent proves who it is (a platform-issued token, a signed attestation from the agent runtime, or an approval from the accountable person at start-up), what the first integration is, whether tool access is exposed as an MCP server in the CLI, the proxy, or a separate component, and what "transcript" means for each protocol. Each needs a short spike against a real agent runtime before this ADR is accepted.

## Consequences
- ADR-0019's `bot` document and the certificate marker (`limen://actor/…`) are the base; an `agent` actor type extends them without a new login path.
- Approvals (ADR-0025) and recordings stay the controls that matter most, which is why they come before this.
- Nothing in Phase 4 implements this; it is listed so the bot design isn't narrowed in a way that blocks it.

## Amendment: spike 0 and desk analysis of the open questions (2026-11-06)
The status stays Proposed. This records what was built and what reading Limen at `0bc7da6` (ADR-0019, ADR-0025, ADR-0042 as built) suggests for the questions above. **Nothing below was run against a real agent runtime**; each answer is a recommendation for the owner, and spikes 1 to 3 are still to do.

- **Spike 0 is built:** `limen config mcp serve` (#268), a read-only stdio server in the CLI with five tools (`status`, `ls`, `show`, `explain`, `requests`). It runs the CLI with `--json` as the logged-in person, so it grants nothing new and has no agent identity. It has not been tested against a live login. Threat model: TB15. `policy who-can` and `what-can` are left out because they read local policy files or need `limen:admin`.
- **Where the server lives:** in the CLI first (`limen config mcp serve`). A separate component is justified only by a remote, multi-tenant server that many agents connect to, which has a larger attack surface and no demand yet. The separate `mcp-server-limen` repository was archived for this reason.
- **How an agent proves who it is:** a platform-issued OIDC token through the existing bot join (ADR-0019), with no new login path. A signed attestation needs a trust root nobody has defined. Approval by the accountable person at start-up is an additional control, not the proof. A local desktop agent has no workload identity; today it can only use the person's own login, which is not an agent identity. The accountable person must come from something the issuer vouches for or from the `bot` document, never from a claim the agent makes about itself.
- **Transcripts:** SSH is the best understood (the session recording plus the tool call and stated reason, linked by session id, redacted before storage). For databases, statements and row counts, not result rows (ADR-0033 already audits one `db.query` per statement without parameter values). Kubernetes and web apps are undecided.
- **Blocker found:** bots cannot request access (ADR-0025, as built), so approval per action for an agent is impossible until Limen lets agents request. Bots also never hold built-in roles, which should stay true for agents.
- **First action tool, when allowed:** a wrapper over `limen request --wait`, because approval is the control that matters most; then SSH.
- **Stop condition (unchanged):** if `limen config mcp serve` proves little used, drop the idea.

## Amendment: an agent is not a kind of user (2026-12-19)
The owner pointed out that bots and agents serve different purposes. A bot is a CI job or similar automation. An agent can run anywhere: on a person's machine, inside a CI job, or on a server. "An agent is a bot with a `kind: agent` flavour", in the decision above, is therefore wrong: it covers only agents that have a workload of their own, and misses the most common case, a coding agent working on a laptop with its person's login.

The status stays Proposed. The direction below replaces that bullet. **Nothing here is approved or built.**

- **The identity stays who it is today:** a person, or a bot for a pipeline or workload. There is no `agent:<name>` user.
- **The agent is a fact about the session:** "ana@example.com, through an agent". The gap this closes: when an agent uses a person's login, nothing in the audit trail says so, and "did Ana run this, or did Ana's agent?" has no answer.

Proposed steps, each useful alone:

1. **An agent login derived from an existing one.** A person (or a bot) starts a separate, shorter login for an agent. Its certificate carries the agent marker and a name, and it can never hold more than its parent login. Events, sessions and the console show both: who, and through which agent.
2. **Less access than the parent.** Policy can narrow what any login with the marker may do, for example read-only database roles, or nothing in production.
3. **Approval.** Policy can require a person's approval for an agent login where the person alone wouldn't need one. The agent asks, and the person it works for, or someone else, decides. Holding a single statement while a person decides needs its own design and comes last.
4. **Tools that act.** `limen config mcp serve` can then open sessions, using the agent login.

**What the marker proves.** It proves that the login was issued for an agent, not that every unmarked login is a human. An agent that can run commands as the person can also use that person's ordinary login. Making the marker dependable needs the ordinary login out of the agent's reach, for example behind a hardware key or a touch prompt. That is the first question for a spike.

**Exit criteria for steps 1 and 2:** a real agent runtime on a laptop gets an agent login, reads staging, and is refused a write its person could make. The audit trail names the person and the agent.

**Open for the owner:** whether to build this, whether it comes before Phase 15 (hardening), and which agent runtime to verify against first.
