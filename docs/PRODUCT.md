# Product principles

What Limen is for and how to choose when a change could go more than one way. Written for contributors and coding agents. Decisions and their reasons are in the [ADRs](adr/README.md); if this page disagrees with an accepted ADR, the ADR wins and this page needs fixing.

## What it is
One self-hosted access layer between infrastructure and whoever works on it: people, AI agents and CI jobs. They sign in with an identity they already have, get short-lived access that policy allows, and leave a record that can be verified ([ADR-0031](adr/0031-positioning.md)).

## Who it is for
| Who | What they need from Limen |
|---|---|
| **Engineer** | Reach a server, database or cluster with the tools they already use. When refused, know why and how to ask |
| **AI agent** | The same access path, through the login of wherever it runs. It has no identity of its own yet ([ADR-0032](adr/0032-ai-agents-as-principals.md), proposed) |
| **CI job (bot)** | Trade its platform's token for a short, scoped login, with no stored secret |
| **Admin** | Add resources, decide who reaches what, see the effect of a change before it lands, cut someone off at once |
| **Approver** | Enough context to approve or deny a request |
| **Auditor** | Find who did what, and verify the trail without trusting Limen |

## Principles
1. **Provable over logged.** A claim about access should be checkable by someone who doesn't trust Limen. An audit feature that omits something must say so.
2. **Every refusal explains itself.** Say which rule applied and what to do next, without revealing resources the person can't see.
3. **No standing access.** Logins, grants and certificates expire by default. Don't add a long-lived credential for convenience.
4. **Keep people's tools.** `ssh`, `psql`, `kubectl` and `redis-cli` work as they are. Prefer fitting into a tool's own configuration to replacing the tool.
5. **Policy is a document, and Git is a first-class way to manage it.** The console, CLI, API and Terraform share one write path with the same checks. A new way to write policy uses it too ([ADR-0042](adr/0042-management-api.md)).
6. **Show the effect before the change.** Anything that alters who can reach what can be previewed, tested and attributed.
7. **Plain to run.** Few moving parts: PostgreSQL is the state store, and the console ships inside the control plane. A new required service needs an ADR.
8. **Everything is in the open build.** No paid tier for approvals, audit, discovery or reviews.
9. **Say what is unverified.** Tested against a local stand-in is not verified, in docs and marketing as much as in PRs.

## Not goals
RDP, SAML, multi-tenancy, multi-region and directory sync are out of scope for v1. The full list and the scale we design for are in [design §1](design.md#1-goals-and-non-goals).

## What we don't claim
"More secure than" another product, compliance outcomes, "complete" zero trust, or planned features as if they existed. See [ADR-0031](adr/0031-positioning.md) before writing public copy.

## Before building
[Design §13](design.md#13-phases-and-exit-criteria) says which phases exist and what "done" means. An idea that fits these principles still needs an approved phase.
