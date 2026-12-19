# ADR-0056: Resource change history

- Status: Accepted and built (issue #75). The owner approved building it and accepted it on 2026-12-19.

## Context
Discovered resources already leave `resource.discovered`, `resource.relabel`, `resource.review` and `resource.stale` events (ADR-0027). A resource written in policy, by hand or through the management API, leaves only `policy.change`, whose `diff` lists `resource/<name>` among other documents. Nobody can answer "what appeared or went away this week?" without reading policy diffs.

## Decision
- **History is a view over the audit trail, not state.** No table is added. The audit sinks stay the record and `audit_search` stays a convenience copy, so history reaches back only as far as `--search-retention` (30 days by default). Longer history is in the sinks.
- **Two new events**, `resource.created` and `resource.deleted`, written by the policy store, one per `resource` document a write adds or removes, before the commit like `policy.change` (audit fails closed). Data: `resource`, `origin: static`, `version`, `source_ref`. The actor is the writer. A held change emits them when it is applied, not when it is held.
- **A removed discovered resource also emits `resource.deleted`** (`origin: discovered`), when the stale sweep removes a row an admin had accepted. The existing `resource.stale` event with `removed: true` stays. Discovered resources are not given `resource.created`: acceptance is `resource.review`.
- **Every resource event carries `origin`** (`static` or `discovered`) and `resource`, so one search covers both. (`source` already means the cloud source, such as `ec2`.)
- **Console.** `resource.*` joins the Admin category of the audit trail. A resource's page links to its change history (`kind=resource.*` filtered to its name) beside the audit trail link, for those who may read the record.
- **OCSF.** Created and deleted map to Entity Management Create and Delete.

## Not done
- Resources created before this ships have no history.
- A rename is a delete and a create.
- No dedicated "recent changes" page; the audit trail filtered by `resource.*` serves.
