# ADR-0062: Less storage per audited action

- Status: Accepted (the owner asked for these fixes on 2026-12-23)
- Date: 2026-12-23

## Context
ADR-0060 made the database grow with use, not with age. What one action costs then decides its size, and two things cost far more than they gave:

- **Every web request was a row in `sessions`,** kept 400 days, while the request itself goes after 30. A page load is dozens of requests, so web apps filled that table and the session counts in dashboards and reviews.
- **The word index of the search tables was never used.** Search matches substrings, so `passwd` finds `/etc/passwd`, which only the trigram index can do. The `tsvector` column and its index were still written for every event.

## Decision
- **One console session per login and web app,** as `kubectl` has had per login and cluster. It spans the first to the last request, and is live for five minutes after the last one or while a request or WebSocket is open. The proxy names the login (`login_id`) in its web events. For a proxy from before this, requests are grouped by person, app and UTC day.
- **A web session can't be ended from the console,** as a `kubectl` one can't: the next request would open it again. Lock the person or end the login. Taking access away (a flag in a review, a deleted resource) still ends the requests and WebSockets that are open, by their own ids.
- **An audit event still names the request.** Its id opens the session it belongs to.
- **The word index is dropped and its column no longer filled.** The column itself goes in a later release, because replicas from before this one name it in their query during an upgrade.
- **Two unique indexes on `web_requests` are dropped:** nothing looks a request up by the ids of its events.
- **Cleanup time is per table.** One 20 second budget was shared by all of them, so a backlog in one left the others a single batch a minute. ADR-0060 already described it as per table.

## Consequences
- \+ Web sessions no longer grow with requests, and session counts mean something for web apps.
- − Web sessions recorded before the upgrade stay one per request until they age out.
- − Space held by the old word index column comes back as rows are replaced, not at once.
- − Reviews and policy suggestions count web use in logins, not requests. Last use is as exact as before.
- The audit trail in the bucket is unchanged, apart from the added `login_id`.

## Alternatives
- **Deleting web sessions after 30 days:** simpler, but access reviews need 90 days of use.
- **Dropping the column now:** searches on replicas not yet upgraded would fail during the rollout.
