# ADR-0063: Cheaper paths between components, and a faster console and CLI

- Status: Proposed
- Date: 2026-12-26

## Context
Every worker and proxy talks to the control plane all the time, whether anyone uses Limen or not. Measured on this code (`limen-e2e --test perf`, 5,000 resources), that cost far more than it had to:

- **The whole policy travelled every 10 seconds** to every proxy and worker, about 900 KB each time, although it changes a few times a day.
- **A worker opened a new TLS connection for each call:** a policy refresh, an audit batch, an SSH certificate. Opening an SSH session waited for that handshake.
- **Reading locks and grants took six queries,** each with a ping before it.
- **An audit consumer's fsync held the lock that appends need,** so every audited action could wait for it.
- **Console pages read the database one query after another,** and some read every session or every audit event ever kept.
- **`limen … connect` loaded the system trust store again** for each connection a client made.

## Decision
- **The snapshot leaves out documents the caller has.** The caller sends the SHA-256 of the documents it holds. If they are the current ones, the snapshot carries their digest instead. Version, `issued_at` and every restriction (locks, kills, ended logins, revoked components, grants, overrides) are in every snapshot, and all of it is signed, the digest included. A component refuses a snapshot whose digest isn't that of the documents it verified earlier.
- **Mixed versions keep working.** An older component sends no digest and gets everything. An older control plane ignores the digest and sends everything.
- **On disk,** the latest snapshot and the documents are two files when the snapshot came without them. At startup both signatures and the digest are checked; if they don't match, the component starts without a policy and fails closed, as it does without a file. The older single file is removed, so a downgraded component can't load a stale one.
- **A worker keeps one connection to the control plane** (through its proxy) for all calls, replaced when its certificate is renewed. Keepalives every 5 s with a 15 s timeout find a proxy that vanished. A recording upload gets a connection of its own, so it doesn't delay calls that sessions wait for. The control plane and the proxy still check the certificate, its expiry and revocation on every request, not once per connection.
- **Restrictions are one query,** so they are also from one moment. An unknown or incomplete row is an error, never skipped.
- **Database connections are pinged only after a second idle.**
- **The offset fsync runs outside the append lock.** What is acknowledged, and when, is unchanged.
- **Projections write a batch of events in one statement** where the rows don't depend on each other.
- **Console pages run independent queries at once,** with two indexes on `sessions` (migration 0039) for the order every list uses. **Static files are compressed; pages are not:** a page holds a form token next to text a request can choose, and compressing the two together can leak the token (BREACH).
- **The CLI builds a session's TLS settings once per login.** It still reads the login and the pinned CA for every connection, so an expired login is refused and a new one is picked up.

## Consequences
Two builds of the same benchmark, on one 4-core Linux machine and loopback. They compare builds; they are not capacity figures.

| Measure | Before | After |
|---|---|---|
| Idle worker, 10 refreshes: received | 9,084 KiB | 7 KiB |
| Idle worker, 10 refreshes: connections opened | 10 | 0 |
| Idle CPU, all components, 10 refreshes | 1.2 s | 0.08 s |
| SSH session open, p50 | 11.0 ms | 8.3 ms |
| Audit spool, 64 writers | 40,000/s | 92,000/s |
| TCP session open, 1-byte round trip, bulk throughput | | no change beyond noise |
| Console overview, 300,000 sessions and 1 M events | 920 ms | 50 ms |
| Console sessions list, same data | 925 ms | 58 ms |
| Console resource page, same data | 1,740 ms | 30 ms |
| Console audit page, same data | 140 ms | 52 ms |
| `console.css`, `console.js` and `icons.svg` on the wire | 166 KB | 46 KB |

A CLI listener saves about 2 ms of CPU per connection with the system trust store, 0.15 ms with a pinned CA. Commands themselves start in about 3 ms, so nothing changed there.

- \+ Control plane traffic no longer grows with the size of the policy times the number of components.
- A snapshot may now be up to 64 MiB; gRPC's default of 4 MiB was close to what 10,000 resources need.
- − A console page can hold several of the replica's 16 pooled database connections at once, for a shorter time.
- − Migration 0039 builds two indexes on `sessions` at the first start, which blocks writes to that table meanwhile.
- − If a proxy vanishes without closing its connections, a worker's calls wait up to 20 s before they reach another one. Before, a new call dialled again at once.

## Alternatives
- **Pushing policy changes over a stream:** less delay, but a second path for locks to get lost on. Polling with a small answer keeps today's guarantee of one refresh.
- **Sending only the restrictions that changed:** more state on both sides to get wrong, for a few hundred bytes.
- **Larger HTTP/2 windows for tunnels:** they raise the throughput of one stream over a long distance, but also the memory a stalled session can hold (ADR-0003). Not changed without numbers from a real network.
- **Compressing gRPC:** the traffic that is left is small or already encrypted.
