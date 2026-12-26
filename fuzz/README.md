# Fuzzing the parsers and the access rules

Limen owns the codecs that read bytes a client or a target controls: RESP (Redis), MongoDB
wire messages and BSON, AMQP 0-9-1 frames, Kafka request headers, and the MySQL and PostgreSQL
frame layers. None of them may panic, hang, or allocate without bound, whatever they are given.
These `cargo-fuzz` targets check that. Behind the framing, the rules that judge a decoded request
are fuzzed too, and those targets check an answer as well as survival: no grant means no access, and a
request that is allowed touches only what the grant names. They sit beside the deterministic mutation tests that run on
every `cargo test` (for example `crates/limen-worker/src/mongo/robustness.rs`) and go much deeper.

| Target | Reads |
|---|---|
| `redis_frames` | RESP frame and request scanners, `parse_command`, `parse_value` |
| `sql_normalize` | SQL audit text: `split` and `normalize` on any text; a string literal's content must not survive `normalize` |
| `mongo_wire` | message framing, `OP_MSG`, `OP_QUERY`, the BSON reader |
| `amqp_frames` | frame parsing and the field reader |
| `kafka_header` | request header and the field reader |
| `mysql_packets` | packet framing, the hello, error and handshake parsers |
| `pg_frames` | the frame layer |
| `policy_yaml` | policy YAML parsing, validation and compiling, alone and next to valid documents |
| `policy_eval` | the evaluator and grant lookups on arbitrary requests (structured with `arbitrary`), checking deny by default |
| `policy_scalars` | durations, principals, ticket patterns, role and database names, discovery name templates |
| `cp_parsers` | the control plane's audit search language, secret masking, console date filters, notifier URLs, durations, policy source names |
| `proxy_web` | the proxy's `Host` authority, request URI, `Cookie` and header-text handling for web apps |
| `kube_streams` | WebSocket and SPDY decoders of `kubectl exec` and `port-forward`; how the bytes are split must not change the recording, and output on an accepted stdout stream must be in it |
| `kube_request` | Kubernetes request classification; percent-encoding the path must not change it |
| `search_rules` | OpenSearch and Elasticsearch: path, body and gzip reading, and the index grants |
| `kafka_bodies` | Kafka request bodies at every supported version, cutting a request down to the allowed topics, and the rewritten broker responses |
| `amqp_rules` | what an AMQP method asks for, and the vhost, permission and name grants |
| `redis_rules` | the target's `COMMAND INFO` table, a command's keys, and the key grants |
| `mongo_rules` | MongoDB commands and replies, the database grants, and keeping filter values out of the audit text |
| `session_handshake` | the length-prefixed `SessionRequest` that opens every client stream |

## Run

It needs a nightly toolchain and `cargo-fuzz` (this crate is not in the main workspace, and
`mise.toml` only pins the stable one):

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --locked
cargo +nightly fuzz build
cargo +nightly fuzz run redis_frames -- -max_total_time=60 -max_len=4096
```

`cargo fuzz run` stops at the first crash and writes the input to `fuzz/artifacts/<target>/`.
Replay it with `cargo +nightly fuzz run <target> fuzz/artifacts/<target>/<file>`. Fix the parser,
then add the input as a unit test next to the code so it stays fixed.

`.github/workflows/fuzz.yml` runs every target weekly (five minutes each) on a pinned nightly,
and on demand. A crash fails the run and uploads the input. Each run starts from the corpus the last one
kept (a `corpus-<target>` artifact, 90 days), so coverage adds up from week to week. Pull requests
type-check the targets (`rust.yml`), so a change that breaks one shows at once.

## How it reaches private code

The MySQL and PostgreSQL parsers are private to `limen-worker`, the web checks to `limen-proxy`
(`web.rs`), the MongoDB rules to `limen-worker` (`mongo/mod.rs`), and the console date filters to `limen-control-plane` (`console/query.rs`). cargo-fuzz
builds with `--cfg fuzzing`, and under that flag only, those files expose a small `fuzz`
module. A normal build has none of it.

## What has been run

Each target ran for 60 seconds on a laptop with `-max_len=4096` on 2026-11-03 (results in
`docs/design.md` §14). That is a smoke test, not coverage: a target needs hours before a clean run
means much. The weekly job is what makes it count. The policy and request-parser targets were added
later and have had only a smoke run too.

The Kubernetes, session and access-rule targets were added on 2026-12-26. 60 seconds of each found no
crash. With edge values for the integers, `redis_rules` then found one overflow: the key step in a Redis
target's `COMMAND INFO`, a panic in debug builds only, fixed with a regression test. To check that the
targets can fail, `kube_streams`, `kafka_bodies`, `amqp_rules` and `search_rules` were also run against
code broken on purpose, and each reported it.

Handlers that need a network or a database are not fuzzed.
