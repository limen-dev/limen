# ADR-0012: Dependency selection and maintenance criteria

- Status: Accepted (owner approved 2026-10-13)
- Date: 2026-10-13 (data gathered that day from the crates.io API, GitHub, and the RustSec advisory DB)

## Criteria
A dependency is adopted only if all of these hold:
1. It had a release within the last 12 months, or it is "done" with a tiny surface and active issue triage.
2. It has no open RustSec advisory against the version we use.
3. Its license is permissive (see `deny.toml`).
4. It is pure Rust, or at least doesn't need OpenSSL. TLS is rustls only.

`cargo deny check` and `cargo audit` enforce criteria 2–4 in CI.

## Assessment

| Area | Crate | Latest | Last release | Verdict |
|---|---|---|---|---|
| Runtime | tokio | 1.53.3 | 2026-10-13 | Adopt |
| HTTP | hyper 1.12 / axum 0.8.9 / tower 0.5.3 | | 2026-10 / 2026-04 / 2026-01 | Adopt |
| HTTP/2 client, test-only | h2 0.4.20 | | 2026-10 | Adopt, test-only (`limen-e2e`). Already a transitive dependency of `hyper`, which never gives a caller frame-level control; a pentest regression test (rapid-reset stream abuse, refs #66) needs to reset a stream mid-flight, which only the lower-level crate exposes. No RustSec advisory; maintained by the hyperium org that ships hyper itself |
| gRPC | tonic, tonic-prost(-build) 0.14.6, prost 0.14.4 | | 2026-05 / 2026-06 | Adopt. `prost` is also used directly by the control plane for Phase 12 web-session handoff messages. Needs `protoc` at build time (pinned through mise) |
| TLS | rustls 0.23.46, tokio-rustls 0.26.6 | | 2026-10 / 2026-09 | Adopt. Locked `rustls-webpki` and root-store crates are at patched versions 0.103.16 / 1.0.10 after the 2026-10 RustSec advisories |
| System trust store (CLI) | rustls-platform-verifier 0.7.1 | | | **Adopt**, for ADR-0043: the CLI verifies a proxy that has a public certificate against the OS trust store when no CA is pinned (Keychain, CryptoAPI, `SSL_CERT_FILE`/system roots on Linux). Pure Rust on Linux; platform APIs on macOS and Windows. Already in the tree through `reqwest`; used with the aws-lc-rs provider and TLS 1.3 only. Already in `Cargo.lock`, so no new crate is added to the tree; `cargo deny`/`cargo audit` results are in the PR |
| X.509 | rcgen 0.14.10, x509-parser 0.18.1 | | 2026-08 / 2026-02 | Adopt. Remote-signing spike in Phase 1 (ADR-0007) |
| PEM | rustls-pemfile | 2.2.0 | 2024-09 | **Reject**: RUSTSEC-2025-0134 (unmaintained). Use `rustls-pki-types` PEM support. Banned in deny.toml |
| AWS | aws-config 1.12, aws-sdk-{kms,s3,secretsmanager,rds} | | 2026-10 | Adopt |
| AWS STS | aws-sdk-sts 1.122 | | 2026-11 | **Adopt**, for `limen audit verify`: the control plane assumes the verifier role and lends the caller short-lived, read-only credentials (ADR-0009 amendment). Already in the tree through `aws-config`; no advisories on 2026-11-06 (`cargo audit`, `cargo deny`) |
| Kubernetes | kube 4.2.0, k8s-openapi 0.28.0 | | 2026-07 / 2026-06 | Adopt in principle; **not used in Phase 8 (ADR-0038)**. The kube worker forwards the user's request to the API server and must pass `exec`/`port-forward` upgrades through byte for byte, which a typed client does not do. It uses hyper directly, the same as the rest of the HTTP code. Revisit for discovery of clusters (ADR-0027) |
| Kubernetes streams (WebSocket) | tokio-tungstenite, tungstenite | | | **Reject for Phase 8.** We never terminate a WebSocket: the worker copies the bytes and decodes a copy to record them. A frame reader is ~150 lines (`limen-kube::ws`), fuzzable and tested, and cannot alter what it reads |
| Kubernetes streams (SPDY/3.1) | none exists in Rust | | | **Write our own** (`limen-kube::spdy`), as ADR-0001 anticipated. Header blocks are zlib streams with a preset dictionary, inflated with `flate2` 1.1.10 (already in the tree for the audit pipeline) on its `zlib-rs` backend, which supports dictionaries. The 1423-byte dictionary is fixed by the SPDY/3 specification and copied from `moby/spdystream` (BSD-3-Clause, Copyright 2013 The Go Authors), noted in the source file |
| OIDC | openidconnect | 4.1.0 | 2026-10-31 | Adopt. Stable and widely used. Watch maintenance; a fallback is `openidconnect` minus discovery plus `jsonwebtoken` |
| SQL state | sqlx | 0.9.0 | 2026-05 | Adopt |
| CLI | clap | 4.6.7 | 2026-09 | Adopt |
| CLI completions | clap_complete 4.6.11 | | 2026-10 | Adopt. Same maintainers and release train as clap; generates `limen config completions <shell>`. No advisories; MIT/Apache-2.0 |
| Docs diagrams | @mermaid-js/mermaid-cli 12.0.0 (MIT) | | 2026-09-24 | Adopt as a **maintainer tool only**: `website/scripts/render-mermaid.mjs` runs it with `npx` to draw the Mermaid blocks in `docs/` as light and dark SVGs (committed under `docs/diagrams/mermaid/`). It is not in `website/package.json`, not in the site's build or CI, and nothing from it runs in the reader's browser. The build only checks that each block has its pictures (#139) |
| Telemetry | tracing 0.1.44, tracing-subscriber 0.3.23, opentelemetry(-otlp) 0.33.1, tracing-opentelemetry 0.34 | OTLP over HTTP/protobuf with the blocking reqwest client (shares reqwest and prost; no second tonic). ADR-0040 | 2025-12 → 2026-10 | Adopt |
| Metrics | metrics 0.24.6 + metrics-exporter-prometheus 0.18.3, cadence 1.8.0 | | 2026-04/05 | Adopt |
| Version comparison | semver 1.0.28 (dtolnay) | | | Adopt. Already in `Cargo.lock` as a build dependency (`rustc_version`, through `aws-types`); now also a runtime dependency of `limen-component`, for the upgrade gate (ADR-0045), where pre-release ordering (`rc.2` < `rc.10` < release) must be right. Not written ourselves for that reason. `cargo deny` and `cargo audit` clean (2026-11-06) |
| SSH | russh 0.64.1 | | 2026-10-05 | Adopt, at ≥ 0.60.3 (RUSTSEC-2026-0154 fixed). Fuzz our usage |
| SSH certs | ssh-key 0.6.7 (RustCrypto) | | 2026-06 | Adopt |
| PG wire | pgwire 0.41.1 | | 2026-09-29 | Assessed and **not used** (Phase 6): the relay only needs frame lengths and a few message bodies, so the frame layer is ~100 lines of our own (`db/pg.rs`). Still a sound choice if a full server-side implementation is ever needed |
| MySQL wire | opensrv-mysql 0.7.0 | | **2024-02** | **Reject**: no release in 2.5 years, low use |
| MySQL wire | mysql_common 0.38.2 | | 2026-07 | Assessed and **not used** (Phase 6): the packet layer, handshake, and command loop are our own (`db/mysql.rs`), because the subset is small (HandshakeV10, AuthSwitch, COM_QUERY, COM_STMT_*, COM_QUIT, result passthrough) and is covered by tests against a real MySQL. The bootstrap and the tests use a small client of our own on the same packet layer (`db/mysqlclient.rs`) instead of adding a MySQL driver dependency |
| Redis wire | redis-protocol 6.0.0 | | **2024-11** (repo pushed 2025-02) | **Reject as a core dependency.** RESP2/3 is small. We write our own codec (`limen-worker/src/redis/codec.rs`, Phase 7), unit-tested at every cut point and run against real Redis and Valkey in the demo. A fuzz target and the `redis` crate as a dev-dependency are not added yet |
| AMQP 0-9-1 wire | lapin, amq-protocol | | not assessed | **Reject.** Our own frame codec (`limen-worker/src/amqp/codec.rs`, Phase 11): the worker is the server toward the client and reads about thirty method layouts; a client library would not serve it. Tested at every cut point, and against real RabbitMQ 4 with pika in the demo. No new crate |
| Kafka wire | kafka-protocol, rdkafka | | not assessed | **Reject.** Our own readers and builders for 17 API keys at pinned non-flexible versions (`limen-worker/src/kafka/`, Phase 11): policy needs the topics and groups, not full messages, and the worker rewrites responses. SCRAM and the MSK IAM payload use `aws-lc-rs` and the Phase 6 SigV4 code. Run against a real three-broker cluster with librdkafka in the demo. No new crate |
| SQL parsing | sqlparser 0.63.0 | | 2026-09 | **Adopted (Phase 6)**, `default-features = false`, and only its **tokenizer**: statement splitting, the first keyword, literal normalization. Never for allow/deny decisions. No advisories on 2026-10-17 |
| MD5 | md-5 0.11.0 (RustCrypto) | | 2026 | **Adopt (Phase 6)**, for the legacy PostgreSQL MD5 password exchange Redshift uses. Used for nothing else |
| AWS credentials | aws-credential-types 1.2 (with aws-config 1.12) | | 2026-10 | **Adopt (Phase 6)**: the default credential chain for IAM database authentication (also the worker's ElastiCache IAM token for Redis, Phase 7). SigV4 itself is hand-written on aws-lc-rs and checked against AWS's published examples |
| MongoDB wire and BSON | bson, mongodb (MongoDB, Rust driver) | | active | **Not used (Phase 9).** A relay walks and bounds documents rather than building typed values, and the driver brings a large tree. We write the BSON reader and `OP_MSG` framing ourselves (`limen-worker/src/mongo/bson.rs`, `wire.rs`; a few hundred lines), tested at the byte level and against a real MongoDB 8 and `mongosh` in the demo. SCRAM-SHA-1 and SHA-256 use `aws-lc-rs` and the `md-5` crate already adopted. A fuzz target is not added yet |
| Search wire | hyper 1.12, hyper-util 0.1, http-body-util 0.1, flate2 1.1 (already workspace dependencies) | | 2026-10 | **Adopted for the worker (Phase 10)**: no new crate. The search session is an HTTP/1.1 server and client built on `hyper` (`limen-worker/src/search/`); `http-body-util` bounds and collects bodies; `flate2` decodes a gzip body the worker has to read (decoded size capped). The `SigV4` signer is the Phase 6 one (`db/sigv4.rs`). `elasticsearch` and `opensearch` client crates were not assessed: the worker needs no client library, only HTTP |
| Regular expressions | regex-lite 0.1.9 | | 2026 | **Adopt (Phase 13)**, for the `ticket_pattern` of requestable roles and the secret-shape masker of the search index. A linear-time matcher with no backtracking, so a hostile reason or terminal output cannot make it spin; size and nesting limits on the policy-supplied pattern. Already in the tree through the AWS SDK; no advisories on 2026-10-25 |
| AWS describe calls and XML (discovery) | none | | | **Not adopted (Phase 13).** Discovery signs its calls with the worker's own SigV4 and reads answers with a small bounded XML reader (`limen-worker/src/discovery/xml.rs`), instead of adding `aws-sdk-ec2`, `-rds`, `-redshift`, `-elasticache` and `-eks`: the surface is five read calls, and the SDKs add large compile and review cost for it |
| YAML | serde_yaml | 0.9.34+deprecated | 2024-03 | **Reject**: deprecated |
| YAML | serde_yml | 0.0.13 | | **Reject**: RUSTSEC-2025-0068 (unsound, unmaintained) |
| YAML | serde-saphyr | 2.0.0 | 2026-10-13 | **Adopt** (pure Rust, active) |
| Rate limiting | governor 0.10.4 | | 2025-12 | Adopt |
| HTML templates | askama 0.16.1 | | 2026-09 | **Adopt** (compile-time templates, escapes by default). Enable only `derive` and `std`; no Askama config file is used, so its unused `config` feature and unmaintained `basic-toml` are excluded. maud 0.27.0 (last release 2025-02) passed over for that reason |
| URL parsing | url 2.5.8 | | 2026-01-05 | **Adopt** (WHATWG URL parser; already used by OIDC, now also parses Phase 12 app origins and upstream targets). No RustSec advisory in the 2026-10 audit |
| Base64 encoding | base64 0.23.1 | | 2026-08-04 | **Adopt** (URL-safe, unpadded encoding for signed Phase 12 assertions and app sessions). No RustSec advisory in the 2026-10 audit |
| Constant-time compare | subtle 2.6.1 | | 2025 | Adopt (already in the tree through rustls and RustCrypto). Used for CSRF and login-state comparisons |
| Fonts and icons (vendored) | Inter 5.3.0 and JetBrains Mono 5.3.0 (`@fontsource-variable`, OFL-1.1), Lucide 1.57.0 (ISC) | | 2026 | **Adopt, vendored** with licenses under `crates/limen-control-plane/assets/vendor/` |
| Recording player (JS, vendored) | asciinema-player 3.17.0 | | 2026-06-30 | **Adopt, vendored** into `crates/limen-control-plane/assets/vendor/` with hash and license. Apache-2.0, no advisories on 2026-10-14, plays asciicast v3. Needs `'wasm-unsafe-eval'` (WebAssembly terminal), see ADR-0017 |
| Spool storage | redb 4.4.0 | | 2026-10-13 | Fallback only (ADR-0009) |
| Recording | asciicast 0.2.2 | | **2018** | **Reject**. Write our own asciicast v3 writer (newline-delimited JSON, ~100 lines) |
| Crypto | sha2 0.11, p256 0.14, ed25519-dalek 3.0 | | 2026 | Adopt |
| IDs and time | uuid 1.28 (v7), time 0.3.55 | | 2026 | Adopt |
| Site (build time only, `website/`) | Node 24.22.1 LTS (pinned in `mise.toml`) | 24.22.1 | 2026-10 | Adopt. Astro 7 needs Node 22.23.4 or newer. Nothing from the site runs in a Limen component |
| Site | astro 7.4.2 (MIT), @astrojs/starlight 0.42.7 (MIT) | | 2026-10-21 / 2026-10-23 | Adopt. Static output, search without a server, 0 advisories under `npm audit`. Versions are exact in `website/package.json` and locked in `package-lock.json` |
| Site | @fontsource-variable/geist and geist-mono 5.3.0 (OFL-1.1) | | 2026-07-19 | Adopt. Fonts are served from the site itself, so a visitor makes no request to a font service |
| Site | @astrojs/markdown-satteri 0.4.5 (MIT) | | 2026-10-21 | Adopt. Astro's own Markdown engine, already in the tree through Starlight. Declared so `astro.config.mjs` can wrap every table in a scroll container. 0 advisories under `npm audit` |
| Browser tests (CI and local, never shipped) | playwright-core 1.64.1 (Apache-2.0), axe-core 4.14.0 (MPL-2.0), puppeteer-core 25.16.0 (Apache-2.0) | latest on 2026-11-03 | 2026-11-03 | Adopt as test tools. Used by `website/scripts/browser-matrix.mjs`, `firefox-matrix.mjs` and `deploy/compose/scripts/console-*matrix*.mjs`; installed in a scratch directory (workflow: `$RUNNER_TEMP`), pinned by the workflow, and not in any `package.json` or `Cargo.toml`, so no Limen binary or site build contains them. `npm audit` on the three: 0 vulnerabilities (2026-11-03); all published within the last two weeks (Microsoft for Playwright, Deque for axe-core, the Chrome team for Puppeteer). axe-core's MPL-2.0 is file-level copyleft and only matters if its files are modified, which they are not. Added late: the website workflow used these before this row existed |
| gRPC errors | tonic-types 0.14.6 (MIT) | 0.14.8 | 2026 | Adopt (ADR-0042). The `google.rpc` error details (`ErrorInfo`, `RetryInfo`) the management API returns, so clients match on a stable reason instead of message text. Same project and version as `tonic`, pinned to it so the lockfile doesn't move `tonic`; no published advisories (`cargo audit` clean, checked 2026-10-29) |
| JSON Schema | schemars 1.2.3 (MIT) | 1.2.3 | 2026-10-12 | Adopt (ADR-0042 §2). Derives the JSON Schema (draft 2020-12) of each document kind's `spec` from the same `serde` types that parse it, honoring their `serde` attributes, so the schema `GetSchema` serves and `docs/policy-schema/` commits can't drift from the parser. Used by `limen-policy` and `limen-core` with only the `derive` and `std` features; its own dependencies are `dyn-clone` and `ref-cast`, plus `serde` and `serde_json`, which are already in the tree (it was already in the lockfile through `serde_with`). The derive adds two build-time crates, `schemars_derive` and `serde_derive_internals` (from the `serde` project), neither of which ends up in a binary. Widely used (600M downloads) and maintained; `cargo audit` and `cargo deny` clean (checked 2026-11-02) |
| Fuzzing (`fuzz/`, not in the main workspace) | libfuzzer-sys 0.4.13 ((MIT OR Apache-2.0) AND NCSA), cargo-fuzz 0.13.2 (MIT OR Apache-2.0), arbitrary 1.5.0 (MIT OR Apache-2.0; also `rust-fuzz`, derives structured fuzz input for the policy evaluation target) | 0.4.13 | 2026-11-03 | Adopt. Both are from the `rust-fuzz` organisation. They link a sanitizer-instrumented libFuzzer into test binaries that are never shipped, and need a nightly toolchain, so `fuzz/` has its own `Cargo.lock` and `[workspace]` and no Limen binary depends on them. The NCSA part of libfuzzer-sys' licence covers LLVM's libFuzzer; `deny.toml` does not cover `fuzz/`, so this is the only place that licence is recorded. `cargo audit` in `fuzz/` (2026-11-05) reports only RUSTSEC-2023-0071 (`rsa`, reached through `openidconnect`), which the workspace already accepts in `deny.toml` and `.cargo/audit.toml` (public-key verification only); `fuzz/` does not read that config, so the finding shows there. `arbitrary` is the only new direct dependency; the fuzz targets now also depend on `limen-policy`, `limen-proxy` and `limen-control-plane`. Run by `.github/workflows/fuzz.yml` on a pinned nightly |
| Mutation testing (CI and dev only) | cargo-mutants 27.1.0 (MIT, pinned in `mise.toml`) | 27.1.0 | 2026-06-02 | Proposed. Runs the worker's unit tests against small deliberate breaks in the access rules, to find rules no test checks (`.cargo/mutants.toml`, `.github/workflows/mutants.yml`). It works on a copy of the tree; no crate depends on it and nothing from it ships |
| API contract (CI and dev only) | buf 1.74.0 (Apache-2.0, pinned in `mise.toml`) | 1.75.0 | 2026-10-14 | Adopt (ADR-0042). `buf lint` and `buf breaking` for `limen.manage.v1` only (`proto/buf.yaml`); not used to build, so `protoc` stays the code generator. Pinned one release behind the newest (1.75.0 is a week old). Actively maintained, no published security advisories (checked 2026-10-29) |
| Helm chart check (CI and dev only) | kubeconform 0.8.0 (Apache-2.0, pinned in `mise.toml`) | 0.8.0 | 2026-06-04 | Adopt. `infra.yml` validates the rendered chart against the Kubernetes JSON schema in strict mode; it found an anti-affinity selector that `helm lint` and `helm template` accepted and the API server rejects. It downloads the schemas from `raw.githubusercontent.com` when it runs; nothing from it ships |
| Terraform reference docs (CI and dev only) | terraform-docs 0.24.0 (MIT, pinned in `mise.toml`) | 0.24.0 | 2026-05-10 | Adopt as a **maintainer tool only**: `deploy/terraform/docs.sh` writes the inputs, outputs and community-module tables of each module's README from the code, so they cannot drift; `infra.yml` runs it with `--check`. Nothing from it ships or runs in a deployment |
| Helm chart reference docs (CI and dev only) | helm-docs 1.14.2 (GPL-3.0, pinned in `mise.toml`) | 1.14.2 | 2024-07-08 (repo active 2026-06) | Adopt as a **maintainer tool only**: it writes the chart README's values table from the `# --` comments in `values.yaml`; `infra.yml` regenerates it and fails on a diff. It is GPL-3.0 and only run as a build tool, never linked or shipped, and it is not derived into the output. The last release is old; the fallback is to write the table by hand or generate it with `helm show values` |

## Accepted advisories

Every entry needs an exit condition: the upstream change that lets us delete it. Re-check this table when bumping the crates named in it, and delete a row as soon as its condition is met.

| Advisory | Crate (path) | Why it's accepted | Exit condition |
|---|---|---|---|
| RUSTSEC-2023-0071 (Marvin attack) | `rsa` (via `openidconnect`) | The attack recovers keys through timing of **private-key** operations. Limen only verifies IdP RS256 ID token signatures with public keys from the IdP's JWKS, and never generates or holds an RSA private key. There is `rsa` 0.10.0 fixes it, but `openidconnect` 4.1.0 still pins `rsa` 0.9, so we can't upgrade it ourselves. | `openidconnect` moves to `rsa` 0.10, which has the fix (issue #227). |
| RUSTSEC-2026-0459 (C SQLite CVE) | `libsqlite3-sys` (via `sqlx-sqlite`, an optional driver of `sqlx`) | Limen uses `sqlx` with PostgreSQL only. The SQLite driver is never compiled (`cargo tree -i libsqlite3-sys` prints nothing), but `sqlx` lists it as an optional dependency, so it is in `Cargo.lock`, which `cargo audit` scans. `sqlx-sqlite` 0.9.0 requires `libsqlite3-sys` below 0.38 and the fix is 0.39, so no bump is possible until `sqlx` releases one. Re-evaluate on the next `sqlx` release. | A `sqlx` release whose `sqlx-sqlite` accepts `libsqlite3-sys` 0.39 or newer. |
| RUSTSEC-2026-0543 (unmaintained) | `chrono` (via `oauth2`, `openidconnect`, `russh-util`; direct in `limen-testkit`) | An unmaintained notice, not a vulnerability; no fixed version exists. Three upstream crates depend on it, so it cannot be removed here. Re-evaluate when those crates move to `jiff` or `time`. | `oauth2` and `openidconnect` move to `jiff` (oauth2-rs #256) and `russh-util` drops `chrono`. `limen-testkit` uses `chrono` directly only because `IdTokenClaims::new` takes it. |

## Terraform registry modules (2026-10-25)

The `ecs` and `ec2` modules under `deploy/terraform/modules` build on community modules from `terraform-aws-modules`, pinned with a pessimistic constraint (`~>`). Versions and release dates from the Terraform registry on 2026-10-25.

| Module | Version | Last release | Used for | Verdict |
|---|---|---|---|---|
| `terraform-aws-modules/ecs/aws` (`cluster`, `service`) | 7.6.1 | 2026-09-18 | Fargate cluster, services, task and execution roles, service security group, autoscaling | Adopt |
| `terraform-aws-modules/autoscaling/aws` | 9.3.2 | 2026-09-18 | Launch template, Auto Scaling group, instance profile and role | Adopt |
| `terraform-aws-modules/security-group/aws` | 6.0.0 | 2026-06-03 | Instance security groups | Adopt |
| `terraform-aws-modules/rds/aws` | 7.2.2 | 2026-09-18 | PostgreSQL | Adopt |
| `terraform-aws-modules/kms/aws` | 4.2.2 | 2026-09-18 | CA signing keys | Adopt |
| `terraform-aws-modules/secrets-manager/aws` | 2.2.0 | 2026-09-28 | Database URL, join tokens, CA secret | Adopt |
| `terraform-aws-modules/iam/aws` (`iam-role`) | 6.8.2 | 2026-09-18 | Control plane IRSA role | Adopt |
| `terraform-aws-modules/vpc/aws` | 6.7.3 | 2026-09-18 | Example VPC | Adopt |
| `terraform-aws-modules/alb/aws` | 10.5.1 | 2026-08-26 | Example Network Load Balancers | Adopt |

Two helper container images are referenced by default in `modules/ecs` (`public.ecr.aws/aws-cli/aws-cli:2.38.0`, `public.ecr.aws/docker/library/busybox:1.37.0`) and one in the Kubernetes guide (`busybox:1.37.0`).

Advisory check: not done against a Terraform advisory source (none is wired into CI); the modules are widely used and maintained. Re-check when bumping.

## Consequences
- We own two small protocol codecs: MySQL (server side toward clients, client side toward targets) and RESP, plus the PostgreSQL frame layer. All are fuzzed with `cargo-fuzz` (`fuzz/`, added 2026-11-03; design §14 says what has run).
- To add a dependency, a PR adds a row here.
