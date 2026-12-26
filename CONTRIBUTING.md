# Contributing

## Repository layout
| Path | Contents |
|---|---|
| `crates/` | Rust workspace: four binaries, shared libraries, and test crates. What each crate does: [design §12](docs/design.md#12-workspace-layout) |
| `proto/` | Protobuf definitions for the control plane API and the worker tunnel |
| `deploy/` | `compose/` (the local dev stack, started by `setup.sh`), `docker/`, `grafana/` (dashboards and alert rules, generated for Athena and Trino), `helm/` (the chart), `kubernetes/`, `prometheus/` (alert rules), `terraform/` (modules for the audit store, Datadog monitors, discovery role, ECS, EC2 and the shared AWS foundation, plus examples) |
| `demos/` | One demo per phase, which checks its exit criteria against a running stack |
| `docs/` | Principles ([product](docs/PRODUCT.md), [design](docs/DESIGN-PRINCIPLES.md), [security](docs/SECURITY.md)), design, ADRs, threat model, policy and component references, guides (for users), runbooks (for operators) |
| `examples/` | Example policy documents |
| `scripts/` | CLI installer (`install-cli.sh`), release smoke test and CI helpers |

## Building and testing
Tools are pinned in `mise.toml`: Rust, protoc, cargo-deny, cargo-audit, actionlint, shellcheck, gitleaks, Python, kind, kubectl, gh, Terraform, Helm, helm-docs, terraform-docs, kubeconform, buf and Node. A container runtime (OrbStack or Docker) is the one thing it can't install.

```sh
mise install
cargo build --workspace
cargo test --workspace

# Integration tests need PostgreSQL, a KMS emulator, and an S3-compatible store:
docker compose -f deploy/compose/docker-compose.yml up -d postgres kms s3
AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_REGION=us-east-1 \
LIMEN_TEST_S3_ENDPOINT=http://localhost:8333 \
LIMEN_TEST_DATABASE_URL=postgres://limen:limen-dev-only@localhost:5432/limen \
LIMEN_TEST_KMS_ENDPOINT=http://localhost:8099 cargo test --workspace --all-features

# Offboarding runs against a Dex with refresh tokens (its own PostgreSQL):
docker compose --project-directory deploy/compose -f deploy/compose/stacks/dex-refresh.yml up -d --force-recreate
LIMEN_TEST_DEX_REFRESH_URL=http://localhost:5558 LIMEN_TEST_DATABASE_URL=postgres://limen:limen-dev-only@localhost:5432/limen \
  cargo test -p limen-control-plane --test dex_offboarding

# Discovery runs against two Moto AWS emulators; recreate them for every run:
docker compose --project-directory deploy/compose -f deploy/compose/stacks/aws-emulator.yml up -d --force-recreate
LIMEN_TEST_AWS_ENDPOINT=http://localhost:15000 LIMEN_TEST_AWS_OPEN_ENDPOINT=http://localhost:15001 \
  cargo test -p limen-worker --lib discovery::emulator
```

The local dev stack needs a Docker-compatible runtime. OrbStack is recommended on macOS. `mise` tasks cover the common jobs (`mise tasks` lists them): `mise run stack` deploys the local dev stack (`deploy/compose/setup.sh`; put its flags after `--`; `stack-status` and `stack-down` show and remove it), `mise run website` runs the documentation site in dev mode (`website-stop` stops it, `website-build` runs its checks), `mise run install-cli` puts the CLI on your PATH (`scripts/install-cli.sh`, installs `limen` to `~/.local/bin`; re-run it after pulling to upgrade), `mise run check` and `mise run test` run the format, clippy and test commands below, `mise run load-test` loads a scaled-out stack while its parts are stopped and killed (45 minutes; run it after changing proxies, workers or sessions), and `mise run gen` and `gen-check` regenerate and check the generated files.


Two more layers run weekly in CI, not on a pull request: [fuzzing](fuzz/README.md) of the parsers and the access rules (`fuzz.yml`), and [mutation testing](docs/runbooks/mutation-testing.md), which checks that the tests notice a broken access rule (`mutants.yml`). After changing a protocol's `rules.rs` in the worker, run `mise run mutants -- --in-diff <diff file>`.

## Commits
Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`, `chore:`, `ci:`, `test:`, `refactor:`, `perf:`, `build:`. Add a scope where it helps, for example `feat(proxy): ...`. Keep each commit small, with one logical change.

## Continuous integration
CI skips the jobs a change doesn't need: a docs-only change runs no builds. Which jobs run and where are in the [CI runbook](docs/runbooks/ci-runners.md).

## Planning and pull requests
The roadmap is GitHub milestones (one per phase) with an epic issue holding each phase's checklist ([ADR-0023](docs/adr/0023-roadmap-in-github.md)). Open a pull request per change, put it in the phase's milestone, and write `Closes #N` (or `Part of #N` for the epic) so progress and release notes update themselves. Labels: `area: …` for the part of the system, `unverified` when something has only run against a local stand-in.

## Before opening a PR
```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features   # with the integration environment above
cargo deny check && cargo audit
actionlint
```

## The CLI's look
All terminal output goes through `crates/limen-cli/src/ui.rs` (colour, glyphs, tables, spinner, errors). It prints plain text when piped or when `NO_COLOR` is set, and `--color always|never` overrides. Add new output there rather than with bare `println!`, and cover layout with a test that strips the colour.

## Rules
- Security problems are reported privately, never in a public issue or PR: see [SECURITY.md](SECURITY.md).
- A new dependency needs a row in [ADR-0012](docs/adr/0012-dependency-selection.md).
- A new advisory ignore in `deny.toml` or `.cargo/audit.toml` is a last resort. Try a version bump first. Otherwise it needs a row in the ADR-0012 "Accepted advisories" table with an exit condition (the upstream fix that lets us delete it), and both files kept in sync.
- A new entry point, credential type, or data store needs an update to the [threat model](docs/threat-model.md).
- A change to the audit event envelope must bump `limen_audit::SCHEMA_VERSION`.
- No `unsafe` (forbidden workspace-wide). Never put secrets in logs: wrap them in the secret newtype.
- The logo files in `assets/` are copied into `crates/limen-control-plane/assets/` (compiled into the console) and `deploy/compose/config/dex/theme/` (mounted into Dex), because each needs them next to its own files. Change all copies together.
