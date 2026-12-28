# Mutation testing

`cargo-mutants` checks the tests, not the code. It breaks one expression at a time (`&&` becomes `||`, a function returns `Ok(())`, a match arm goes away) and runs the tests. A mutant that no test notices is **missed**: that line could be wrong and everything would stay green.

It covers the code that decides who may do what: the worker's rules for AMQP, Kafka, MongoDB and Redis, the name patterns, and which addresses it may dial, listed in `.cargo/mutants.toml`. A wrong allow there grants access.

## When it runs

`.github/workflows/mutants.yml` runs every Sunday and on demand (`gh workflow run mutants.yml`), in eight parts. It isn't part of a pull request's checks, because every mutant is a rebuild. A missed mutant fails the run and is listed in its summary.

## Run it yourself

Before a pull request that changes a file in scope, test only the lines you changed:

```sh
git diff origin/main > /tmp/change.diff
mise run mutants -- --in-diff /tmp/change.diff
```

One file, or one function:

```sh
mise run mutants -- --file crates/limen-worker/src/redis/rules.rs
mise run mutants -- --re 'grant_allows'
```

No containers are needed: only the worker's unit tests run. Results are in `mutants.out/`.

## A missed mutant

1. Read the change it made and ask what would go wrong. If a wrong allow, a wrong refusal or a wrong audit record could result, add a test that fails with the change.
2. If the change makes no difference anyone could see (an equivalent mutant), add it to `exclude_re` in `.cargo/mutants.toml` with the reason. Keep the pattern as narrow as you can. Version 27.1 ignores `exclude_re` for "delete field" mutants; if the field is never read, remove it.
3. Never change what the code does to make a mutant go away.

A **timeout** is usually a loop the mutant made endless. The hang is noticed, but it still fails the run: exclude it the same way.

## Add a file

Run it with `--file`, deal with every missed mutant, then add it to `examine_globs`. A file with known misses would keep the weekly run red, and a run that is always red is one nobody reads.

Next in line: `crates/limen-worker/src/search/rules.rs`, then the policy evaluator (`crates/limen-policy/src/lib.rs`).
