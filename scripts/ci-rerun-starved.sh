#!/usr/bin/env bash
# Re-runs a CI run whose only problem is that GitHub had no runner for a job.
#
#   scripts/ci-rerun-starved.sh RUN_ID
#   DRY_RUN=1 [ATTEMPT=N] scripts/ci-rerun-starved.sh RUN_ID   # say what it would do
#
# A job that waits 15 minutes for a hosted runner (macOS, when GitHub is short of them) is
# cancelled before its first step, which fails `ci-ok`. Nothing was tested, so running that
# job again hides nothing. Anything else is left alone: a job that failed, timed out or was
# cancelled by a newer push is a result, and so is a mix of the two.
# Needs gh with `actions: write` and `checks: read`. Used by .github/workflows/rerun-starved.yml.
set -euo pipefail

run_id="${1:?usage: $0 RUN_ID}"
repo="${GITHUB_REPOSITORY:-limen-dev/limen}"
dry_run="${DRY_RUN:-}"
max_attempts=3

run="$(gh api "repos/$repo/actions/runs/$run_id")"
field() { jq -r "$1" <<<"$run"; }
attempt="${ATTEMPT:-$(field .run_attempt)}"

if [ "$attempt" -ge "$max_attempts" ]; then
  echo "attempt $attempt of $max_attempts: leaving it to a person"
  exit 0
fi

# Everything that did not pass, except the gate, which only repeats what the others said.
bad="$(gh api "repos/$repo/actions/runs/$run_id/attempts/$attempt/jobs?per_page=100" --jq '
  .jobs[]
  | select(.name != "ci-ok" and (.conclusion | IN("success", "skipped", "neutral") | not))
  | [.id, .conclusion, (.steps | length), .name] | @tsv')"
if [ -z "$bad" ]; then
  echo "no job to run again"
  exit 0
fi

while IFS=$'\t' read -r id conclusion steps name; do
  notes=""
  if [ "$conclusion" = cancelled ] && [ "$steps" = 0 ]; then
    notes="$(gh api "repos/$repo/check-runs/$id/annotations" --jq '.[].message')"
  fi
  if [[ "$notes" != *"not acquired by Runner"* ]]; then
    echo "\"$name\" is $conclusion, and not for want of a runner: not running anything again"
    exit 0
  fi
  echo "\"$name\" never got a runner"
done <<<"$bad"

# A second run of the same ref would cancel the newer one (they share a concurrency group).
newest="$(gh api -X GET "repos/$repo/actions/workflows/$(field .workflow_id)/runs" \
  -f branch="$(field .head_branch)" -f event="$(field .event)" -f per_page=1 --jq '.workflow_runs[0].id')"
if [ "$newest" != "$run_id" ]; then
  echo "run $newest is newer: not running this one again"
  [ -n "$dry_run" ] || exit 0
fi

if [ -n "$dry_run" ]; then
  echo "dry run: would run the failed jobs again (attempt $((attempt + 1)))"
  exit 0
fi
gh api -X POST "repos/$repo/actions/runs/$run_id/rerun-failed-jobs" --silent
echo "running the failed jobs again (attempt $((attempt + 1)) of $max_attempts)"
