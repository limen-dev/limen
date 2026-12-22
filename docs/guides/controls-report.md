# Self-test and controls report

Every 24 hours, Limen tests its own controls and signs a report. An auditor can then see that they were tested, and what was found.

## Run it and check it

```sh
limen admin selftest run         # now; exits 2 if a control failed
limen admin selftest ls
limen admin selftest report      # saves the signed report
limen audit verify --controls limen-controls-report-<time>.json --ca-file internal-ca.pem
```

The last command works offline. Add `--strict` to count a skipped check as failed. The console's **Controls** page shows the same.

`--selftest-interval` on the control plane changes the schedule; `0s` turns it off.

## What it checks

| Check | Passes when |
|---|---|
| `policy.declared_tests` | Your own `policy_test` documents pass against the policy in force |
| `policy.engine` | The policy engine decides a fixed set of cases correctly |
| `cert.expired_refused` | An expired certificate is refused |
| `cert.foreign_ca_refused` | A certificate from another CA is refused |
| `lock.refused` | A locked user is refused |
| `audit.sinks` | No audit store is stuck |
| `audit.manifest_tail` | The newest audit manifests are signed and chained. It doesn't open the batches they describe |
| `recording.integrity` | The newest five recordings match their hashes |

**A skipped check is not a pass.** The report says why it was skipped, for example because you have no policy tests.

The test uses throwaway certificates and a reserved name. It never connects to a resource.

## What it proves

That this control plane produced these results and nobody edited them. **It is Limen reporting on itself**, so it can't prove the checks ran honestly. For the audit trail, someone who doesn't trust Limen can run [`limen audit verify`](../runbooks/audit-verify.md).

## Alerts

Alert when `limen_selftest_last_run_ok` is 0, or when `limen_selftest_last_run_timestamp_seconds` is older than two intervals. Both rules are in `deploy/prometheus/alerts.yml`. A failed check stops nothing by itself.

**Unverified:** tested with local stand-ins, not with real AWS.
