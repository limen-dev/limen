# Test and explain policy

Check a policy change before it lands, and find out why access was given or refused. Every command here uses the same decision code as enforcement.

| To | Run |
|---|---|
| Run your policy's tests | `limen policy test policy/` |
| See who gains or loses access | `limen policy diff active --new policy/` |
| Try a change on real past sessions | `limen policy diff active --new policy/ --replay` |
| See who can reach a resource | `limen policy who-can orders-prod --active` |
| See what a group can reach | `limen policy what-can --group developers` |
| Find out why access was refused | `limen explain orders-prod` |
| Find access nobody uses | `limen policy suggest` |

## Write tests

```yaml
kind: policy_test
version: v1
metadata: { name: prod-is-locked-down }
spec:
  cases:
    - name: developers cannot ssh to prod as root
      who: { groups: [developers] }
      resource: web-prod
      principal: { login: root }
      expect: deny                 # not even by asking
    - name: developers can ask for the prod database
      who: { groups: [developers] }
      resource: orders-prod
      principal: { db_role: limen_read, database: orders }
      expect: request
```

`expect` is `allow`, `request` or `deny`. A case that names a resource that doesn't exist fails, so a typo can't pass.

```sh
limen policy test policy/ --coverage        # also lists what no test covers
limen admin apply policy/ --require-tests   # refuses to apply if a test fails, or if there are none
```

## See what a change does

```sh
limen policy diff active --new policy/ --fail-on-widening
```

The diff is about access, not YAML: "group `sre` gains ssh access to `web-prod` as ubuntu". `--fail-on-widening` fails when someone gains access they don't have to ask for.

In CI, copy `examples/ci/policy-check.yml` and `scripts/policy-pr-comment.sh`. They run your tests and post the diff on each pull request.

### Replay recorded sessions

```sh
limen policy diff active --new policy/ --replay=7      # days, 1 to 30; default 30
```

This runs recent sessions through the new policy and lists who would have been refused. Add `--fail-on-affected` to fail if anyone would. It needs `limen:admin`.

**Read an empty result with care.** It shows only access you take away. It uses today's groups and labels, and doesn't cover Kubernetes or checks inside a session. The output says how many sessions it skipped.

## Find out why

```sh
limen explain orders-prod --as db_role=limen_read --database orders
limen explain orders-prod --user alice@example.com        # admins: the full trace
```

People see an answer about their own roles only. A resource hidden from them reads exactly like one that doesn't exist. The console's **Access simulator** answers the same questions.

## Remove access nobody uses

```sh
limen policy suggest                                    # the last 90 days
limen policy suggest --window-days 180 -o suggested.yaml
```

It suggests rules, logins and database roles to remove, and lists people who hold a role they didn't use. **It never applies anything**, and never suggests more access. Copy what you agree with into your policy, and test it.

- It needs a full window of history, and skips anything created or changed within it.
- It skips requestable and break-glass roles, and Kubernetes, search and web app rules.
- To keep a rarely used role out of it, add the label `suggest: keep`.

## Try a deny rule first

Put a new `deny` in [shadow mode](../policy.md#shadow-mode) to log what it would refuse without refusing it.
