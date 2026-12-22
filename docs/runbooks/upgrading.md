# Upgrade

One command upgrades everything in the right order: control planes, then proxies, then workers. Open sessions get time to finish.

> **Unverified:** nobody has run this on a real cluster or in AWS yet.

## Before you start

1. **Read the [release notes](https://github.com/limen-dev/limen/releases).** Before 1.0, a minor release may break things.
2. **Back up the database** (on Aurora, take a cluster snapshot). Upgrades change it, and a backup is the only way back.
3. **[Verify the audit trail](audit-verify.md)**, so you know it was intact before.

## With Helm

```sh
OLD=v0.0.9        # what you run now
NEW=v0.1.0        # image tags start with v; the chart version doesn't
CHART=oci://ghcr.io/limen-dev/charts/limen
helm upgrade limen "$CHART" --version "${NEW#v}" -n limen -f limen-values.yaml -f my-values.yaml \
  --wait --timeout 40m
```

- **Don't use `--atomic` or `helm rollback`.** They put the old version back on a changed database, and it won't start.
- `--timeout` must cover the slowest group: its number of copies times its grace period. Three workers at the default 330 seconds take about 17 minutes.

The `kubernetes` Terraform example creates only what Limen depends on, so upgrade Limen itself this way too.

## With Terraform on ECS and EC2

Set `image_tag` in `my.tfvars`, then:

```sh
terraform plan  -var-file=my.tfvars -out=upgrade.plan
terraform apply upgrade.plan
```

Expect only new images, task definitions and launch templates in the plan. For anything else, read the release notes first.

Workers are still being replaced when `apply` returns. Wait for each group to say `Successful 100`:

```sh
for asg in $(terraform output -json worker_groups | jq -r '.[].autoscaling_group_name'); do
  aws autoscaling describe-instance-refreshes --auto-scaling-group-name "$asg" \
    --query 'InstanceRefreshes[0].[Status,PercentageComplete]' --output text
done
```

## Check it

- Every pod or task is ready, and `limen_control_plane_replicas` is back to normal.
- You can sign in and open a session.
- The [audit trail still verifies](audit-verify.md).

`waiting for the control plane to be upgraded before starting` in a proxy's or worker's log is normal while the control planes change.

## The CLI

An older CLI keeps working within the same minor version. To update it:

```sh
brew update && brew upgrade limen-dev/tap/limen
```

Homebrew gets a new release within about an hour. Without Homebrew, download it from the [release](https://github.com/limen-dev/limen/releases) and check it against `SHA256SUMS`.

## One component at a time

To check each step yourself, keep the old tag and override one component. Then do `proxy`, then `worker`, and finally set the new tag and drop the overrides.

```sh
helm upgrade limen "$CHART" --version "${NEW#v}" -n limen -f limen-values.yaml -f my-values.yaml \
  --set image.tag=$OLD --set image.componentTags.control-plane=$NEW --wait --timeout 40m
# or
terraform apply -var-file=my.tfvars -var 'image_tags={control-plane="'$NEW'"}'
```

## Go back

| What failed | What to do |
|---|---|
| The first new control plane never became ready, and the database wasn't changed | Put the old image back |
| Only proxies or workers | Put that component back, with the override above |
| Anything after the database was changed | Restore the backup, and move **everything** back together. You lose the sessions, requests and other records written since; audit events already in your bucket stay |

A fix in a newer version is usually better than going back.

## When something is wrong

| Symptom | What to do |
|---|---|
| `helm upgrade --wait` times out | The upgrade carries on. Run `kubectl -n limen get pods`: a pod isn't ready, or `--timeout` was too short |
| A proxy or worker keeps waiting | The control planes haven't finished. Look at their pods or tasks |
| A control plane stops with a migration or version error | It is older than the database. Upgrade it, or restore the backup |
| Worker replacement stays below 100% | Workers are waiting for sessions to end, up to 330 seconds each by default |
| Sessions ended (`worker_drain` in the audit trail) | They outlasted the [grace period](../guides/scale-out.md#grace-periods). Raise `terminationGracePeriodSeconds` (Helm) or `stop_timeout` (Terraform) |
