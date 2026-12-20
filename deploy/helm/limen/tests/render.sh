#!/usr/bin/env bash
# Renders the chart with values that exercise what `helm lint` cannot see: a
# group that sets a zero value over a non-zero default, a workers-only or
# proxy-only install, and budgets that depend on the replica count.
#
#   deploy/helm/limen/tests/render.sh        (needs helm)
set -euo pipefail
chart="$(cd "$(dirname "$0")/.." && pwd)"
failures=0
fail() { echo "FAIL: $*" >&2; failures=$((failures + 1)); }
render() { helm template limen "$chart" "$@"; }
# One document of the rendered output: doc <Kind> <name>, reading the render on stdin.
doc() { awk -v kind="kind: $1" -v name="  name: $2" 'BEGIN{RS="\n---\n"} index($0, kind "\n") && index($0, "\n" name "\n") {print}'; }

base=(-f "$chart/ci-values.yaml")

# 0. No image.tag runs the release the chart was published with; an explicit tag wins.
# release-please rewrites appVersion without quotes, so accept both forms.
app="$(sed -nE 's/^appVersion: *"?([^"[:space:]]+)"?.*/\1/p' "$chart/Chart.yaml")"
[[ -n "$app" ]] || fail "could not read appVersion from Chart.yaml"
out="$(render "${base[@]}" --set image.tag=)"
grep -q "limen-proxy:v${app}\$" <<<"$out" || fail "image.tag unset did not default to v${app}"
out="$(render "${base[@]}" --set image.tag=custom)"
grep -q 'limen-proxy:custom$' <<<"$out" || fail "an explicit image.tag was ignored"

# 0b. image.componentTags moves one component and leaves the others on image.tag (staged upgrades,
# docs/runbooks/upgrading.md); an empty entry falls back to image.tag.
out="$(render "${base[@]}" --set image.tag=old --set image.componentTags.control-plane=new)"
grep -q 'limen-control-plane:new$' <<<"$out" || fail "componentTags.control-plane was ignored"
grep -q 'limen-proxy:old$' <<<"$out" || fail "componentTags.control-plane moved the proxy"
grep -q 'limen-worker:old$' <<<"$out" || fail "componentTags.control-plane moved the worker"
out="$(render "${base[@]}" --set image.tag=old --set image.componentTags.worker=)"
grep -q 'limen-worker:old$' <<<"$out" || fail "an empty componentTags entry did not fall back to image.tag"

# 0c. A proxy can wait for an upgraded control plane (ADR-0045): it never removes a serving pod
# first, and gets time before the liveness probe starts.
out="$(render "${base[@]}")"
proxy="$(doc Deployment proxy-public <<<"$out")"
grep -q 'maxUnavailable: 0' <<<"$proxy" || fail "proxy rollout may remove a serving pod before its replacement is ready"
grep -q 'startupProbe:' <<<"$proxy" || fail "proxy has no startupProbe, so liveness would kill a waiting pod"

# 1. A zero value in a group beats a non-zero default.
out="$(render "${base[@]}" --set workerDefaults.discovery=true --set workers.prod-db.discovery=false)"
doc Deployment worker-prod-db <<<"$out" | grep -q LIMEN_DISCOVERY && fail "discovery: false on a group did not override the default"
doc Deployment worker-partner <<<"$out" | grep -q LIMEN_DISCOVERY || fail "discovery: true from the defaults did not reach a group that does not set it"

out="$(render "${base[@]}" --set workers.staging.replicas=0)"
doc Deployment worker-staging <<<"$out" | grep -q 'replicas: 0' || fail "replicas: 0 on a group was ignored"

# 2. Workers only, with the proxy named by address (no proxy group defined).
out="$(render --set image.tag=t --set controlPlanes=null --set proxies=null \
  --set workers.w.namePrefix=w --set workers.w.proxyAddr=px.example.com:443 --set workers.w.proxyName=px.example.com)" \
  || fail "a workers-only install with proxyAddr and proxyName does not render"
grep -q 'px.example.com:443' <<<"$out" || fail "workers-only: the proxy address is missing"

# 3. Proxies only, dialling a control plane elsewhere.
out="$(render --set image.tag=t --set controlPlanes=null --set workers=null \
  --set proxies.p.namePrefix=p --set proxies.p.dnsNames=limen.example.com --set proxies.p.controlPlaneAddr=cp.other.example.com:3080)" \
  || fail "a proxy-only install with controlPlaneAddr does not render"
grep -q 'cp.other.example.com:3080' <<<"$out" || fail "proxy-only: the control plane address is missing"

# 4. The PodDisruptionBudget never requires every replica.
out="$(render "${base[@]}" --set proxies.public.replicas=1 --set proxies.partner.replicas=2)"
doc PodDisruptionBudget proxy-public <<<"$out" | grep -q 'minAvailable: 0' || fail "one replica: minAvailable should be 0"
doc PodDisruptionBudget proxy-partner <<<"$out" | grep -q 'minAvailable: 1' || fail "two replicas: minAvailable should be 1"
doc PodDisruptionBudget control-plane-core <<<"$out" | grep -q 'minAvailable: 2' || fail "three replicas: minAvailable should stay 2"

# 5. A typo in a reference fails the install instead of rendering a worker that cannot dial.
render "${base[@]}" --set workers.prod-db.proxy=publc >/dev/null 2>&1 && fail "a worker naming a proxy group that does not exist rendered"
render "${base[@]}" --set proxies.public.controlPlane=cor >/dev/null 2>&1 && fail "a proxy naming a control plane group that does not exist rendered"
render "${base[@]}" --set proxies.public.terminationGracePeriodSeconds=20 >/dev/null 2>&1 && fail "a proxy grace period at its drain time rendered"
# The proxy flushes its audit spool for up to 10 s after the drain: 20 s of drain needs more than 30 s.
render "${base[@]}" --set proxies.public.terminationGracePeriodSeconds=30 >/dev/null 2>&1 && fail "a proxy grace period with no room for the final audit flush rendered"
render "${base[@]}" --set proxies.public.terminationGracePeriodSeconds=31 >/dev/null || fail "a proxy grace period past drain plus the final flush did not render"
render "${base[@]}" --set controlPlanes.core.terminationGracePeriodSeconds=20 >/dev/null 2>&1 && fail "a control plane grace period at its drain time rendered"
# drainTimeout takes m and h too: 1m is 60 s, past the default 45 s grace period.
render "${base[@]}" --set controlPlanes.core.drainTimeout=1m >/dev/null 2>&1 && fail "a control plane drain of 1m over a 45 s grace period rendered"
render "${base[@]}" --set controlPlanes.core.drainTimeout=1m --set controlPlanes.core.terminationGracePeriodSeconds=90 >/dev/null || fail "a control plane drain of 1m under a 90 s grace period did not render"
render "${base[@]}" --set controlPlanes.core.drainTimeout=20 >/dev/null 2>&1 && fail "a control plane drainTimeout without a unit rendered"

# 6. Every component runs as the nonroot uid, and the spool volume is group-writable by it.
out="$(render "${base[@]}")"
for d in "StatefulSet control-plane-core" "Deployment proxy-public" "Deployment worker-prod-db"; do
  doc ${d% *} ${d#* } <<<"$out" | grep -q 'fsGroup: 65532' || fail "${d}: no fsGroup 65532"
  doc ${d% *} ${d#* } <<<"$out" | grep -q 'allowPrivilegeEscalation: false' || fail "${d}: privilege escalation is not disabled"
done

# 7. The audit trail goes to exactly one bucket, in any of the three clouds.
out="$(render "${base[@]}" --set controlPlanes.core.auditS3Bucket= --set controlPlanes.core.auditAzureContainer=acmeaudit/trail)"
grep -q 'name: LIMEN_AUDIT_AZURE_CONTAINER, value: "acmeaudit/trail"' <<<"$out" || fail "auditAzureContainer was ignored"
grep -q 'LIMEN_AUDIT_S3_BUCKET' <<<"$out" && fail "an S3 bucket was set next to the Azure container"
render "${base[@]}" --set controlPlanes.core.auditGcsBucket=b >/dev/null 2>&1 && fail "two audit buckets rendered"
render "${base[@]}" --set controlPlanes.core.auditS3Bucket= >/dev/null 2>&1 && fail "no audit bucket rendered"

# 8. The CA backend is one of the key services; key files are for development.
out="$(render "${base[@]}" --set controlPlanes.core.caBackend=gcp-kms)"
grep -q 'name: LIMEN_CA_BACKEND, value: gcp-kms' <<<"$out" || fail "caBackend was ignored"
render "${base[@]}" --set controlPlanes.core.caBackend=file >/dev/null 2>&1 && fail "the file CA backend rendered"

# 9. On AKS the control plane needs a pod label to reach Key Vault and Blob Storage.
out="$(render "${base[@]}" --set-string 'controlPlanes.core.podLabels.azure\.workload\.identity/use=true')"
doc StatefulSet control-plane-core <<<"$out" | grep -q '^        azure.workload.identity/use: "true"' || fail "the control plane ignored podLabels"

if [ "$failures" -ne 0 ]; then echo "$failures check(s) failed" >&2; exit 1; fi
echo "chart render checks ok"
