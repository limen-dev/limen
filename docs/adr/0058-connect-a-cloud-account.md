# ADR-0058: Connect a cloud account

- Status: Accepted. The owner asked for an integration with a cloud account, to make it simpler to discover everything automatically, on 2026-12-19. The choices below are how it was built; the console page and scan errors are still to come.
- Date: 2026-12-19

## Context
Discovery (ADR-0027, ADR-0057) finds resources, but setting it up takes work that is the same every time: write an IAM role by hand, list every region, list every source, then accept each resource one by one. For an account with hundreds of resources that is the larger part of the job.

## Decision
**`limen admin discovery connect aws | gcp | azure`** writes two files for an account, a project or a subscription, and calls nothing:
- `main.tf`: the read-only identity, trusting only the workers named on the command line. Whoever owns the account reads it and applies it.
- `discovery.yaml`: a discovery document with every source the provider has, in every region. It goes into policy like any other document, so it is reviewed, versioned and audited.

**`regions: [all]`** in a discovery document means every region the account has enabled. On AWS the worker asks `ec2:DescribeRegions` on each scan; on Google Cloud and Azure one call already covers the whole project or subscription.

**`limen admin discovery accept --all`** lists every new resource and accepts them after one confirmation. It can be narrowed with `--document` and `--source`.

## What does not change
- **Nothing is reachable until an admin accepts it.** An option to accept new resources automatically was left out: a label comes from a tag, so whoever can create a tagged instance could put it inside a role. `accept --all` skips *changes* to accepted resources for the same reason.
- **The control plane never calls the account**, and Limen never holds a credential that can create the access. That is why `connect` writes Terraform instead of asking for an admin login to the cloud.
- **An accept covers what was shown.** The list carries a digest of each resource's name, kind, labels and target, and an accept that sends back an old one is refused.

## Alternatives
- **Sign in to the cloud from the console and create the role there.** Simpler to click, but Limen would hold administrator access to the account, if only for a moment.
- **No `match` means every source.** Shorter, but an upgrade would start looking for things nobody asked for, with access that was never granted. `connect` writes the list out instead; run it again after an upgrade to get new sources.

## Limits
- One account at a time. AWS Organizations, Google Cloud folders and Azure management groups would need access to list accounts; not planned until someone asks.
- An AWS region that is turned off after its resources were accepted is no longer scanned, so they don't go stale by themselves.
- If an organization policy denies some regions, `all` logs a failure for each on every scan. List the regions instead.
- On Google Cloud and Azure it finds what ADR-0057 has built so far: Kubernetes clusters.

## Still to build
- **A console page** for the same flow, with checkboxes to accept several at once.
- **Scan errors an admin can see.** Today a role that can't be assumed shows only in the worker's log. The worker should report it, so that "connected" can be told apart from "connected but refused".
- A check on a real account. **Everything here is unverified against real AWS, Google Cloud and Azure**; the Terraform passes `terraform validate`.
