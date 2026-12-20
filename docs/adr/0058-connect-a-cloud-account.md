# ADR-0058: Connect a cloud account

- Status: Accepted. The owner asked for an integration with a cloud account, to make it simpler to discover everything automatically, on 2026-12-19. The choices below are how it was built.
- Date: 2026-12-19

## Context
Discovery (ADR-0027, ADR-0057) finds resources, but setting it up takes work that is the same every time: write an IAM role by hand, list every region, list every source, then accept each resource one by one. For an account with hundreds of resources that is the larger part of the job.

## Decision
**`limen admin connect aws | gcp | azure`** writes two files for an account, a project or a subscription, and calls nothing:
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

## In the console
- *Resources → Discovered → Connect a cloud account* asks the same questions and shows the same two files. It is a form that writes text: nothing is stored or called.
- New resources can be ticked and accepted together. Each goes through the same review as one alone, bound to what was on screen, with its own audit event. Changes to accepted resources are still reviewed one at a time.
- **Failed scans are shown**, in the console and in `limen admin discovery status`: which account, region and source, and the cloud's answer. So an account that refuses the worker doesn't look like an empty one. The text comes from a worker, so it is cut to 500 characters on one line, 50 per scan, and forgotten a day after the worker's last scan.

## Not verified
- A check on a real account. **Everything here is unverified against real AWS, Google Cloud and Azure**; the Terraform passes `terraform validate`.

## Addendum: showing where a resource is
The console's resource pages and `limen admin discovery status` name the provider and service, and the console filters by provider. It comes from the discovery label, else the cloud's own domain in the address, else the cloud settings (`limen_policy::origin`). Nothing is shown rather than guessed, and no access decision uses it.

## Addendum: Cloud accounts is a page of its own
The *Discovered* tab of Resources became *Administration → Cloud accounts* (`/console/clouds`): connecting an account and reviewing what was found are an admin's work, and Resources is for things people open. `/console/discovered` redirects there. Not the Integrations page: that one shows what was set when Limen was deployed and changes nothing.

*Add to policy* on the connect page saves the discovery document. The form is no longer only text, but nothing new can be written: it goes through the console's policy write, so the owner, policy tests, approval of widening changes and audit are the same. The server builds the document again from the answers, so a request can only add a document this form could have written. Limen still never calls the cloud; applying the Terraform stays yours.

## Addendum: what an admin can do is what the page offers
An account's page splits what was found into To review, Accepted, Rejected and Gone from the cloud. Accept and Reject are offered only on what waits, and *Accept instead* only on what was rejected: before, a rejected resource kept both buttons and looked like it still waited. A resource with blockers (an SSH host whose key is unknown) offers no Accept at all, since the server refuses it; the page says why and what to change in that cloud. Nothing the server allows changed.

The connect page now goes in steps, says where to find each value, and offers `main.tf` and `discovery.yaml` as downloads (`GET /console/clouds/connect/files/{file}`, admins only, the same files the page shows) and the matching `limen admin connect` command. The command is shown only once the values passed the generator's character check, so it is safe to paste into a shell as it stands.
