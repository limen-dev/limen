# Verify the audit trail

Prove that no audit record was removed, reordered or changed. Limen signs each batch it writes and links it to the one before, and this command checks every link.

```sh
limen login          # as an admin or auditor
limen audit verify
```

The check runs on your own machine, against Limen's CA, so it doesn't rest on Limen's word. If you sign in through a public certificate, no CA is pinned: add `--ca-file internal-ca.pem`.

- **Exit code 0** and `OK: every batch is present, unmodified, signed, and chained`: the trail is intact.
- **Exit code 2:** one `PROBLEM:` line for each finding.

## What a problem means

| Problem | Likely cause |
|---|---|
| `was modified (hash mismatch)` | Someone replaced a batch. With versioning on the bucket, you can still see the original |
| `sequence N found where M was expected` | A batch was deleted |
| `chain broken` | A manifest was changed or removed |
| `signature` | Not signed by this CA: you are checking with the wrong CA, or it is forged |
| `CONFLICT` | Two events have the same number: a tampered event, or two components that share an id |
| `GAP` | Events were lost before they reached the bucket, such as when an `ephemeral` control plane or a proxy lost its disk |

**Treat everything except `GAP` as a security incident**, unless you restore the original and it verifies. The Datadog copy may still have the events. A `GAP` stays in the history, so every later run shows it: write it in your incident notes.

It can't show events from the last minute or so, which aren't in a batch yet (`LIMEN_AUDIT_S3_FLUSH`, 60 seconds by default). It also can't show that a control plane wrote something false in the first place.

## Set it up

Limen lends you short, read-only access to the bucket. Give the control plane an identity it can lend:

| Cloud | Create | Set on the control plane |
|---|---|---|
| AWS | In the `audit` Terraform module, set `verifier_trusted_principal_arns` to the control plane's role, and give that role the `assume_verifier_policy_json` output | `LIMEN_AUDIT_VERIFIER_ROLE_ARN`, from the `verifier_role_arn` output |
| Google Cloud | A service account with `roles/storage.objectViewer` on the bucket. Let the control plane impersonate it (`roles/iam.serviceAccountTokenCreator`) | `LIMEN_AUDIT_VERIFIER_SERVICE_ACCOUNT`, its email |
| Azure | A managed identity with `Storage Blob Data Reader` on the container, usable by the control plane | `LIMEN_AUDIT_VERIFIER_AZURE_CLIENT_ID`, its client id |

Access lasts 15 minutes (`LIMEN_AUDIT_VERIFIER_TTL`). On Azure, Azure decides, and it is often an hour or more. If people reach S3 at another address than the control plane does, set `LIMEN_AUDIT_VERIFIER_S3_ENDPOINT`.

**Unverified:** tested with local stand-ins, not a real cloud.

## Without access to Limen

An outside auditor can check a signed [evidence pack](../guides/access-reviews.md#evidence-packs) offline:

```sh
limen audit verify --evidence q3.json --ca-file internal-ca.pem
```
