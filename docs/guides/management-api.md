# Management API

Read and write policy from your own program. The CLI, the console and the [Terraform provider](terraform.md) use the same API.

It is a gRPC service, `limen.manage.v1.ManagementService`, on the proxy's address. The contract is [`manage.proto`](../../proto/limen/manage/v1/manage.proto), and breaking changes to it are refused in CI. To try calls by hand, use `limen admin manage`.

## Who can call it

- **A person with `limen:admin`** can write anything.
- **A bot with a `policy_writer` grant** can write only what the grant names, in its own namespace. It never needs to be an admin. Bots can't write `bot`, `discovery`, `resource_profile` or `policy_writer` documents. See the [policy reference](../policy.md#delegated-writes-resource_profile-and-policy_writer).

## Connect

1. Open TLS to the proxy (TLS 1.2 or later, ALPN `h2`).
2. Sign in as the bot, without a client certificate:
   - `limen.v1.Auth/GetAuthConfig` returns the audience your token needs. The token must be under 15 minutes old, and works once.
   - Create an ECDSA P-256 key and a certificate request for it.
   - `limen.v1.Auth/BotLogin` takes the CI token and the request (DER), and returns a certificate that lasts up to an hour.
3. Call the API on a new connection, with that certificate as the TLS client certificate.

`crates/limen-cli/src/commands/bot.rs` is a working example.

## Write a document

| To | Call |
|---|---|
| Preview | Any write with `validate_only: true`. Returns who would gain access |
| Create | `CreateDocument { document, ownership, options }` |
| Read | `GetDocument { kind, name }` |
| Update | `UpdateDocument { document, etag, ownership }`. Send the whole document |
| Delete | `DeleteDocument { kind, name, etag, ownership }`. Ends open sessions on that resource |
| Move between your sources | `TransferDocument` |
| Get the JSON Schema of a kind | `GetSchema`, also in [`docs/policy-schema/`](../policy-schema/) |

- **`spec_json`** is the document's `spec` as JSON, with the same fields as the YAML.
- **`ownership.source`** names your writer, such as `terraform/payments-prod`. A document that another source owns can't be written.
- **`etag`** stops you overwriting someone else's change. If it is stale, read again.
- **`request_id`** makes retries safe. Send a new UUID for each write, and the same one when you retry it.
- **`profile`** is required when a bot writes a resource. `spec_json` then holds only what the profile lets you set, and `effective_spec_json` returns the full result.

## Changes held for approval

A bot's write that gives someone standing access waits for a person. The answer is `WRITE_OUTCOME_PENDING_APPROVAL`, and nothing changes yet. With `--widening-approval=all` on the control plane, a person's writes wait too.

An admin, or a member of the grant's approver groups, decides in the console's **Policy changes** page or with:

```sh
limen admin manage changes approve <id>
limen admin manage changes deny <id>
```

Nobody can approve their own change, or one from a CI run they started. A change lapses after 7 days, and is dropped if the policy moved on under it. To fail instead of waiting, set `fail_if_approval_needed`.

## Errors

Match on `reason` in the `google.rpc.ErrorInfo` detail, not on the message.

| Reason | What to do |
|---|---|
| `OUTSIDE_GRANT` | The grant doesn't allow this. `metadata.rule` says which part |
| `ETAG_MISMATCH` | Someone changed it. Read again |
| `OWNED_ELSEWHERE` | Another source owns it. `metadata` names it |
| `INVALID_DOCUMENT` | Fix the document |
| `IN_USE` | Resources still use this profile |
| `QUOTA_EXCEEDED` | The grant's `max_documents` is reached |
| `RATE_LIMITED` | Wait for the `RetryInfo` delay |
| `REQUEST_ID_REUSED` | Use a new id for a new write |
| `AUDIT_UNAVAILABLE` | Nothing changed. Retry with the same `request_id` |
| `TESTS_FAILED` | The write breaks a policy test, and `--policy-tests=required` is on |
| `APPROVAL_REQUIRED` | You set `fail_if_approval_needed`, and it is |
| `CHANGE_NOT_DECIDABLE` | The change isn't pending, or you can't be the one to decide it |

## Limits

60 writes a minute, 600 previews a minute, 100 writes in a batch, 256 KiB for a spec, 500 documents a page.

**Unverified** with real GitHub tokens.
