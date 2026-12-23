# Audit storage

Limen sends its audit trail and session recordings to one bucket of yours. Set exactly one of these on the control plane:

| Store | Flag |
|---|---|
| [Amazon S3](cloud-aws.md#audit-storage) | `--audit-s3-bucket` |
| [Google Cloud Storage](cloud-google.md#audit-storage) | `--audit-gcs-bucket` |
| [Azure Blob Storage](cloud-azure.md#audit-storage) | `--audit-azure-container`, as `<storage account>/<container>` |

The control plane signs in with its own cloud identity. The links show how to create the store and give it access.

- `--audit-s3-prefix` and `--audit-s3-flush` apply to every store, despite their names.
- `--audit-s3-kms-key` is for S3 only. Elsewhere, set a default key on the bucket.
- **Use a retention policy.** Limen never deletes from the bucket, and on Google Cloud and Azure it never replaces an object either.

Next: [verify the trail](../runbooks/audit-verify.md), and [choose how long to keep it](retention.md).

**Unverified:** Google Cloud and Azure are tested with a local stand-in only.
