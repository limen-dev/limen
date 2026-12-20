# Audit storage: S3, Cloud Storage, Azure Blob Storage

The control plane ships the audit trail and session recordings to one bucket. Where that is depends on your cloud ([ADR-0057](../adr/0057-google-cloud-and-azure.md)). The objects, the signed manifests and `limen audit verify` are the same everywhere.

| Store | Flag (environment) | Signs in as |
|---|---|---|
| Amazon S3 | `--audit-s3-bucket` (`LIMEN_AUDIT_S3_BUCKET`) | the control plane's AWS role |
| Google Cloud Storage | `--audit-gcs-bucket` (`LIMEN_AUDIT_GCS_BUCKET`) | its service account (Workload Identity) |
| Azure Blob Storage | `--audit-azure-container` (`LIMEN_AUDIT_AZURE_CONTAINER`), as `<storage account>/<container>` | its managed identity (workload identity on AKS) |

Set exactly one. `--audit-s3-prefix` and `--audit-s3-flush` apply to every store, despite their names. `--audit-s3-kms-key` is for S3 only and is refused with the others: give the bucket or the storage account a default customer-managed key instead.

**Google Cloud and Azure are unverified:** they are tested against a local stand-in, not the real services.

## Create the store

| | |
|---|---|
| AWS | [S3](cloud-aws.md#audit-storage) |
| Google Cloud | [Cloud Storage](cloud-google.md#audit-storage) |
| Azure | [Blob Storage](cloud-azure.md#audit-storage) |

## Nothing is ever replaced

On Cloud Storage and Azure, Limen only creates objects and never replaces one, so a retention policy can't block it. If an upload's answer is lost, the retry finds the name taken and the batch goes under a name with its content hash, which its manifest records. The first object stays in the bucket without a manifest. That is expected, and the verifier does not count it.
