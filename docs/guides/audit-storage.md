# Audit storage: S3, Cloud Storage, Azure Blob Storage

The control plane ships the audit trail and session recordings to one bucket. Where that is depends on your cloud ([ADR-0057](../adr/0057-google-cloud-and-azure.md)). The objects, the signed manifests and `limen audit verify` are the same everywhere.

| Store | Flag (environment) | Signs in as |
|---|---|---|
| Amazon S3 | `--audit-s3-bucket` (`LIMEN_AUDIT_S3_BUCKET`) | the control plane's AWS role |
| Google Cloud Storage | `--audit-gcs-bucket` (`LIMEN_AUDIT_GCS_BUCKET`) | its service account (Workload Identity) |
| Azure Blob Storage | `--audit-azure-container` (`LIMEN_AUDIT_AZURE_CONTAINER`), as `<storage account>/<container>` | its managed identity (workload identity on AKS) |

Set exactly one. `--audit-s3-prefix` and `--audit-s3-flush` apply to every store, despite their names. `--audit-s3-kms-key` is for S3 only and is refused with the others: give the bucket or the storage account a default customer-managed key instead.

**Google Cloud and Azure are unverified:** they are tested against a local stand-in, not the real services.

## Google Cloud

1. Create a bucket with uniform bucket-level access and a retention policy. Lock the policy once you are sure of the period: a locked policy can't be shortened.
2. Give the control plane's service account `roles/storage.objectCreator` and `roles/storage.objectViewer` on that bucket. It needs no right to delete or replace objects.
3. Set up read access for [`limen audit verify`](../runbooks/audit-verify.md).

## Azure

1. Create a storage account used for nothing else, with public access and shared-key access off, and a container with a **container-level** time-based retention policy. Lock it once you are sure of the period.
2. Give the control plane's managed identity `Storage Blob Data Contributor` on that container, or a custom role with only blob read, write and list. The retention policy is what stops changes.
3. Set up read access for [`limen audit verify`](../runbooks/audit-verify.md).

## Nothing is ever replaced

On Cloud Storage and Azure, Limen only creates objects and never replaces one, so a retention policy can't block it. If an upload's answer is lost, the retry finds the name taken and the batch goes under a name with its content hash, which its manifest records. The first object stays in the bucket without a manifest. That is expected, and the verifier does not count it.
