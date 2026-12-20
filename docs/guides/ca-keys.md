# Where the CA keys live

Limen signs with four keys: the internal CA, the user CA, the SSH user CA and the SSH host CA ([design](../design.md)). Whoever can use them can issue access, so outside development they belong in a key service that signs without ever giving the key out.

| Keys in | `--ca-backend` (`LIMEN_CA_BACKEND`) | Each key setting holds |
|---|---|---|
| AWS KMS | `kms` | a key ID or ARN |
| Google Cloud KMS | `gcp-kms` | `projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/N` |
| Azure Key Vault | `azure-key-vault` | `https://VAULT.vault.azure.net/keys/NAME/VERSION` |
| Files (development only) | `file` | not used; see `--ca-dir` |

The key settings are `LIMEN_KMS_INTERNAL_CA_KEY`, `LIMEN_KMS_USER_CA_KEY`, `LIMEN_KMS_SSH_USER_CA_KEY` and `LIMEN_KMS_SSH_HOST_CA_KEY`, whichever service you use. Use four different keys. Every replica uses the same four.

**Google Cloud and Azure are unverified:** they are tested against a local stand-in, not the real services. The control plane signs once with each key when it starts and stops if the result doesn't verify.

## Create the keys

| | |
|---|---|
| AWS | [KMS](cloud-aws.md#ca-keys) |
| Google Cloud | [Cloud KMS](cloud-google.md#ca-keys) |
| Azure | [Key Vault](cloud-azure.md#ca-keys) |

## Don't rotate these keys in place

The setting names one version, and the CA certificate is made from it. A new version is a new CA: everything that trusts the old one has to learn the new one first.
