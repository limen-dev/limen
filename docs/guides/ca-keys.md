# Signing keys

Limen signs every certificate with four keys: the internal CA, the user CA, the SSH user CA and the SSH host CA. Whoever can use them can give themselves access, so keep them in a key service.

| Keys in | `--ca-backend` | Each setting holds |
|---|---|---|
| [AWS KMS](cloud-aws.md#ca-keys) | `kms` | A key ID or ARN |
| [Google Cloud KMS](cloud-google.md#ca-keys) | `gcp-kms` | `projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/N` |
| [Azure Key Vault](cloud-azure.md#ca-keys) | `azure-key-vault` | `https://VAULT.vault.azure.net/keys/NAME/VERSION` |
| Files, for development only | `file` | Uses `--ca-dir` instead |

Set all four, to four different keys, the same on every replica:

```sh
LIMEN_KMS_INTERNAL_CA_KEY=...
LIMEN_KMS_USER_CA_KEY=...
LIMEN_KMS_SSH_USER_CA_KEY=...
LIMEN_KMS_SSH_HOST_CA_KEY=...
```

**Don't rotate a key in place.** A new key version is a new CA, and everything that trusts the old one has to learn the new one first.

**Unverified:** Google Cloud and Azure are tested with a local stand-in only.
