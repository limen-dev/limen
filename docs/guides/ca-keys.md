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

## Google Cloud

```sh
gcloud kms keyrings create limen --location europe-west1
for ca in internal user ssh-user ssh-host; do
  gcloud kms keys create "$ca-ca" --keyring limen --location europe-west1 \
    --purpose asymmetric-signing --default-algorithm ec-sign-p256-sha256 --protection-level hsm
  gcloud kms keys add-iam-policy-binding "$ca-ca" --keyring limen --location europe-west1 \
    --member "serviceAccount:CONTROL_PLANE_SERVICE_ACCOUNT" --role roles/cloudkms.signerVerifier
done
```

Use version `1` of each key. Data access audit logs for Cloud KMS are off by default; turn them on to record every signature.

## Azure

```sh
for ca in internal user ssh-user ssh-host; do
  az keyvault key create --vault-name VAULT --name "$ca-ca" --kty EC --curve P-256 --ops sign verify --query key.kid -o tsv
done
```

The command prints each key's URL with its version. Use a vault for Limen alone, with purge protection on and Azure RBAC, and give the control plane's managed identity a custom role with only `Microsoft.KeyVault/vaults/keys/read` and `Microsoft.KeyVault/vaults/keys/sign/action`. The built-in `Key Vault Crypto User` role works too, but allows more.

On AKS, annotate the service account with `azure.workload.identity/client-id` and set `podLabels: { azure.workload.identity/use: "true" }` on the control plane, or it has no identity. The `gcp-foundation` and `azure-foundation` [Terraform modules](deploy.md#on-google-cloud-and-azure) create all of this.

## Don't rotate these keys in place

The setting names one version, and the CA certificate is made from it. A new version is a new CA: everything that trusts the old one has to learn the new one first.
