//! Opening the store the audit trail and recordings go to (ADR-0057).

use anyhow::Context as _;
use limen_cloud::azure::{self, Azure};
use limen_cloud::blob::Blobs;
use limen_cloud::gcp::{self, Gcp};
use limen_cloud::gcs::Gcs;
use limen_cloud::{Identity, Tokens};
use limen_verify::store::{S3, Store};

use crate::config::Config;

/// A bucket, and the service it is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreSpec {
    S3(String),
    Gcs(String),
    Azure { account: String, container: String },
}

impl StoreSpec {
    /// `<account>/<container>`, by Azure's naming rules.
    pub fn parse_azure(s: &str) -> Result<Self, String> {
        let bad = || format!("{s:?} must be <storage account>/<container>");
        let (account, container) = s.split_once('/').ok_or_else(bad)?;
        let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        let ok = (3..=24).contains(&account.len())
            && account.bytes().all(alnum)
            && (3..=63).contains(&container.len())
            && container.bytes().all(|b| alnum(b) || b == b'-');
        ok.then(|| StoreSpec::Azure {
            account: account.to_owned(),
            container: container.to_owned(),
        })
        .ok_or_else(bad)
    }

    /// What the console calls it.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            StoreSpec::S3(_) => "Amazon S3",
            StoreSpec::Gcs(_) => "Google Cloud Storage",
            StoreSpec::Azure { .. } => "Azure Blob Storage",
        }
    }

    /// As [`Store::root`].
    #[must_use]
    pub fn root(&self) -> String {
        match self {
            StoreSpec::S3(b) => format!("s3://{b}"),
            StoreSpec::Gcs(b) => format!("gs://{b}"),
            StoreSpec::Azure { account, container } => format!("azblob://{account}/{container}"),
        }
    }
}

/// Open `spec` with the control plane's own identity. `endpoint` replaces the
/// service's address, and on Google Cloud and Azure the identity service's.
pub async fn open(
    config: &Config,
    spec: &StoreSpec,
    endpoint: Option<&str>,
    kms_key: Option<String>,
) -> anyhow::Result<Store> {
    match spec {
        StoreSpec::S3(bucket) => {
            let client = limen_verify::s3_client(endpoint, config.audit_s3_path_style).await;
            if config.audit_s3_create_bucket
                && client.head_bucket().bucket(bucket).send().await.is_err()
            {
                match client.create_bucket().bucket(bucket).send().await {
                    Ok(_) => tracing::info!(%bucket, "created the bucket"),
                    Err(e) => {
                        tracing::warn!(%bucket, error = %aws_sdk_s3::error::DisplayErrorContext(&e), "couldn't create the bucket; will retry when shipping");
                    }
                }
            }
            Ok(Store::S3(S3 {
                client,
                bucket: bucket.clone(),
                kms_key,
            }))
        }
        StoreSpec::Gcs(bucket) => {
            let identity = Identity::Gcp {
                client: Gcp::new(endpoint).map_err(anyhow::Error::msg)?,
                scope: gcp::STORAGE,
                service_account: None,
            };
            Gcs::new(endpoint, bucket, Tokens::new(identity))
                .map(Store::Gcs)
                .map_err(anyhow::Error::msg)
                .context("opening the Cloud Storage bucket")
        }
        StoreSpec::Azure { account, container } => {
            let identity = Identity::Azure {
                client: Azure::from_env(endpoint).map_err(anyhow::Error::msg)?,
                resource: azure::STORAGE,
            };
            Blobs::new(endpoint, account, container, Tokens::new(identity))
                .map(Store::Azure)
                .map_err(anyhow::Error::msg)
                .context("opening the Blob Storage container")
        }
    }
}
