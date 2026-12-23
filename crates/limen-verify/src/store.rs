//! Where the audit trail and recordings are kept: S3, Cloud Storage, or Azure
//! Blob Storage (ADR-0009, ADR-0057). Object names are the same in all three.

use aws_sdk_s3::error::DisplayErrorContext;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::ServerSideEncryption;
use limen_cloud::blob::Blobs;
use limen_cloud::gcs::Gcs;
pub use limen_cloud::{GetError, Put, Upload};

#[derive(Debug, Clone)]
pub struct S3 {
    pub client: aws_sdk_s3::Client,
    pub bucket: String,
    /// SSE-KMS key. Without it, the bucket's default encryption applies.
    pub kms_key: Option<String>,
}

#[derive(Debug, Clone)]
pub enum Store {
    S3(S3),
    Gcs(Gcs),
    Azure(Blobs),
}

impl Store {
    #[must_use]
    pub fn s3(client: aws_sdk_s3::Client, bucket: &str) -> Self {
        Store::S3(S3 {
            client,
            bucket: bucket.to_owned(),
            kms_key: None,
        })
    }

    /// What an object's URI starts with, before `/<key>`.
    #[must_use]
    pub fn root(&self) -> String {
        match self {
            Store::S3(s) => format!("s3://{}", s.bucket),
            Store::Gcs(g) => format!("gs://{}", g.bucket()),
            Store::Azure(b) => format!("azblob://{}/{}", b.account(), b.container()),
        }
    }

    /// Store an object. On S3 an object with this name is replaced (a new
    /// version, under Object Lock). The others never replace one: they answer
    /// [`Put::Exists`].
    pub async fn put(
        &self,
        key: &str,
        body: Upload<'_>,
        content_type: &str,
    ) -> Result<Put, String> {
        let s = match self {
            Store::S3(s) => s,
            Store::Gcs(g) => return g.put(key, body, content_type).await,
            Store::Azure(b) => return b.put(key, body, content_type).await,
        };
        let body = match body {
            Upload::Bytes(b) => ByteStream::from(b),
            Upload::File(path) => ByteStream::from_path(path)
                .await
                .map_err(|e| format!("reading {}: {e}", path.display()))?,
        };
        let mut req = s
            .client
            .put_object()
            .bucket(&s.bucket)
            .key(key)
            .body(body)
            .content_type(content_type);
        if let Some(kms) = &s.kms_key {
            req = req
                .server_side_encryption(ServerSideEncryption::AwsKms)
                .ssekms_key_id(kms);
        }
        req.send()
            .await
            .map(|_| Put::Created)
            .map_err(|e| format!("put {key}: {}", DisplayErrorContext(&e)))
    }

    /// Read an object of at most `max` bytes.
    pub async fn get(&self, key: &str, max: usize) -> Result<Vec<u8>, GetError> {
        let s = match self {
            Store::S3(s) => s,
            Store::Gcs(g) => return g.get(key, max).await,
            Store::Azure(b) => return b.get(key, max).await,
        };
        let out = s
            .client
            .get_object()
            .bucket(&s.bucket)
            .key(key)
            .send()
            .await
            .map_err(|e| GetError::Failed(format!("get {key}: {}", DisplayErrorContext(&e))))?;
        let len = u64::try_from(out.content_length().unwrap_or(0)).unwrap_or(u64::MAX);
        if usize::try_from(len).map_or(true, |n| n > max) {
            return Err(GetError::TooLarge(len));
        }
        out.body
            .collect()
            .await
            .map(|b| b.into_bytes().to_vec())
            .map_err(|e| GetError::Failed(format!("get {key}: {e}")))
    }

    /// Every object name under `prefix`.
    pub async fn list(&self, prefix: &str) -> Result<Vec<String>, String> {
        let s = match self {
            Store::S3(s) => s,
            Store::Gcs(g) => return g.list(prefix).await,
            Store::Azure(b) => return b.list(prefix).await,
        };
        let mut pages = s
            .client
            .list_objects_v2()
            .bucket(&s.bucket)
            .prefix(prefix)
            .into_paginator()
            .send();
        let mut keys = Vec::new();
        while let Some(page) = pages.next().await {
            let page = page.map_err(|e| format!("list {prefix}: {}", DisplayErrorContext(&e)))?;
            keys.extend(
                page.contents()
                    .iter()
                    .filter_map(|o| o.key())
                    .map(str::to_owned),
            );
        }
        Ok(keys)
    }
}
