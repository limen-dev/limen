//! Cloud Storage objects through its JSON API: create, read, list.

use std::sync::Arc;

use reqwest::StatusCode;

use crate::{GetError, Put, Tokens, Upload};

#[derive(Debug, Clone)]
pub struct Gcs {
    api: reqwest::Client,
    base: String,
    bucket: String,
    tokens: Arc<Tokens>,
}

impl Gcs {
    /// `endpoint` replaces `https://storage.googleapis.com`.
    pub fn new(endpoint: Option<&str>, bucket: &str, tokens: Tokens) -> Result<Self, String> {
        Ok(Self {
            api: crate::api_client()?,
            base: endpoint
                .unwrap_or("https://storage.googleapis.com")
                .trim_end_matches('/')
                .to_owned(),
            bucket: bucket.to_owned(),
            tokens: Arc::new(tokens),
        })
    }

    #[must_use]
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// `<base>/<prefix>/b/<bucket>/o[/<key>]`, the key as one escaped segment.
    fn url(&self, prefix: &str, key: Option<&str>) -> Result<reqwest::Url, String> {
        let mut url =
            reqwest::Url::parse(&format!("{}/{prefix}", self.base)).map_err(|e| e.to_string())?;
        url.path_segments_mut()
            .map_err(|()| "bad Cloud Storage address")?
            .extend(["b", self.bucket.as_str(), "o"])
            .extend(key);
        Ok(url)
    }

    pub async fn put(
        &self,
        key: &str,
        body: Upload<'_>,
        content_type: &str,
    ) -> Result<Put, String> {
        let what = format!("put {key}");
        crate::check_key(key)?;
        let mut url = self.url("upload/storage/v1", None)?;
        url.query_pairs_mut()
            .append_pair("uploadType", "media")
            .append_pair("name", key)
            .append_pair("fields", "name")
            // Only if no object has this name.
            .append_pair("ifGenerationMatch", "0");
        let token = self.tokens.get().await?;
        let (body, len, timeout) = body.open().await?;
        let resp = self
            .api
            .post(url)
            .timeout(timeout)
            .bearer_auth(token.expose())
            .header("content-type", content_type)
            .header("content-length", len)
            .body(body)
            .send()
            .await
            .map_err(|e| format!("{what}: {}", e.without_url()))?;
        match resp.status() {
            s if s.is_success() => Ok(Put::Created),
            StatusCode::PRECONDITION_FAILED => Ok(Put::Exists),
            s => {
                let body = crate::read(resp, &what, 64 * 1024)
                    .await
                    .unwrap_or_default();
                let detail = serde_json::from_slice(&body)
                    .map(|v| crate::error_detail(&v))
                    .unwrap_or_default();
                Err(format!("{what}: {s}{detail}"))
            }
        }
    }

    pub async fn get(&self, key: &str, max: usize) -> Result<Vec<u8>, GetError> {
        crate::check_key(key).map_err(GetError::Failed)?;
        let mut url = self
            .url("storage/v1", Some(key))
            .map_err(GetError::Failed)?;
        url.query_pairs_mut().append_pair("alt", "media");
        let token = self.tokens.get().await.map_err(GetError::Failed)?;
        let req = self.api.get(url).bearer_auth(token.expose());
        crate::object(req, &format!("get {key}"), max).await
    }

    /// Every object name under `prefix`.
    pub async fn list(&self, prefix: &str) -> Result<Vec<String>, String> {
        let what = format!("list {prefix}");
        let mut out = Vec::new();
        let mut page = String::new();
        loop {
            let mut url = self.url("storage/v1", None)?;
            {
                let mut q = url.query_pairs_mut();
                q.append_pair("prefix", prefix)
                    .append_pair("fields", "items(name),nextPageToken");
                if !page.is_empty() {
                    q.append_pair("pageToken", &page);
                }
            }
            let token = self.tokens.get().await?;
            let v = crate::get(&self.api, url, &token, &what).await?;
            out.extend(
                v["items"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|o| o["name"].as_str().map(str::to_owned)),
            );
            match v["nextPageToken"].as_str().unwrap_or_default() {
                "" => return Ok(out),
                next if next == page => return Err(format!("{what}: the listing repeats itself")),
                next => next.clone_into(&mut page),
            }
        }
    }
}
