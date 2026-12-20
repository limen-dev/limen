//! Azure Blob Storage block blobs: create, read, list.

use std::sync::Arc;

use reqwest::StatusCode;

use crate::{GetError, Put, Tokens, Upload, xml};

const VERSION: &str = "2021-12-02";

#[derive(Debug, Clone)]
pub struct Blobs {
    api: reqwest::Client,
    base: String,
    account: String,
    container: String,
    tokens: Arc<Tokens>,
}

impl Blobs {
    /// `endpoint` replaces `https://<account>.blob.core.windows.net`.
    pub fn new(
        endpoint: Option<&str>,
        account: &str,
        container: &str,
        tokens: Tokens,
    ) -> Result<Self, String> {
        Ok(Self {
            api: crate::api_client()?,
            base: endpoint.map_or_else(
                || format!("https://{account}.blob.core.windows.net"),
                |e| e.trim_end_matches('/').to_owned(),
            ),
            account: account.to_owned(),
            container: container.to_owned(),
            tokens: Arc::new(tokens),
        })
    }

    #[must_use]
    pub fn account(&self) -> &str {
        &self.account
    }

    #[must_use]
    pub fn container(&self) -> &str {
        &self.container
    }

    fn url(&self, key: &str) -> Result<reqwest::Url, String> {
        let mut url = reqwest::Url::parse(&self.base).map_err(|e| e.to_string())?;
        url.path_segments_mut()
            .map_err(|()| "bad Blob Storage address")?
            .pop_if_empty()
            .push(&self.container)
            .extend(key.split('/').filter(|s| !s.is_empty()));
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
        let url = self.url(key)?;
        let token = self.tokens.get().await?;
        let (body, len, timeout) = body.open().await?;
        let resp = self
            .api
            .put(url)
            .timeout(timeout)
            .bearer_auth(token.expose())
            .header("x-ms-version", VERSION)
            .header("x-ms-blob-type", "BlockBlob")
            // Only if no blob has this name.
            .header("if-none-match", "*")
            .header("content-type", content_type)
            .header("content-length", len)
            .body(body)
            .send()
            .await
            .map_err(|e| format!("{what}: {}", e.without_url()))?;
        let status = resp.status();
        let code = resp
            .headers()
            .get("x-ms-error-code")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        match status {
            s if s.is_success() => Ok(Put::Created),
            StatusCode::PRECONDITION_FAILED => Ok(Put::Exists),
            // Other conflicts (a container being deleted, a lease) are failures.
            StatusCode::CONFLICT if code == "BlobAlreadyExists" => Ok(Put::Exists),
            s => Err(format!("{what}: {s} {code}")),
        }
    }

    pub async fn get(&self, key: &str, max: usize) -> Result<Vec<u8>, GetError> {
        crate::check_key(key).map_err(GetError::Failed)?;
        let url = self.url(key).map_err(GetError::Failed)?;
        let token = self.tokens.get().await.map_err(GetError::Failed)?;
        let req = self
            .api
            .get(url)
            .bearer_auth(token.expose())
            .header("x-ms-version", VERSION);
        crate::object(req, &format!("get {key}"), max).await
    }

    /// Every blob name under `prefix`.
    pub async fn list(&self, prefix: &str) -> Result<Vec<String>, String> {
        let what = format!("list {prefix}");
        let mut out = Vec::new();
        let mut marker = String::new();
        loop {
            let mut url = self.url("")?;
            {
                let mut q = url.query_pairs_mut();
                q.append_pair("restype", "container")
                    .append_pair("comp", "list")
                    .append_pair("maxresults", "1000")
                    .append_pair("prefix", prefix);
                if !marker.is_empty() {
                    q.append_pair("marker", &marker);
                }
            }
            let token = self.tokens.get().await?;
            let req = self
                .api
                .get(url)
                .bearer_auth(token.expose())
                .header("x-ms-version", VERSION);
            let body = crate::object(req, &what, crate::MAX_RESPONSE)
                .await
                .map_err(|e| e.to_string())?;
            let text = String::from_utf8(body).map_err(|e| format!("{what}: {e}"))?;
            // The service starts its XML with a byte order mark.
            let root = xml::parse(text.trim_start_matches('\u{feff}'))
                .map_err(|e| format!("{what}: {e}"))?;
            if root.name != "EnumerationResults" {
                return Err(format!("{what}: not a blob listing"));
            }
            out.extend(
                root.child("Blobs")
                    .into_iter()
                    .flat_map(|b| b.all("Blob"))
                    .filter_map(|b| b.text_of("Name").map(str::to_owned)),
            );
            match root.text_of("NextMarker").unwrap_or_default() {
                "" => return Ok(out),
                next if next == marker => {
                    return Err(format!("{what}: the listing repeats itself"));
                }
                next => next.clone_into(&mut marker),
            }
        }
    }
}
