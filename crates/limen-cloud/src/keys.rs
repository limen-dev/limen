//! Signing with a P-256 key that stays in Google Cloud KMS or Azure Key
//! Vault. The caller checks the signatures: what these services answer is
//! read from their documentation, not yet from the services themselves.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use limen_core::secret::Secret;
use serde_json::{Value, json};

use crate::azure::{self, Azure};
use crate::gcp::{self, Gcp};
use crate::{Identity, Tokens};

const VAULT_API: &str = "api-version=7.4";
const MAX_ANSWER: usize = 64 * 1024;

/// A key's public half, as its service gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// A PEM `SubjectPublicKeyInfo`.
    Pem(String),
    /// The uncompressed point (`04 || x || y`).
    Point(Vec<u8>),
}

#[derive(Debug, Clone)]
enum Service {
    Gcp,
    Azure,
}

/// One version of one key.
#[derive(Debug, Clone)]
pub struct Key {
    api: reqwest::Client,
    service: Service,
    url: String,
    tokens: Arc<Tokens>,
}

/// `projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/N`
fn valid_gcp_name(name: &str) -> bool {
    let parts: Vec<&str> = name.split('/').collect();
    parts.len() == 10
        && parts.iter().step_by(2).eq([
            "projects",
            "locations",
            "keyRings",
            "cryptoKeys",
            "cryptoKeyVersions",
        ]
        .iter())
        && parts.iter().all(|p| safe(p))
        && parts[9].bytes().all(|b| b.is_ascii_digit())
}

/// `https://<vault>.vault.azure.net/keys/<name>/<version>`
fn valid_azure_url(url: &str) -> bool {
    let Some((vault, rest)) = url
        .strip_prefix("https://")
        .and_then(|u| u.split_once(".vault.azure.net/keys/"))
    else {
        return false;
    };
    safe(vault)
        && rest
            .split_once('/')
            .is_some_and(|(name, version)| safe(name) && safe(version))
}

fn safe(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl Key {
    /// A Cloud KMS key version, by its full resource name.
    pub fn gcp(name: &str, endpoint: Option<&str>) -> Result<Self, String> {
        if !valid_gcp_name(name) {
            return Err(format!(
                "{name:?} must name a key version: projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>/cryptoKeyVersions/<number>"
            ));
        }
        let base = endpoint
            .unwrap_or("https://cloudkms.googleapis.com")
            .trim_end_matches('/');
        Ok(Self {
            api: crate::api_client()?,
            service: Service::Gcp,
            url: format!("{base}/v1/{name}"),
            tokens: Arc::new(Tokens::new(Identity::Gcp {
                client: Gcp::new(endpoint)?,
                scope: gcp::KMS,
                service_account: None,
            })),
        })
    }

    /// A Key Vault key version, by its identifier URL.
    pub fn azure(url: &str, endpoint: Option<&str>) -> Result<Self, String> {
        if !valid_azure_url(url) {
            return Err(format!(
                "{url:?} must name a key version: https://<vault>.vault.azure.net/keys/<name>/<version>"
            ));
        }
        let url = match endpoint {
            Some(e) => {
                let path = url.split_once(".vault.azure.net").map_or("", |(_, p)| p);
                format!("{}{path}", e.trim_end_matches('/'))
            }
            None => url.to_owned(),
        };
        Ok(Self {
            api: crate::api_client()?,
            service: Service::Azure,
            url,
            tokens: Arc::new(Tokens::new(Identity::Azure {
                client: Azure::from_env(endpoint)?,
                resource: azure::VAULT,
            })),
        })
    }

    async fn token(&self) -> Result<Secret<String>, String> {
        self.tokens.get().await
    }

    async fn post(&self, url: String, body: &Value, what: &str) -> Result<Value, String> {
        let req = self
            .api
            .post(url)
            .bearer_auth(self.token().await?.expose())
            .json(body);
        crate::json(req, what, MAX_ANSWER).await
    }

    async fn fetch(&self, url: String, what: &str) -> Result<Value, String> {
        let req = self.api.get(url).bearer_auth(self.token().await?.expose());
        crate::json(req, what, MAX_ANSWER).await
    }

    /// The public half. Fails unless the key is a P-256 signing key.
    pub async fn public_key(&self) -> Result<PublicKey, String> {
        match self.service {
            Service::Gcp => {
                const WHAT: &str = "Cloud KMS getPublicKey";
                let v = self.fetch(format!("{}/publicKey", self.url), WHAT).await?;
                let algorithm = v["algorithm"].as_str().unwrap_or_default();
                if algorithm != "EC_SIGN_P256_SHA256" {
                    return Err(format!(
                        "the key must be EC_SIGN_P256_SHA256, not {algorithm:?}"
                    ));
                }
                v["pem"]
                    .as_str()
                    .map(|p| PublicKey::Pem(p.to_owned()))
                    .ok_or_else(|| format!("{WHAT}: no key in the answer"))
            }
            Service::Azure => {
                const WHAT: &str = "Key Vault get key";
                let v = self
                    .fetch(format!("{}?{VAULT_API}", self.url), WHAT)
                    .await?;
                let key = &v["key"];
                if !matches!(key["kty"].as_str(), Some("EC" | "EC-HSM"))
                    || key["crv"].as_str() != Some("P-256")
                {
                    return Err("the key must be an EC key on P-256".into());
                }
                let mut point = vec![4];
                for c in ["x", "y"] {
                    let bytes = key[c]
                        .as_str()
                        .and_then(|s| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok())
                        .filter(|b| b.len() == 32)
                        .ok_or_else(|| format!("{WHAT}: no usable {c} in the answer"))?;
                    point.extend(bytes);
                }
                Ok(PublicKey::Point(point))
            }
        }
    }

    /// Sign a SHA-256 digest. The signature is as the service encodes it: DER,
    /// or `r || s` (64 bytes).
    pub async fn sign(&self, digest: &[u8; 32]) -> Result<Vec<u8>, String> {
        match self.service {
            Service::Gcp => {
                const WHAT: &str = "Cloud KMS asymmetricSign";
                let body = json!({ "digest": { "sha256": STANDARD.encode(digest) } });
                let v = self
                    .post(format!("{}:asymmetricSign", self.url), &body, WHAT)
                    .await?;
                v["signature"]
                    .as_str()
                    .and_then(|s| STANDARD.decode(s).ok())
                    .ok_or_else(|| format!("{WHAT}: no signature in the answer"))
            }
            Service::Azure => {
                const WHAT: &str = "Key Vault sign";
                let body = json!({ "alg": "ES256", "value": URL_SAFE_NO_PAD.encode(digest) });
                let v = self
                    .post(format!("{}/sign?{VAULT_API}", self.url), &body, WHAT)
                    .await?;
                v["value"]
                    .as_str()
                    .and_then(|s| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok())
                    .ok_or_else(|| format!("{WHAT}: no signature in the answer"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_full_key_version_is_accepted() {
        let gcp = "projects/acme-prod/locations/europe-west1/keyRings/limen/cryptoKeys/user-ca/cryptoKeyVersions/1";
        assert!(valid_gcp_name(gcp));
        for bad in [
            gcp.trim_end_matches("/cryptoKeyVersions/1"),
            &gcp.replace("limen", ".."),
            &gcp.replace("/1", "/latest"),
            &format!("{gcp}/x"),
        ] {
            assert!(!valid_gcp_name(bad), "{bad}");
        }
        let azure = "https://acme.vault.azure.net/keys/user-ca/0123456789abcdef";
        assert!(valid_azure_url(azure));
        for bad in [
            "https://acme.vault.azure.net/keys/user-ca",
            "http://acme.vault.azure.net/keys/user-ca/1",
            "https://evil.example/x.vault.azure.net/keys/a/1",
            "https://acme.vault.azure.net/keys/user-ca/1/sign",
        ] {
            assert!(!valid_azure_url(bad), "{bad}");
        }
    }
}
