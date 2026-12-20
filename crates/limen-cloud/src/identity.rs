//! Which identity signs a call, and its token, kept until shortly before it
//! expires.

use std::time::{Duration, Instant};

use limen_core::secret::Secret;
use serde_json::Value;

use crate::azure::Azure;
use crate::gcp::{Gcp, SCOPE};

/// A token is replaced this long before it expires.
const MARGIN: Duration = Duration::from_mins(2);

#[derive(Debug, Clone)]
pub struct Token {
    pub secret: Secret<String>,
    /// How long it lasts from when it was given.
    pub lifetime: Duration,
}

impl Token {
    /// From an OAuth answer. Azure's metadata service writes `expires_in` as
    /// a string. An answer without one gives a token that is used once.
    pub(crate) fn from_oauth(v: &Value, what: &str) -> Result<Self, String> {
        let expires = &v["expires_in"];
        let secs = expires
            .as_u64()
            .or_else(|| expires.as_str().and_then(|s| s.parse().ok()))
            .unwrap_or(0);
        Ok(Self {
            secret: crate::token_in(v, "access_token", what)?,
            lifetime: Duration::from_secs(secs),
        })
    }
}

#[derive(Debug)]
pub enum Identity {
    /// A token someone else got, such as a verifier's.
    Given(Secret<String>),
    /// This process's own Google identity, or a service account it may
    /// impersonate.
    Gcp {
        client: Gcp,
        scope: &'static str,
        service_account: Option<String>,
    },
    /// This process's own Azure identity.
    Azure {
        client: Azure,
        resource: &'static str,
    },
}

impl Identity {
    /// Get a new token, good for about `lifetime` where the provider lets the
    /// caller choose (an impersonated Google account).
    pub async fn fetch(&self, lifetime: Duration) -> Result<Token, String> {
        match self {
            Identity::Given(secret) => Ok(Token {
                secret: secret.clone(),
                lifetime: Duration::MAX,
            }),
            Identity::Gcp {
                client,
                scope,
                service_account: None,
            } => client.own_token(scope).await,
            Identity::Gcp {
                client,
                scope,
                service_account: Some(sa),
            } => {
                let own = client.own_token(SCOPE).await?;
                client.impersonate(&own.secret, sa, scope, lifetime).await
            }
            Identity::Azure { client, resource } => client.token(resource).await,
        }
    }
}

/// An identity with its current token.
#[derive(Debug)]
pub struct Tokens {
    identity: Identity,
    cached: tokio::sync::Mutex<Option<(Secret<String>, Instant)>>,
}

impl Tokens {
    #[must_use]
    pub fn new(identity: Identity) -> Self {
        Self {
            identity,
            cached: tokio::sync::Mutex::new(None),
        }
    }

    /// The current token, or a new one if it is about to expire. Callers that
    /// arrive together share one request.
    pub async fn get(&self) -> Result<Secret<String>, String> {
        if let Identity::Given(secret) = &self.identity {
            return Ok(secret.clone());
        }
        let mut cached = self.cached.lock().await;
        if let Some((secret, until)) = &*cached
            && Instant::now() < *until
        {
            return Ok(secret.clone());
        }
        let asked = Instant::now();
        let token = self.identity.fetch(Duration::from_hours(1)).await?;
        *cached = Some((
            token.secret.clone(),
            asked + token.lifetime.saturating_sub(MARGIN),
        ));
        Ok(token.secret)
    }
}
