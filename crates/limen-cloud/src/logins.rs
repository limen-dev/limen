//! Tokens to log in to a database, cache or broker as one role's identity
//! (ADR-0057). The token is the identity there, so it is only ever asked for
//! by name: there is no fallback to this process's own.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use limen_core::secret::Secret;

use crate::azure::Azure;
use crate::gcp::{Gcp, SCOPE};

/// How long an impersonated token lasts. It is checked when a connection
/// opens, so it needs no more.
const LIFETIME: Duration = Duration::from_mins(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who<'a> {
    /// A Google service account this process may impersonate.
    ServiceAccount(&'a str),
    /// The client id of an Azure managed identity this process may use.
    ManagedIdentity(&'a str),
}

#[derive(Debug, Clone)]
pub struct Login {
    pub token: Secret<String>,
    pub expires: Instant,
}

type Slot = Arc<tokio::sync::Mutex<Option<Login>>>;

#[derive(Debug, Default)]
pub struct Logins {
    endpoint: Option<String>,
    /// One slot per identity and audience: as many as policy names.
    slots: std::sync::Mutex<HashMap<(String, String), Slot>>,
}

impl Logins {
    /// `endpoint` replaces every provider address, for a local stand-in.
    #[must_use]
    pub fn new(endpoint: Option<String>) -> Self {
        Self {
            endpoint,
            ..Self::default()
        }
    }

    /// A token of `who` for `audience` (a Google scope or an Azure resource)
    /// with at least `left` to go. Callers that arrive together share one
    /// request.
    pub async fn get(&self, who: Who<'_>, audience: &str, left: Duration) -> Result<Login, String> {
        let name = match who {
            Who::ServiceAccount(n) | Who::ManagedIdentity(n) => n,
        };
        let slot = self
            .slots
            .lock()
            .map_err(|_| "the token cache is broken")?
            .entry((name.to_owned(), audience.to_owned()))
            .or_default()
            .clone();
        let mut slot = slot.lock().await;
        if let Some(login) = &*slot
            && login.expires > Instant::now() + left
        {
            return Ok(login.clone());
        }
        let asked = Instant::now();
        let endpoint = self.endpoint.as_deref();
        let token = match who {
            Who::ServiceAccount(sa) => {
                let gcp = Gcp::new(endpoint)?;
                let own = gcp.own_token(SCOPE).await?.secret;
                gcp.impersonate(&own, sa, audience, LIFETIME).await?
            }
            Who::ManagedIdentity(id) => {
                Azure::from_env(endpoint)?
                    .with_client_id(id)
                    .token(audience)
                    .await?
            }
        };
        let login = Login {
            token: token.secret,
            expires: asked + token.lifetime,
        };
        *slot = Some(login.clone());
        Ok(login)
    }
}
