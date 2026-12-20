//! Discovery on Google Cloud and Azure (ADR-0057): GKE and AKS clusters. The
//! calls are read-only lists, made with the worker's own identity or, on
//! Google Cloud, a service account it may impersonate.

use limen_core::secret::Secret;
use limen_policy::discovery::{DiscoveryAccount, DiscoveryMatch, Found, Provider, Source};

use super::sources::found;
use crate::cloud::azure::{Azure, Federated};
use crate::cloud::gcp::Gcp;

/// One project or subscription, and the token to read it with.
#[derive(Debug)]
pub struct Scope {
    client: Client,
    token: Secret<String>,
}

#[derive(Debug)]
enum Client {
    Gcp(Gcp),
    Azure(Azure),
}

/// Sign in for `account`. `endpoint` replaces the provider's addresses.
pub async fn open(
    provider: Provider,
    account: &DiscoveryAccount,
    endpoint: Option<&str>,
) -> Result<Scope, String> {
    match provider {
        Provider::Aws => Err("AWS accounts are scanned with SigV4".into()),
        Provider::Gcp => {
            let gcp = Gcp::new(endpoint)?;
            let own = gcp.own_token().await?;
            let token = match &account.service_account {
                Some(sa) => gcp.impersonate(&own, sa).await?,
                None => own,
            };
            Ok(Scope {
                client: Client::Gcp(gcp),
                token,
            })
        }
        Provider::Azure => {
            let client_id = std::env::var("AZURE_CLIENT_ID")
                .ok()
                .filter(|v| !v.is_empty());
            let azure = Azure::new(endpoint, Federated::from_env(), client_id)?;
            let token = azure.management_token().await?;
            Ok(Scope {
                client: Client::Azure(azure),
                token,
            })
        }
    }
}

impl Scope {
    /// Scan one matcher in one project or subscription and region.
    pub async fn scan(
        &self,
        m: &DiscoveryMatch,
        account: &str,
        region: &str,
    ) -> Result<Vec<Found>, String> {
        match (&self.client, m.source) {
            (Client::Gcp(gcp), Source::Gke) => Ok(gcp
                .clusters(&self.token, account, region)
                .await?
                .into_iter()
                .filter_map(|c| {
                    let id = format!("{}/{}", c.location, c.name);
                    let target = format!("{account}/{id}");
                    found(m, account, region, &id, target, &c.labels, &[])
                })
                .collect()),
            (Client::Azure(azure), Source::Aks) => Ok(azure
                .clusters(&self.token, account, region)
                .await?
                .into_iter()
                .filter_map(|c| {
                    let id = format!("{}/{}", c.resource_group, c.name);
                    let target = format!("{account}/{id}");
                    found(m, account, region, &id, target, &c.tags, &[])
                })
                .collect()),
            (_, source) => Err(format!(
                "{} is not a source of this provider",
                source.as_str()
            )),
        }
    }
}
