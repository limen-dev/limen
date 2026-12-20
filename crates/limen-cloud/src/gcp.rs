//! Google Cloud: the worker's token from the metadata server (Compute Engine,
//! and GKE with Workload Identity Federation, which answers at the same
//! address), impersonation of a service account, and GKE cluster listing.

use std::time::Duration;

use limen_core::secret::Secret;
use serde_json::{Value, json};

use crate::Token;

/// What discovery asks for, and what impersonation needs. GKE's list call
/// accepts no narrower scope; the service account's IAM role is what makes it
/// read-only.
pub const SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
/// Reading and writing objects.
pub const STORAGE: &str = "https://www.googleapis.com/auth/devstorage.read_write";
/// Reading objects.
pub const STORAGE_READ: &str = "https://www.googleapis.com/auth/devstorage.read_only";
/// The scope for signing with Cloud KMS keys.
pub const KMS: &str = "https://www.googleapis.com/auth/cloudkms";

#[derive(Debug, Clone)]
pub struct Gcp {
    direct: reqwest::Client,
    api: reqwest::Client,
    metadata: String,
    iam: String,
    container: String,
}

impl Gcp {
    /// `endpoint` replaces every Google address, for a local stand-in.
    pub fn new(endpoint: Option<&str>) -> Result<Self, String> {
        let at = |default: &str| endpoint.unwrap_or(default).trim_end_matches('/').to_owned();
        Ok(Self {
            direct: super::direct_client()?,
            api: super::api_client()?,
            metadata: at("http://metadata.google.internal"),
            iam: at("https://iamcredentials.googleapis.com"),
            container: at("https://container.googleapis.com"),
        })
    }

    /// The token of the identity this process runs as.
    pub async fn own_token(&self, scope: &str) -> Result<Token, String> {
        const WHAT: &str = "Google metadata server";
        let mut url = parse(&format!(
            "{}/computeMetadata/v1/instance/service-accounts/default/token",
            self.metadata
        ))?;
        url.query_pairs_mut().append_pair("scopes", scope);
        let req = self.direct.get(url).header("Metadata-Flavor", "Google");
        Token::from_oauth(&super::token_json(req, WHAT).await?, WHAT)
    }

    /// A token for `service_account`, which must let this process's own
    /// identity impersonate it (`roles/iam.serviceAccountTokenCreator`).
    pub async fn impersonate(
        &self,
        own: &Secret<String>,
        service_account: &str,
        scope: &str,
        lifetime: Duration,
    ) -> Result<Token, String> {
        const WHAT: &str = "iamcredentials generateAccessToken";
        let url = parse(&format!(
            "{}/v1/projects/-/serviceAccounts/{service_account}:generateAccessToken",
            self.iam
        ))?;
        let body =
            json!({ "scope": [scope], "lifetime": format!("{}s", lifetime.as_secs()) }).to_string();
        let req = self
            .api
            .post(url)
            .bearer_auth(own.expose())
            .header("content-type", "application/json")
            .body(body);
        let v = super::token_json(req, WHAT).await?;
        Ok(Token {
            secret: super::token_in(&v, "accessToken", WHAT)?,
            lifetime,
        })
    }

    /// Every GKE cluster of `project`, regional and zonal, in `region` if one
    /// is given.
    pub async fn clusters(
        &self,
        token: &Secret<String>,
        project: &str,
        region: Option<&str>,
    ) -> Result<Vec<Cluster>, String> {
        let url = parse(&format!(
            "{}/v1/projects/{project}/locations/-/clusters",
            self.container
        ))?;
        let v = super::get(&self.api, url, token, "container clusters.list").await?;
        parse_clusters(&v, region)
    }
}

fn parse(url: &str) -> Result<reqwest::Url, String> {
    reqwest::Url::parse(url).map_err(|e| e.to_string())
}

/// A GKE cluster that accepts connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cluster {
    pub name: String,
    /// The region, or the zone of a zonal cluster. Names are unique only
    /// within it.
    pub location: String,
    pub region: String,
    pub labels: std::collections::BTreeMap<String, String>,
}

/// The region of a location: `europe-west1` for `europe-west1-b` too.
fn region_of(location: &str) -> &str {
    match location.rsplit_once('-') {
        Some((region, _)) if region.contains('-') => region,
        _ => location,
    }
}

/// `location` is `region` or one of its zones (`europe-west1-b`).
fn in_region(location: &str, region: &str) -> bool {
    location == region
        || location
            .strip_prefix(region)
            .and_then(|rest| rest.strip_prefix('-'))
            .is_some_and(|zone| !zone.is_empty() && !zone.contains('-'))
}

/// The clusters of `region` (or of all) in a `clusters.list` answer. An answer
/// that says it is missing a zone there is an error: what it leaves out would
/// otherwise be taken as gone.
pub fn parse_clusters(v: &Value, region: Option<&str>) -> Result<Vec<Cluster>, String> {
    let wanted = |location: &str| region.is_none_or(|r| in_region(location, r));
    let missing = v["missingZones"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(wanted);
    if missing {
        return Err("the cluster list is missing a zone".into());
    }
    Ok(v["clusters"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let location = c["location"].as_str()?;
            // A cluster being reconciled or degraded still serves; dropping
            // it would turn it stale during every upgrade.
            let serves = matches!(
                c["status"].as_str(),
                Some("RUNNING" | "RECONCILING" | "DEGRADED")
            );
            (serves && wanted(location)).then(|| {
                Some(Cluster {
                    name: c["name"].as_str()?.to_owned(),
                    location: location.to_owned(),
                    region: region_of(location).to_owned(),
                    labels: super::string_map(&c["resourceLabels"]),
                })
            })?
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_serving_clusters_of_the_region_and_its_zones() {
        let cluster = |name: &str, location: &str, status: &str| json!({ "name": name, "location": location, "status": status, "resourceLabels": { "env": "prod" } });
        let v = json!({ "clusters": [
            cluster("regional", "europe-west1", "RUNNING"),
            cluster("zonal", "europe-west1-b", "RECONCILING"),
            cluster("other-region", "europe-west10", "RUNNING"),
            cluster("other-zone", "europe-west10-a", "RUNNING"),
            cluster("stopping", "europe-west1", "STOPPING"),
        ]});
        let got = parse_clusters(&v, Some("europe-west1")).expect("clusters");
        let names: Vec<&str> = got.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["regional", "zonal"]);
        assert_eq!(got[0].labels["env"], "prod");
    }

    #[test]
    fn a_missing_zone_of_the_region_is_an_error() {
        let v = json!({ "clusters": [], "missingZones": ["europe-west1-c"] });
        assert!(parse_clusters(&v, Some("europe-west1")).is_err());
        assert_eq!(parse_clusters(&v, Some("us-central1")), Ok(vec![]));
    }
}
