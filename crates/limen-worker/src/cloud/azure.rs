//! Azure: the worker's token (AKS workload identity when the pod has a
//! federated token file, else the instance metadata service), and AKS cluster
//! listing. Public cloud only (ADR-0057).

use std::collections::BTreeMap;
use std::path::PathBuf;

use limen_core::secret::Secret;
use serde_json::Value;

use crate::db::sigv4::uri_encode;

/// The Azure Resource Manager API, which discovery reads.
const MANAGEMENT: &str = "https://management.azure.com";
const AKS_API_VERSION: &str = "2024-09-01";

/// What the AKS workload identity webhook puts in a pod.
#[derive(Debug, Clone)]
pub struct Federated {
    pub token_file: PathBuf,
    pub client_id: String,
    pub tenant_id: String,
}

impl Federated {
    /// From `AZURE_FEDERATED_TOKEN_FILE`, `AZURE_CLIENT_ID` and
    /// `AZURE_TENANT_ID`; `None` unless all three are set.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        Some(Self {
            token_file: var("AZURE_FEDERATED_TOKEN_FILE")?.into(),
            client_id: var("AZURE_CLIENT_ID")?,
            tenant_id: var("AZURE_TENANT_ID")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Azure {
    direct: reqwest::Client,
    api: reqwest::Client,
    metadata: String,
    login: String,
    management: String,
    federated: Option<Federated>,
    /// The user-assigned identity to ask the metadata service for.
    client_id: Option<String>,
}

impl Azure {
    /// `endpoint` replaces every Azure address, for a local stand-in.
    pub fn new(
        endpoint: Option<&str>,
        federated: Option<Federated>,
        client_id: Option<String>,
    ) -> Result<Self, String> {
        let at = |default: &str| endpoint.unwrap_or(default).trim_end_matches('/').to_owned();
        Ok(Self {
            direct: super::direct_client()?,
            api: super::api_client()?,
            metadata: at("http://169.254.169.254"),
            login: at("https://login.microsoftonline.com"),
            management: at(MANAGEMENT),
            federated,
            client_id,
        })
    }

    /// A token for the Resource Manager API.
    pub async fn management_token(&self) -> Result<Secret<String>, String> {
        match &self.federated {
            Some(f) => self.federated_token(f).await,
            None => self.metadata_token().await,
        }
    }

    async fn federated_token(&self, f: &Federated) -> Result<Secret<String>, String> {
        const WHAT: &str = "Entra token exchange";
        // Read every time: the kubelet rotates it.
        let assertion = tokio::fs::read_to_string(&f.token_file)
            .await
            .map(Secret::new)
            .map_err(|e| format!("reading {}: {e}", f.token_file.display()))?;
        let url = parse(&format!(
            "{}/{}/oauth2/v2.0/token",
            self.login,
            uri_encode(&f.tenant_id, true)
        ))?;
        let body = form(&[
            ("grant_type", "client_credentials"),
            ("client_id", &f.client_id),
            ("scope", &format!("{MANAGEMENT}/.default")),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", assertion.expose().trim()),
        ]);
        let req = self
            .api
            .post(url)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body);
        super::token_in(&super::token_json(req, WHAT).await?, "access_token", WHAT)
    }

    async fn metadata_token(&self) -> Result<Secret<String>, String> {
        const WHAT: &str = "Azure metadata service";
        let mut url = parse(&format!("{}/metadata/identity/oauth2/token", self.metadata))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("api-version", "2018-02-01")
                .append_pair("resource", &format!("{MANAGEMENT}/"));
            if let Some(id) = &self.client_id {
                q.append_pair("client_id", id);
            }
        }
        let req = self.direct.get(url).header("Metadata", "true");
        super::token_in(&super::token_json(req, WHAT).await?, "access_token", WHAT)
    }

    /// Every AKS cluster of `subscription` in `region`.
    pub async fn clusters(
        &self,
        token: &Secret<String>,
        subscription: &str,
        region: &str,
    ) -> Result<Vec<Cluster>, String> {
        const WHAT: &str = "AKS managedClusters";
        let mut url = parse(&format!(
            "{}/subscriptions/{subscription}/providers/Microsoft.ContainerService/managedClusters?api-version={AKS_API_VERSION}",
            self.management
        ))?;
        let mut out = Vec::new();
        for _ in 0..super::MAX_PAGES {
            let v = super::get(&self.api, url.clone(), token, WHAT).await?;
            out.extend(parse_clusters(&v, region));
            let Some(next) = v["nextLink"].as_str().filter(|n| !n.is_empty()) else {
                return Ok(out);
            };
            url = next_page(&url, next)?;
        }
        Err(format!(
            "{WHAT}: more than {} pages; this scope was not scanned completely",
            super::MAX_PAGES
        ))
    }
}

/// The next page, only on the same origin: the request carries the token.
fn next_page(current: &reqwest::Url, next: &str) -> Result<reqwest::Url, String> {
    let next = parse(next)?;
    if next.origin() != current.origin() {
        return Err("the next page is on another host".into());
    }
    Ok(next)
}

fn parse(url: &str) -> Result<reqwest::Url, String> {
    reqwest::Url::parse(url).map_err(|e| e.to_string())
}

fn form(fields: &[(&str, &str)]) -> String {
    fields
        .iter()
        .map(|(k, v)| format!("{}={}", uri_encode(k, false), uri_encode(v, false)))
        .collect::<Vec<_>>()
        .join("&")
}

/// An AKS cluster that accepts connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cluster {
    pub name: String,
    /// Names are unique only within it.
    pub resource_group: String,
    pub tags: BTreeMap<String, String>,
}

/// The clusters of `region` in one `managedClusters` page.
#[must_use]
pub fn parse_clusters(v: &Value, region: &str) -> Vec<Cluster> {
    v["value"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let p = &c["properties"];
            // An upgrade in progress still serves. Stopped, or not there yet
            // or any more, does not.
            let serves = p["powerState"]["code"].as_str() != Some("Stopped")
                && !matches!(
                    p["provisioningState"].as_str(),
                    Some("Creating" | "Deleting")
                );
            let here = c["location"]
                .as_str()
                .is_some_and(|l| l.eq_ignore_ascii_case(region));
            if !serves || !here {
                return None;
            }
            Some(Cluster {
                name: c["name"].as_str()?.to_owned(),
                resource_group: resource_group(c["id"].as_str()?)?,
                tags: super::string_map(&c["tags"]),
            })
        })
        .collect()
}

/// `/subscriptions/<id>/resourceGroups/<group>/...`. Azure varies the case
/// between answers, and the group is part of the resource's identity, so it
/// is lower-cased.
fn resource_group(id: &str) -> Option<String> {
    let mut parts = id.split('/');
    parts.find(|p| p.eq_ignore_ascii_case("resourceGroups"))?;
    parts
        .next()
        .filter(|g| !g.is_empty())
        .map(str::to_lowercase)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cluster(name: &str, location: &str, state: &str, power: &str) -> Value {
        json!({
            "id": format!("/subscriptions/s/resourcegroups/RG-Prod/providers/Microsoft.ContainerService/managedClusters/{name}"),
            "name": name,
            "location": location,
            "tags": { "env": "prod" },
            "properties": { "provisioningState": state, "powerState": { "code": power } },
        })
    }

    #[test]
    fn keeps_serving_clusters_of_the_region() {
        let v = json!({ "value": [
            cluster("up", "westeurope", "Succeeded", "Running"),
            cluster("upgrading", "westeurope", "Upgrading", "Running"),
            cluster("stopped", "westeurope", "Succeeded", "Stopped"),
            cluster("going", "westeurope", "Deleting", "Running"),
            cluster("elsewhere", "northeurope", "Succeeded", "Running"),
        ]});
        let got = parse_clusters(&v, "westeurope");
        let names: Vec<&str> = got.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["up", "upgrading"]);
        assert_eq!(got[0].resource_group, "rg-prod");
        assert_eq!(got[0].tags["env"], "prod");
    }

    #[test]
    fn the_token_never_follows_a_page_to_another_host() {
        let here = parse("https://management.azure.com/a").expect("url");
        assert!(next_page(&here, "https://management.azure.com/b?x=1").is_ok());
        for bad in [
            "https://evil.example/b",
            "http://management.azure.com/b",
            "https://management.azure.com:8443/b",
        ] {
            assert!(next_page(&here, bad).is_err(), "{bad}");
        }
    }
}
