//! Azure: the worker's token (AKS workload identity when the pod has a
//! federated token file, else the instance metadata service), and AKS cluster
//! listing. Public cloud only (ADR-0057).

use std::collections::BTreeMap;
use std::path::PathBuf;

use limen_core::secret::Secret;
use serde_json::Value;

use crate::Token;

/// The Azure Resource Manager API, which discovery reads.
pub const MANAGEMENT: &str = "https://management.azure.com";
/// Blob Storage data access.
pub const STORAGE: &str = "https://storage.azure.com";
/// The resource for signing with Key Vault keys.
pub const VAULT: &str = "https://vault.azure.net";
/// Logging in to a PostgreSQL or MySQL flexible server.
pub const DATABASE: &str = "https://ossrdbms-aad.database.windows.net";
/// Logging in to a Redis.
pub const REDIS: &str = "https://redis.azure.com";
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

    /// The identity this process runs as: AKS workload identity if the pod has
    /// it, else the machine's managed identity (`AZURE_CLIENT_ID` picks a
    /// user-assigned one).
    pub fn from_env(endpoint: Option<&str>) -> Result<Self, String> {
        let client_id = std::env::var("AZURE_CLIENT_ID")
            .ok()
            .filter(|v| !v.is_empty());
        Self::new(endpoint, Federated::from_env(), client_id)
    }

    /// The same, as another managed identity this process may also use.
    #[must_use]
    pub fn with_client_id(mut self, client_id: &str) -> Self {
        if let Some(f) = &mut self.federated {
            client_id.clone_into(&mut f.client_id);
        }
        self.client_id = Some(client_id.to_owned());
        self
    }

    /// A token for `resource` ([`MANAGEMENT`], [`STORAGE`]).
    pub async fn token(&self, resource: &str) -> Result<Token, String> {
        match &self.federated {
            Some(f) => self.federated_token(f, resource).await,
            None => self.metadata_token(resource).await,
        }
    }

    async fn federated_token(&self, f: &Federated, resource: &str) -> Result<Token, String> {
        const WHAT: &str = "Entra token exchange";
        // Read every time: the kubelet rotates it.
        let assertion = tokio::fs::read_to_string(&f.token_file)
            .await
            .map(Secret::new)
            .map_err(|e| format!("reading {}: {e}", f.token_file.display()))?;
        let mut url = parse(&self.login)?;
        url.path_segments_mut()
            .map_err(|()| "bad Entra address")?
            .extend([f.tenant_id.as_str(), "oauth2", "v2.0", "token"]);
        let scope = format!("{resource}/.default");
        let req = self.api.post(url).form(&[
            ("grant_type", "client_credentials"),
            ("client_id", f.client_id.as_str()),
            ("scope", scope.as_str()),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", assertion.expose().trim()),
        ]);
        Token::from_oauth(&super::token_json(req, WHAT).await?, WHAT)
    }

    async fn metadata_token(&self, resource: &str) -> Result<Token, String> {
        const WHAT: &str = "Azure metadata service";
        let mut url = parse(&format!("{}/metadata/identity/oauth2/token", self.metadata))?;
        // As each service documents its own name.
        let slash = match resource {
            MANAGEMENT | STORAGE | VAULT => "/",
            _ => "",
        };
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("api-version", "2018-02-01")
                .append_pair("resource", &format!("{resource}{slash}"));
            if let Some(id) = &self.client_id {
                q.append_pair("client_id", id);
            }
        }
        let req = self.direct.get(url).header("Metadata", "true");
        Token::from_oauth(&super::token_json(req, WHAT).await?, WHAT)
    }

    /// Every AKS cluster of `subscription` in `region`.
    pub async fn clusters(
        &self,
        token: &Secret<String>,
        subscription: &str,
        region: Option<&str>,
    ) -> Result<Vec<Cluster>, String> {
        let items = self
            .list(
                token,
                subscription,
                "Microsoft.ContainerService/managedClusters",
                AKS_API_VERSION,
            )
            .await?;
        Ok(parse_clusters(&items, region))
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

/// An AKS cluster that accepts connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cluster {
    pub name: String,
    pub region: String,
    /// Names are unique only within it.
    pub resource_group: String,
    pub tags: BTreeMap<String, String>,
}

/// The clusters of `region`, or of all.
#[must_use]
pub fn parse_clusters(items: &[Value], region: Option<&str>) -> Vec<Cluster> {
    items
        .iter()
        .filter_map(|c| {
            let p = &c["properties"];
            // An upgrade in progress still serves. Stopped, or not there yet
            // or any more, does not.
            let serves = p["powerState"]["code"].as_str() != Some("Stopped")
                && !matches!(
                    p["provisioningState"].as_str(),
                    Some("Creating" | "Deleting")
                );
            let location = location(c)?;
            if !serves || region.is_some_and(|r| r != location) {
                return None;
            }
            Some(Cluster {
                name: c["name"].as_str()?.to_owned(),
                region: location,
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

/// A PostgreSQL or MySQL flexible server that accepts connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Database {
    /// `<engine>/<resource group>/<name>`.
    pub id: String,
    pub region: String,
    /// `postgres` or `mysql`.
    pub engine: &'static str,
    /// `host:port`.
    pub endpoint: String,
    /// Whether Entra sign-in is on. MySQL's answer doesn't say.
    pub iam: Option<bool>,
    pub tags: BTreeMap<String, String>,
}

impl Azure {
    /// Every item of a subscription-wide list.
    async fn list(
        &self,
        token: &Secret<String>,
        subscription: &str,
        kind: &str,
        version: &str,
    ) -> Result<Vec<Value>, String> {
        let mut url = parse(&format!(
            "{}/subscriptions/{subscription}/providers/{kind}?api-version={version}",
            self.management
        ))?;
        let mut out = Vec::new();
        for _ in 0..super::MAX_PAGES {
            let mut v = super::get(&self.api, url.clone(), token, kind).await?;
            if let Some(items) = v["value"].as_array_mut() {
                out.append(items);
            }
            let Some(next) = v["nextLink"].as_str().filter(|n| !n.is_empty()) else {
                return Ok(out);
            };
            url = next_page(&url, next)?;
        }
        Err(format!(
            "{kind}: more than {} pages; this scope was not scanned completely",
            super::MAX_PAGES
        ))
    }

    /// PostgreSQL and MySQL flexible servers.
    pub async fn databases(
        &self,
        token: &Secret<String>,
        subscription: &str,
        region: Option<&str>,
    ) -> Result<Vec<Database>, String> {
        let mut out = Vec::new();
        for (engine, kind, version, port) in [
            (
                "postgres",
                "Microsoft.DBforPostgreSQL/flexibleServers",
                "2025-08-01",
                5432,
            ),
            (
                "mysql",
                "Microsoft.DBforMySQL/flexibleServers",
                "2024-12-30",
                3306,
            ),
        ] {
            let servers = self.list(token, subscription, kind, version).await?;
            out.extend(
                servers
                    .iter()
                    .filter_map(|s| parse_database(s, engine, port))
                    .filter(|d| region.is_none_or(|r| r == d.region)),
            );
        }
        Ok(out)
    }
}

/// `westeurope`, also for the display form some services answer (`West Europe`).
fn location(v: &Value) -> Option<String> {
    Some(v["location"].as_str()?.to_lowercase().replace(' ', ""))
}

fn parse_database(s: &Value, engine: &'static str, port: u16) -> Option<Database> {
    let p = &s["properties"];
    if !matches!(
        p["state"].as_str(),
        Some("Ready" | "Updating" | "Restarting" | "Starting")
    ) {
        return None;
    }
    Some(Database {
        id: format!(
            "{engine}/{}/{}",
            resource_group(s["id"].as_str()?)?,
            s["name"].as_str()?
        ),
        region: location(s)?,
        engine,
        endpoint: format!("{}:{port}", p["fullyQualifiedDomainName"].as_str()?),
        iam: (engine == "postgres")
            .then(|| p["authConfig"]["activeDirectoryAuth"].as_str() == Some("Enabled")),
        tags: super::string_map(&s["tags"]),
    })
}

/// An Azure Managed Redis or Azure Cache for Redis that accepts connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cache {
    pub id: String,
    pub region: String,
    /// `host:port`.
    pub endpoint: String,
    /// Whether Entra sign-in is on.
    pub iam: bool,
    pub tls: bool,
    /// Whether the keys are spread over several addresses, which clients have
    /// to follow.
    pub clustered: bool,
    pub tags: BTreeMap<String, String>,
}

/// An Event Hubs namespace with the Kafka endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Broker {
    pub id: String,
    pub region: String,
    /// `<namespace>.servicebus.windows.net:9093`.
    pub endpoint: String,
    pub tags: BTreeMap<String, String>,
}

impl Azure {
    pub async fn caches(
        &self,
        token: &Secret<String>,
        subscription: &str,
        region: Option<&str>,
    ) -> Result<Vec<Cache>, String> {
        const MANAGED: &str = "Microsoft.Cache/redisEnterprise";
        const VERSION: &str = "2025-07-01";
        let wanted = |v: &Value| region.is_none_or(|r| location(v).as_deref() == Some(r));
        let mut out: Vec<Cache> = self
            .list(token, subscription, "Microsoft.Cache/redis", "2024-11-01")
            .await?
            .iter()
            .filter(|c| wanted(c))
            .filter_map(parse_cache)
            .collect();
        let clusters = self.list(token, subscription, MANAGED, VERSION).await?;
        for c in clusters.iter().filter(|c| wanted(c)) {
            // The port and the way in are the database's, one call for each.
            let (Some(group), Some(name)) = (
                c["id"].as_str().and_then(resource_group),
                c["name"].as_str(),
            ) else {
                continue;
            };
            let mut url = parse(&self.management)?;
            url.path_segments_mut()
                .map_err(|()| "bad Azure address")?
                .extend(["subscriptions", subscription, "resourceGroups", &group])
                .extend(["providers", "Microsoft.Cache", "redisEnterprise", name])
                .push("databases");
            url.query_pairs_mut().append_pair("api-version", VERSION);
            let v = super::get(&self.api, url, token, "redisEnterprise databases").await?;
            out.extend(
                v["value"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|d| parse_managed(c, &group, d)),
            );
        }
        Ok(out)
    }

    pub async fn event_hubs(
        &self,
        token: &Secret<String>,
        subscription: &str,
        region: Option<&str>,
    ) -> Result<Vec<Broker>, String> {
        let items = self
            .list(
                token,
                subscription,
                "Microsoft.EventHub/namespaces",
                "2024-01-01",
            )
            .await?;
        Ok(items
            .iter()
            .filter_map(parse_event_hubs)
            .filter(|b| region.is_none_or(|r| r == b.region))
            .collect())
    }
}

fn parse_cache(c: &Value) -> Option<Cache> {
    let p = &c["properties"];
    if !matches!(
        p["provisioningState"].as_str(),
        Some("Succeeded" | "Updating" | "Scaling" | "Linking" | "Unlinking" | "ConfiguringAAD")
    ) {
        return None;
    }
    let iam = p["redisConfiguration"]["aad-enabled"]
        .as_str()
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    Some(Cache {
        id: format!(
            "redis/{}/{}",
            resource_group(c["id"].as_str()?)?,
            c["name"].as_str()?
        ),
        region: location(c)?,
        endpoint: format!("{}:{}", p["hostName"].as_str()?, p["sslPort"].as_u64()?),
        iam,
        tls: true,
        clustered: p["shardCount"].as_u64().is_some_and(|n| n > 0),
        tags: super::string_map(&c["tags"]),
    })
}

fn parse_managed(cluster: &Value, group: &str, db: &Value) -> Option<Cache> {
    let (c, d) = (&cluster["properties"], &db["properties"]);
    if !matches!(
        c["provisioningState"].as_str(),
        Some("Succeeded" | "Updating")
    ) {
        return None;
    }
    Some(Cache {
        id: format!(
            "managed/{group}/{}/{}",
            cluster["name"].as_str()?,
            db["name"].as_str()?.rsplit('/').next()?
        ),
        region: location(cluster)?,
        endpoint: format!("{}:{}", c["hostName"].as_str()?, d["port"].as_u64()?),
        // Entra sign-in is always on here.
        iam: true,
        tls: d["clientProtocol"].as_str() != Some("Plaintext"),
        clustered: !matches!(
            d["clusteringPolicy"].as_str(),
            Some("EnterpriseCluster" | "NoCluster")
        ),
        tags: super::string_map(&cluster["tags"]),
    })
}

fn parse_event_hubs(n: &Value) -> Option<Broker> {
    let p = &n["properties"];
    // The Basic tier has no Kafka endpoint.
    let kafka =
        p["kafkaEnabled"].as_bool() != Some(false) && n["sku"]["name"].as_str() != Some("Basic");
    let serves = !matches!(
        p["status"].as_str(),
        Some("Creating" | "Disabled" | "Disabling" | "Removing" | "Removed" | "Failed")
    );
    let name = n["name"].as_str()?;
    (kafka && serves).then(|| {
        Some(Broker {
            id: format!("{}/{name}", resource_group(n["id"].as_str()?)?),
            region: location(n)?,
            endpoint: format!("{}.servicebus.windows.net:9093", name.to_lowercase()),
            tags: super::string_map(&n["tags"]),
        })
    })?
}

/// A running virtual machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    pub name: String,
    pub resource_group: String,
    pub region: String,
    /// The primary private address.
    pub address: String,
    pub tags: BTreeMap<String, String>,
}

const VM: &str = "Microsoft.Compute/virtualMachines";
const VM_VERSION: &str = "2026-04-01";
/// The most of a serial log that is read.
const MAX_SERIAL_LOG: usize = 4 * 1024 * 1024;

impl Azure {
    /// Running machines. The list doesn't say what runs or where it listens,
    /// so two more are read: run states and network interfaces.
    pub async fn machines(
        &self,
        token: &Secret<String>,
        subscription: &str,
        region: Option<&str>,
    ) -> Result<Vec<Machine>, String> {
        const NIC: &str = "Microsoft.Network/networkInterfaces";
        let machines = self.list(token, subscription, VM, VM_VERSION).await?;
        let version = format!("{VM_VERSION}&statusOnly=true");
        let states = self.list(token, subscription, VM, &version).await?;
        let nics = self.list(token, subscription, NIC, "2026-03-01").await?;

        let id = |v: &Value| v["id"].as_str().map(str::to_lowercase);
        let running: std::collections::BTreeSet<String> = states
            .iter()
            .filter(|s| {
                s["properties"]["instanceView"]["statuses"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|c| c["code"].as_str() == Some("PowerState/running"))
            })
            .filter_map(id)
            .collect();
        let mut addresses = BTreeMap::new();
        for nic in &nics {
            let p = &nic["properties"];
            if let Some((vm, address)) = id(&p["virtualMachine"]).zip(private_address(p)) {
                // A machine with several has one marked primary.
                if p["primary"].as_bool() == Some(true) || !addresses.contains_key(&vm) {
                    addresses.insert(vm, address);
                }
            }
        }
        Ok(machines
            .iter()
            .filter_map(|m| {
                let id = id(m)?;
                Some(Machine {
                    name: m["name"].as_str()?.to_owned(),
                    resource_group: resource_group(&id)?,
                    region: location(m)?,
                    address: running.get(&id).and_then(|id| addresses.get(id))?.clone(),
                    tags: super::string_map(&m["tags"]),
                })
            })
            .filter(|m| region.is_none_or(|r| r == m.region))
            .collect())
    }

    /// The SSH host key in a machine's serial log, where cloud-init prints it.
    /// An error is also how the API says boot diagnostics are off.
    pub async fn host_key(
        &self,
        token: &Secret<String>,
        subscription: &str,
        machine: &Machine,
    ) -> Result<Option<String>, String> {
        const WHAT: &str = "retrieveBootDiagnosticsData";
        let mut url = parse(&self.management)?;
        url.path_segments_mut()
            .map_err(|()| "bad Azure address")?
            .extend(["subscriptions", subscription, "resourceGroups"])
            .extend([&machine.resource_group, "providers", "Microsoft.Compute"])
            .extend(["virtualMachines", &machine.name, WHAT]);
        url.query_pairs_mut().append_pair("api-version", VM_VERSION);
        let req = self
            .api
            .post(url.clone())
            .bearer_auth(token.expose())
            .header("content-length", "0");
        let v = super::json(req, WHAT, super::MAX_TOKEN_RESPONSE).await?;
        // The link is itself a credential: it is not logged, and gets no token.
        let log = v["serialConsoleLogBlobUri"]
            .as_str()
            .ok_or("no serial log")?;
        let log = parse(log)?;
        if !is_storage(&log) && log.origin() != url.origin() {
            return Err("the serial log is not on Azure Storage".into());
        }
        let body = super::object(self.api.get(log), "the serial log", MAX_SERIAL_LOG)
            .await
            .map_err(|_| "the serial log could not be read")?;
        Ok(super::host_key_in_log(&String::from_utf8_lossy(&body)))
    }
}

fn is_storage(url: &reqwest::Url) -> bool {
    url.scheme() == "https"
        && url.host_str().is_some_and(|h| {
            h.ends_with(".blob.core.windows.net") || h.ends_with(".blob.storage.azure.net")
        })
}

fn private_address(nic: &Value) -> Option<String> {
    let configs = nic["ipConfigurations"].as_array()?;
    let primary = configs
        .iter()
        .find(|c| c["properties"]["primary"].as_bool() == Some(true));
    let c = primary.or_else(|| configs.first())?;
    Some(c["properties"]["privateIPAddress"].as_str()?.to_owned())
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
        let v = [
            cluster("up", "westeurope", "Succeeded", "Running"),
            cluster("upgrading", "westeurope", "Upgrading", "Running"),
            cluster("stopped", "westeurope", "Succeeded", "Stopped"),
            cluster("going", "westeurope", "Deleting", "Running"),
            cluster("elsewhere", "North Europe", "Succeeded", "Running"),
        ];
        let got = parse_clusters(&v, Some("westeurope"));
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
