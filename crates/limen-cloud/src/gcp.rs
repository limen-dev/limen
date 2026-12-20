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

/// Logging in to a Cloud SQL or `AlloyDB` database, and nothing else there.
pub const DATABASE: &str = "https://www.googleapis.com/auth/sqlservice.login https://www.googleapis.com/auth/alloydb.login";

#[derive(Debug, Clone)]
pub struct Gcp {
    direct: reqwest::Client,
    api: reqwest::Client,
    metadata: String,
    iam: String,
    container: String,
    sql: String,
    alloydb: String,
    memorystore: String,
    redis: String,
    kafka: String,
    compute: String,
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
            sql: at("https://sqladmin.googleapis.com"),
            alloydb: at("https://alloydb.googleapis.com"),
            memorystore: at("https://memorystore.googleapis.com"),
            redis: at("https://redis.googleapis.com"),
            kafka: at("https://managedkafka.googleapis.com"),
            compute: at("https://compute.googleapis.com"),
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
    /// `scope` is one or more, separated by spaces.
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
            json!({ "scope": scope.split(' ').collect::<Vec<_>>(), "lifetime": format!("{}s", lifetime.as_secs()) }).to_string();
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

/// A managed database that accepts connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Database {
    pub id: String,
    pub region: String,
    /// `postgres` or `mysql`.
    pub engine: &'static str,
    /// `host:port`.
    pub endpoint: String,
    /// Whether identity sign-in is on; `None` when the answer doesn't say.
    pub iam: Option<bool>,
    /// Whether the server's certificate carries the host's name.
    pub named_certificate: bool,
    pub labels: std::collections::BTreeMap<String, String>,
}

impl Gcp {
    /// Every page of a list. `unreachable` or a warning means something was
    /// left out, which would otherwise be taken as gone.
    async fn pages(
        &self,
        token: &Secret<String>,
        url: &str,
        what: &str,
    ) -> Result<Vec<Value>, String> {
        let url = parse(url)?;
        let (mut out, mut next) = (Vec::new(), None::<String>);
        for _ in 0..super::MAX_PAGES {
            let mut page = url.clone();
            if let Some(t) = &next {
                page.query_pairs_mut().append_pair("pageToken", t);
            }
            let v = super::get(&self.api, page, token, what).await?;
            for k in ["unreachable", "unreachables", "warnings"] {
                if v[k].as_array().is_some_and(|a| !a.is_empty()) {
                    return Err(format!("{what}: the answer leaves out part of the project"));
                }
            }
            next = v["nextPageToken"]
                .as_str()
                .filter(|t| !t.is_empty())
                .map(str::to_owned);
            out.push(v);
            if next.is_none() {
                return Ok(out);
            }
        }
        Err(format!(
            "{what}: more than {} pages; this scope was not scanned completely",
            super::MAX_PAGES
        ))
    }

    /// Cloud SQL for PostgreSQL and MySQL.
    pub async fn cloud_sql(
        &self,
        token: &Secret<String>,
        project: &str,
        region: Option<&str>,
    ) -> Result<Vec<Database>, String> {
        let url = format!("{}/v1/projects/{project}/instances", self.sql);
        let pages = self.pages(token, &url, "Cloud SQL instances.list").await?;
        Ok(each(&pages, "items")
            .filter_map(parse_cloud_sql)
            .filter(|d| region.is_none_or(|r| r == d.region))
            .collect())
    }

    /// `AlloyDB` instances of every cluster.
    pub async fn alloydb(
        &self,
        token: &Secret<String>,
        project: &str,
        region: Option<&str>,
    ) -> Result<Vec<Database>, String> {
        let url = format!(
            "{}/v1/projects/{project}/locations/{}/clusters/-/instances",
            self.alloydb,
            region.unwrap_or("-")
        );
        let pages = self.pages(token, &url, "AlloyDB instances.list").await?;
        Ok(each(&pages, "instances")
            .filter_map(parse_alloydb)
            .collect())
    }
}

fn each<'a>(pages: &'a [Value], key: &'a str) -> impl Iterator<Item = &'a Value> {
    pages
        .iter()
        .flat_map(move |p| p[key].as_array().into_iter().flatten())
}

fn parse_cloud_sql(i: &Value) -> Option<Database> {
    let settings = &i["settings"];
    let (engine, port, flag) = match i["databaseVersion"].as_str()? {
        v if v.starts_with("POSTGRES") => ("postgres", 5432, "cloudsql.iam_authentication"),
        v if v.starts_with("MYSQL") => ("mysql", 3306, "cloudsql_iam_authentication"),
        _ => return None,
    };
    let serves = matches!(i["state"].as_str(), Some("RUNNABLE" | "MAINTENANCE"))
        && settings["activationPolicy"].as_str() != Some("NEVER")
        && i["instanceType"].as_str() != Some("ON_PREMISES_INSTANCE");
    let address = |kind: &str| {
        i["ipAddresses"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|a| a["type"].as_str() == Some(kind))
            .and_then(|a| a["ipAddress"].as_str())
    };
    let dns = i["dnsName"]
        .as_str()
        .map(|n| n.trim_end_matches('.'))
        .filter(|n| !n.is_empty());
    let host = dns
        .or_else(|| address("PRIVATE"))
        .or_else(|| address("PRIMARY"))?;
    let iam = settings["databaseFlags"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|f| f["name"].as_str() == Some(flag) && f["value"].as_str() == Some("on"));
    // The default per-instance CA signs a certificate that names the
    // instance, not its host.
    let named = dns.is_some()
        && settings["ipConfiguration"]["serverCaMode"]
            .as_str()
            .is_some_and(|m| m.ends_with("_CAS_CA"));
    serves.then(|| {
        Some(Database {
            id: i["name"].as_str()?.to_owned(),
            region: i["region"].as_str()?.to_owned(),
            engine,
            endpoint: format!("{host}:{port}"),
            iam: Some(iam),
            named_certificate: named,
            labels: super::string_map(&settings["userLabels"]),
        })
    })?
}

fn parse_alloydb(i: &Value) -> Option<Database> {
    // projects/<p>/locations/<region>/clusters/<cluster>/instances/<instance>
    let name: Vec<&str> = i["name"].as_str()?.split('/').collect();
    let [_, _, _, region, _, cluster, _, instance] = name[..] else {
        return None;
    };
    let host = i["ipAddress"]
        .as_str()
        .filter(|a| !a.is_empty())
        .or_else(|| i["pscInstanceConfig"]["pscDnsName"].as_str())?
        .trim_end_matches('.');
    matches!(i["state"].as_str(), Some("READY" | "MAINTENANCE")).then(|| Database {
        id: format!("{region}/{cluster}/{instance}"),
        region: region.to_owned(),
        engine: "postgres",
        endpoint: format!("{host}:5432"),
        iam: Some(i["databaseFlags"]["alloydb.iam_authentication"].as_str() == Some("on")),
        // Not documented; a connection checks it and fails closed.
        named_certificate: true,
        labels: super::string_map(&i["labels"]),
    })
}

/// A managed Redis or Valkey that accepts connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cache {
    pub id: String,
    pub region: String,
    /// `host:port`.
    pub endpoint: String,
    /// `iam`, `password` or `none`.
    pub auth: &'static str,
    pub tls: bool,
    /// Whether the keys are spread over several addresses, which clients have
    /// to follow.
    pub clustered: bool,
    pub labels: std::collections::BTreeMap<String, String>,
}

/// A managed Kafka cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Broker {
    pub id: String,
    pub region: String,
    /// The bootstrap address; empty if the answer has none.
    pub endpoint: String,
    pub labels: std::collections::BTreeMap<String, String>,
}

/// The region and last part of `projects/<p>/locations/<region>/<kind>/<id>`.
fn placed(item: &Value) -> Option<(&str, &str)> {
    let name: Vec<&str> = item["name"].as_str()?.split('/').collect();
    let [_, _, _, region, _, id] = name[..] else {
        return None;
    };
    Some((region, id))
}

impl Gcp {
    /// Memorystore for Valkey, and Memorystore for Redis instances.
    pub async fn caches(
        &self,
        token: &Secret<String>,
        project: &str,
        region: Option<&str>,
    ) -> Result<Vec<Cache>, String> {
        let path = format!(
            "v1/projects/{project}/locations/{}/instances",
            region.unwrap_or("-")
        );
        let url = format!("{}/{path}", self.memorystore);
        let valkey = self
            .pages(token, &url, "Memorystore instances.list")
            .await?;
        let url = format!("{}/{path}", self.redis);
        let redis = self.pages(token, &url, "Redis instances.list").await?;
        Ok(each(&valkey, "instances")
            .filter_map(parse_valkey)
            .chain(each(&redis, "instances").filter_map(parse_redis))
            .collect())
    }

    /// Managed Service for Apache Kafka. It documents no way to list every
    /// region at once, so each is asked.
    pub async fn kafka(
        &self,
        token: &Secret<String>,
        project: &str,
        region: Option<&str>,
    ) -> Result<Vec<Broker>, String> {
        const WHAT: &str = "Managed Kafka clusters.list";
        let base = format!("{}/v1/projects/{project}/locations", self.kafka);
        let regions = match region {
            Some(r) => vec![r.to_owned()],
            None => each(
                &self
                    .pages(token, &base, "Managed Kafka locations.list")
                    .await?,
                "locations",
            )
            .filter_map(|l| l["locationId"].as_str().map(str::to_owned))
            .collect(),
        };
        let mut out = Vec::new();
        for r in regions {
            let pages = self
                .pages(token, &format!("{base}/{r}/clusters"), WHAT)
                .await?;
            out.extend(each(&pages, "clusters").filter_map(|c| {
                let (region, id) = placed(c)?;
                matches!(c["state"].as_str(), Some("ACTIVE" | "UPDATING")).then(|| Broker {
                    id: format!("{region}/{id}"),
                    region: region.to_owned(),
                    endpoint: c["bootstrapAddress"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    labels: super::string_map(&c["labels"]),
                })
            }));
        }
        Ok(out)
    }
}

fn parse_valkey(i: &Value) -> Option<Cache> {
    let (region, id) = placed(i)?;
    if !matches!(i["state"].as_str(), Some("ACTIVE" | "UPDATING")) {
        return None;
    }
    let clustered = i["mode"].as_str() == Some("CLUSTER");
    let wanted = if clustered {
        "CONNECTION_TYPE_DISCOVERY"
    } else {
        "CONNECTION_TYPE_PRIMARY"
    };
    let connection = i["endpoints"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|e| e["connections"].as_array().into_iter().flatten())
        .flat_map(|c| [&c["pscAutoConnection"], &c["pscConnection"]])
        .find(|c| c["connectionType"].as_str() == Some(wanted))?;
    Some(Cache {
        id: format!("{region}/{id}"),
        region: region.to_owned(),
        endpoint: format!(
            "{}:{}",
            connection["ipAddress"].as_str()?,
            connection["port"].as_u64().unwrap_or(6379)
        ),
        auth: match i["authorizationMode"].as_str() {
            Some("IAM_AUTH") => "iam",
            Some("TOKEN_AUTH") => "password",
            _ => "none",
        },
        tls: i["transitEncryptionMode"].as_str() == Some("SERVER_AUTHENTICATION"),
        clustered,
        labels: super::string_map(&i["labels"]),
    })
}

fn parse_redis(i: &Value) -> Option<Cache> {
    let (region, id) = placed(i)?;
    let serves = matches!(
        i["state"].as_str(),
        Some("READY" | "UPDATING" | "MAINTENANCE" | "FAILING_OVER")
    );
    let host = i["host"].as_str().filter(|h| !h.is_empty())?;
    serves.then(|| Cache {
        id: format!("redis/{region}/{id}"),
        region: region.to_owned(),
        endpoint: format!("{host}:{}", i["port"].as_u64().unwrap_or(6379)),
        // It has no IAM sign-in.
        auth: if i["authEnabled"].as_bool() == Some(true) {
            "password"
        } else {
            "none"
        },
        tls: i["transitEncryptionMode"].as_str() == Some("SERVER_AUTHENTICATION"),
        clustered: false,
        labels: super::string_map(&i["labels"]),
    })
}

/// A running Compute Engine instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    pub name: String,
    pub zone: String,
    pub region: String,
    /// The private address of its first network interface.
    pub address: String,
    pub labels: std::collections::BTreeMap<String, String>,
}

impl Gcp {
    pub async fn instances(
        &self,
        token: &Secret<String>,
        project: &str,
        region: Option<&str>,
    ) -> Result<Vec<Instance>, String> {
        const WHAT: &str = "Compute instances.aggregatedList";
        // returnPartialSuccess stays off, its default: a zone that is down
        // fails the call instead of leaving its instances out.
        let url = format!(
            "{}/compute/v1/projects/{project}/aggregated/instances",
            self.compute
        );
        let mut out = Vec::new();
        for page in self.pages(token, &url, WHAT).await? {
            for (_, scope) in page["items"].as_object().into_iter().flatten() {
                // Every empty zone has this one.
                if scope["warning"]["code"]
                    .as_str()
                    .is_some_and(|c| c != "NO_RESULTS_ON_PAGE")
                {
                    return Err(format!("{WHAT}: the answer leaves out part of the project"));
                }
                out.extend(
                    each(std::slice::from_ref(scope), "instances")
                        .filter_map(parse_instance)
                        .filter(|i| region.is_none_or(|r| r == i.region)),
                );
            }
        }
        Ok(out)
    }

    /// The SSH host key an instance published as a guest attribute. An error
    /// is also how the API says there are none.
    pub async fn host_key(
        &self,
        token: &Secret<String>,
        project: &str,
        instance: &Instance,
    ) -> Result<Option<String>, String> {
        let mut url = parse(&format!(
            "{}/compute/v1/projects/{project}/zones/{}/instances/{}/getGuestAttributes",
            self.compute, instance.zone, instance.name
        ))?;
        url.query_pairs_mut().append_pair("queryPath", "hostkeys/");
        let v = super::get(&self.api, url, token, "Compute getGuestAttributes").await?;
        // One attribute for each key: the type, and the key in base64.
        let keys: Vec<String> = v["queryValue"]["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|i| {
                let (kind, value) = (i["key"].as_str()?, i["value"].as_str()?.trim());
                Some(format!("{kind} {value}"))
            })
            .collect();
        Ok(super::best_host_key(keys.iter().map(String::as_str)))
    }
}

fn parse_instance(i: &Value) -> Option<Instance> {
    if i["status"].as_str() != Some("RUNNING") {
        return None;
    }
    let zone = i["zone"].as_str()?.rsplit('/').next()?;
    Some(Instance {
        name: i["name"].as_str()?.to_owned(),
        zone: zone.to_owned(),
        region: zone.rsplit_once('-')?.0.to_owned(),
        address: i["networkInterfaces"][0]["networkIP"].as_str()?.to_owned(),
        labels: super::string_map(&i["labels"]),
    })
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

    #[test]
    fn cloud_sql_instances_are_read_as_documented() {
        let i = json!({
            "name": "orders", "region": "europe-west1", "state": "RUNNABLE",
            "databaseVersion": "POSTGRES_17", "instanceType": "CLOUD_SQL_INSTANCE",
            "dnsName": "abc.def.europe-west1.sql.goog.",
            "ipAddresses": [{ "type": "PRIMARY", "ipAddress": "34.1.1.1" }, { "type": "PRIVATE", "ipAddress": "10.0.0.3" }],
            "settings": {
                "activationPolicy": "ALWAYS", "userLabels": { "env": "prod" },
                "databaseFlags": [{ "name": "cloudsql.iam_authentication", "value": "on" }],
                "ipConfiguration": { "serverCaMode": "GOOGLE_MANAGED_CAS_CA" },
            },
        });
        let d = parse_cloud_sql(&i).expect("database");
        assert_eq!(d.endpoint, "abc.def.europe-west1.sql.goog:5432");
        assert_eq!((d.iam, d.named_certificate), (Some(true), true));
        let with = |path: &str, v: Value| {
            let mut i = i.clone();
            *i.pointer_mut(path).expect("field") = v;
            parse_cloud_sql(&i)
        };
        // Without a name the private address is used, and nothing vouches for it.
        let d = with("/dnsName", json!("")).expect("database");
        assert_eq!(d.endpoint, "10.0.0.3:5432");
        assert!(!d.named_certificate);
        let d = with(
            "/settings/ipConfiguration/serverCaMode",
            json!("GOOGLE_MANAGED_INTERNAL_CA"),
        );
        assert!(!d.expect("database").named_certificate);
        let d = with("/databaseVersion", json!("MYSQL_8_4")).expect("database");
        assert_eq!(
            (d.engine, d.iam),
            ("mysql", Some(false)),
            "MySQL's flag has another name"
        );
        assert_eq!(with("/databaseVersion", json!("SQLSERVER_2022_WEB")), None);
        assert_eq!(with("/state", json!("SUSPENDED")), None);
        assert_eq!(with("/settings/activationPolicy", json!("NEVER")), None);
    }
}
