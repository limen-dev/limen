//! Discovery on Google Cloud and Azure (ADR-0057): clusters, databases,
//! caches and brokers. The
//! calls are read-only lists, made with the worker's own identity or, on
//! Google Cloud, a service account it may impersonate.

use limen_cloud::azure::{Azure, MANAGEMENT};
use limen_cloud::gcp::{Gcp, SCOPE};
use limen_core::secret::Secret;
use limen_policy::discovery::{DiscoveryAccount, DiscoveryMatch, Found, Provider, Source};

use super::sources::{MAX_CONSOLE_FETCHES, found};

/// How long an impersonated token lasts: a scan, not a day.
const TOKEN_LIFETIME: std::time::Duration = std::time::Duration::from_mins(15);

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
            let own = gcp.own_token(SCOPE).await?.secret;
            let token = match &account.service_account {
                Some(sa) => {
                    gcp.impersonate(&own, sa, SCOPE, TOKEN_LIFETIME)
                        .await?
                        .secret
                }
                None => own,
            };
            Ok(Scope {
                client: Client::Gcp(gcp),
                token,
            })
        }
        Provider::Azure => {
            let azure = Azure::from_env(endpoint)?;
            let token = azure.token(MANAGEMENT).await?.secret;
            Ok(Scope {
                client: Client::Azure(azure),
                token,
            })
        }
    }
}

impl Scope {
    /// Scan one matcher in one project or subscription, in one region or all.
    pub async fn scan(
        &self,
        m: &DiscoveryMatch,
        account: &str,
        region: Option<&str>,
    ) -> Result<Vec<Found>, String> {
        match (&self.client, m.source) {
            (Client::Gcp(gcp), Source::Gce) => {
                let mut out = Vec::new();
                for i in gcp.instances(&self.token, account, region).await? {
                    let id = format!("{}/{}", i.zone, i.name);
                    let target = ssh_target(m, &i.address);
                    let Some(mut f) = found(m, account, &i.region, &id, target, &i.labels, &[])
                    else {
                        continue;
                    };
                    // One instance without a key is not a failed scan.
                    if out.len() < MAX_CONSOLE_FETCHES
                        && let Ok(Some(key)) = gcp.host_key(&self.token, account, &i).await
                    {
                        f.facts.insert("host_key".into(), key);
                    }
                    out.push(f);
                }
                Ok(out)
            }
            (Client::Azure(azure), Source::AzureVm) => {
                let mut out = Vec::new();
                for v in azure.machines(&self.token, account, region).await? {
                    let id = format!("{}/{}", v.resource_group, v.name);
                    let target = ssh_target(m, &v.address);
                    let Some(mut f) = found(m, account, &v.region, &id, target, &v.tags, &[])
                    else {
                        continue;
                    };
                    if out.len() < MAX_CONSOLE_FETCHES
                        && let Ok(Some(key)) = azure.host_key(&self.token, account, &v).await
                    {
                        f.facts.insert("host_key".into(), key);
                    }
                    out.push(f);
                }
                Ok(out)
            }
            (Client::Gcp(gcp), Source::Gke) => Ok(gcp
                .clusters(&self.token, account, region)
                .await?
                .into_iter()
                .filter_map(|c| {
                    let id = format!("{}/{}", c.location, c.name);
                    let target = format!("{account}/{id}");
                    found(m, account, &c.region, &id, target, &c.labels, &[])
                })
                .collect()),
            (Client::Azure(azure), Source::Aks) => Ok(azure
                .clusters(&self.token, account, region)
                .await?
                .into_iter()
                .filter_map(|c| {
                    let id = format!("{}/{}", c.resource_group, c.name);
                    let target = format!("{account}/{id}");
                    found(m, account, &c.region, &id, target, &c.tags, &[])
                })
                .collect()),
            (Client::Gcp(gcp), Source::CloudSql | Source::Alloydb) => {
                let databases = if m.source == Source::CloudSql {
                    gcp.cloud_sql(&self.token, account, region).await?
                } else {
                    gcp.alloydb(&self.token, account, region).await?
                };
                Ok(databases
                    .into_iter()
                    .filter_map(|d| {
                        let facts = database_facts(d.engine, d.iam, d.named_certificate);
                        found(m, account, &d.region, &d.id, d.endpoint, &d.labels, &facts)
                    })
                    .collect())
            }
            (Client::Azure(azure), Source::AzureDatabase) => Ok(azure
                .databases(&self.token, account, region)
                .await?
                .into_iter()
                .filter_map(|d| {
                    let facts = database_facts(d.engine, d.iam, true);
                    found(m, account, &d.region, &d.id, d.endpoint, &d.tags, &facts)
                })
                .collect()),
            (Client::Gcp(gcp), Source::Memorystore) => Ok(gcp
                .caches(&self.token, account, region)
                .await?
                .into_iter()
                .filter_map(|c| {
                    let facts = cache_facts(c.auth, c.tls, c.clustered);
                    found(m, account, &c.region, &c.id, c.endpoint, &c.labels, &facts)
                })
                .collect()),
            (Client::Gcp(gcp), Source::ManagedKafka) => Ok(gcp
                .kafka(&self.token, account, region)
                .await?
                .into_iter()
                .filter_map(|b| found(m, account, &b.region, &b.id, b.endpoint, &b.labels, &[]))
                .collect()),
            (Client::Azure(azure), Source::AzureRedis) => Ok(azure
                .caches(&self.token, account, region)
                .await?
                .into_iter()
                .filter_map(|c| {
                    let auth = if c.iam { "iam" } else { "password" };
                    let facts = cache_facts(auth, c.tls, c.clustered);
                    found(m, account, &c.region, &c.id, c.endpoint, &c.tags, &facts)
                })
                .collect()),
            (Client::Azure(azure), Source::EventHubs) => Ok(azure
                .event_hubs(&self.token, account, region)
                .await?
                .into_iter()
                .filter_map(|b| found(m, account, &b.region, &b.id, b.endpoint, &b.tags, &[]))
                .collect()),
            (_, source) => Err(format!(
                "{} is not a source of this provider",
                source.as_str()
            )),
        }
    }
}

fn ssh_target(m: &DiscoveryMatch, address: &str) -> String {
    format!("{address}:{}", m.ssh.as_ref().map_or(22, |s| s.port))
}

fn database_facts(
    engine: &str,
    iam: Option<bool>,
    named_certificate: bool,
) -> Vec<(&'static str, String)> {
    let mut facts = vec![
        ("engine", engine.to_owned()),
        ("named_certificate", named_certificate.to_string()),
    ];
    if let Some(iam) = iam {
        facts.push(("iam_auth", iam.to_string()));
    }
    facts
}

fn cache_facts(auth: &str, tls: bool, clustered: bool) -> [(&'static str, String); 3] {
    [
        ("auth", auth.to_owned()),
        ("tls", tls.to_string()),
        ("clustered", clustered.to_string()),
    ]
}
