//! Cloud discovery on the worker (ADR-0027). The worker runs the matchers of
//! the `discovery` documents that name it, with a **describe-only** role, and
//! reports facts to the control plane. It never decides a name, a label, or
//! whether anything is reachable: a report can only add a *pending* resource.
//! The control plane never calls the customer's account.

pub mod aws;
pub mod clouds;
pub mod sources;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use limen_policy::discovery::{ALL_REGIONS, DiscoveryDoc, Found, Provider};
use limen_proto::v1::discovery_client::DiscoveryClient;
use limen_proto::v1::{DiscoveredItem, ReportDiscoveryRequest, ScanError, ScanScope};
use tokio::sync::watch;

use crate::Worker;
use crate::db::sigv4::Credentials;

/// Most items one report may hold (the control plane's limit too).
const MAX_ITEMS: usize = 5_000;
/// Most failures one report names.
const MAX_ERRORS: usize = 50;

/// Run the discovery documents that name this worker, each at its interval,
/// until shutdown.
pub async fn run(worker: Worker, mut shutdown: watch::Receiver<bool>) {
    let aws = match aws::Aws::new(worker.config.discovery_endpoint_url.clone()) {
        Ok(a) => a,
        Err(e) => {
            tracing::error!(error = %e, "discovery can't start");
            return;
        }
    };
    let mut last: BTreeMap<String, Instant> = BTreeMap::new();
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = shutdown.changed() => return,
        }
        let Some(snapshot) = worker.policy.latest() else {
            continue;
        };
        let labels = worker.credentials().labels.clone();
        for doc in snapshot.policy.discovery() {
            if !doc.spec.worker_runs(&labels) {
                continue;
            }
            let due = last
                .get(&doc.metadata.name)
                .is_none_or(|t| t.elapsed() >= doc.spec.interval());
            if !due {
                continue;
            }
            last.insert(doc.metadata.name.clone(), Instant::now());
            let scan = scan_document(&worker, &aws, doc).await;
            let outcome = if scan.complete.is_empty() && !scan.errors.is_empty() {
                "failed"
            } else {
                "ok"
            };
            metrics::counter!("limen_discovery_scans_total", "outcome" => outcome).increment(1);
            if let Err(e) = report(&worker, doc, scan).await {
                tracing::warn!(document = %doc.metadata.name, error = %e, "reporting discovered resources failed");
            }
        }
    }
}

async fn report(worker: &Worker, doc: &DiscoveryDoc, scan: Scan) -> anyhow::Result<()> {
    let channel = worker.control_plane()?;
    let resp = DiscoveryClient::new(channel)
        .report(ReportDiscoveryRequest {
            document: doc.metadata.name.clone(),
            items: scan.items,
            complete: scan.complete,
            errors: scan.errors,
        })
        .await?
        .into_inner();
    tracing::info!(document = %doc.metadata.name, kept = resp.accepted, dropped = resp.dropped, "reported discovered resources");
    Ok(())
}

/// Where to ask what isn't in a region: the first region listed, or the
/// provider's default when the document says `all`.
fn home_region(doc: &DiscoveryDoc) -> &str {
    if doc.spec.all_regions() {
        let arn = doc
            .spec
            .accounts
            .first()
            .and_then(|a| a.role_arn.as_deref());
        let partition = arn.and_then(|a| a.split(':').nth(1)).unwrap_or("aws");
        return limen_policy::discovery::home_region(partition);
    }
    doc.spec.regions.first().map_or("us-east-1", String::as_str)
}

/// The regions to scan in one AWS account: the ones listed, or every one the
/// account has enabled.
async fn regions(
    aws: &aws::Aws,
    creds: &Credentials,
    doc: &DiscoveryDoc,
) -> Result<Vec<String>, String> {
    if !doc.spec.all_regions() {
        return Ok(doc.spec.regions.clone());
    }
    let root = aws
        .query(
            creds,
            "ec2",
            home_region(doc),
            "2016-11-15",
            "DescribeRegions",
            &[],
        )
        .await?;
    // A region name becomes part of a host name, so it is checked first.
    let found: Vec<String> = root
        .child("regionInfo")
        .into_iter()
        .flat_map(|r| r.all("item"))
        .filter_map(|i| i.text_of("regionName"))
        .filter(|r| doc.spec.covers_region(r))
        .map(str::to_owned)
        .collect();
    if found.is_empty() {
        return Err("ec2 DescribeRegions: no regions in the answer".into());
    }
    Ok(found)
}

/// One entry per account to scan: its id and the credentials to scan with.
async fn accounts(
    aws: &aws::Aws,
    doc: &DiscoveryDoc,
    base: &Credentials,
) -> Vec<(String, Result<Credentials, String>)> {
    let region = home_region(doc);
    if doc.spec.accounts.is_empty() {
        let id = aws.account_of(base, region).await;
        return vec![match id {
            Ok(id) => (id, Ok(base.clone())),
            Err(e) => (String::new(), Err(e)),
        }];
    }
    let mut out = Vec::new();
    for a in &doc.spec.accounts {
        // Validation refuses an AWS account without a role.
        let (Some(id), Some(role_arn)) = (a.id(), a.role_arn.as_deref()) else {
            continue;
        };
        let creds = aws
            .assume_role(base, role_arn, region)
            .await
            .map(|(c, _)| c);
        out.push((id.to_owned(), creds));
    }
    out
}

/// Scan every account, region, and matcher. Returns the items, and the scopes
/// that were scanned to the end (only those can show something is missing).
async fn scan_document(worker: &Worker, aws: &aws::Aws, doc: &DiscoveryDoc) -> Scan {
    if doc.spec.provider != Provider::Aws {
        return scan_cloud(worker.config.discovery_endpoint_url.as_deref(), doc).await;
    }
    let mut scan = Scan::default();
    let base = match worker.aws_credentials().await {
        Ok(c) => c,
        Err(e) => {
            scan.failed(
                doc,
                "",
                "",
                "",
                &format!("the worker has no AWS credentials: {e}"),
            );
            return scan;
        }
    };
    for (account, creds) in accounts(aws, doc, &base).await {
        let creds = match creds {
            Ok(c) => c,
            Err(e) => {
                scan.failed(
                    doc,
                    &account,
                    "",
                    "",
                    &format!("can't use the account's role: {e}"),
                );
                continue;
            }
        };
        let regions = match regions(aws, &creds, doc).await {
            Ok(r) => r,
            Err(e) => {
                scan.failed(
                    doc,
                    &account,
                    "",
                    "",
                    &format!("can't list the account's regions: {e}"),
                );
                continue;
            }
        };
        for region in &regions {
            for (idx, m) in doc.spec.matchers.iter().enumerate() {
                let found = sources::scan(aws, &creds, m, &account, region).await;
                scan.add(doc, idx, &account, region, found);
            }
        }
    }
    scan
}

/// Scan the projects or subscriptions of a Google Cloud or Azure document.
async fn scan_cloud(endpoint: Option<&str>, doc: &DiscoveryDoc) -> Scan {
    let mut scan = Scan::default();
    for a in &doc.spec.accounts {
        let Some(account) = a.id() else { continue };
        let scope = match clouds::open(doc.spec.provider, a, endpoint).await {
            Ok(s) => s,
            Err(e) => {
                scan.failed(
                    doc,
                    account,
                    "",
                    "",
                    &format!("can't sign in to scan the account: {e}"),
                );
                continue;
            }
        };
        for region in &doc.spec.regions {
            for (idx, m) in doc.spec.matchers.iter().enumerate() {
                // These services list a whole account at once.
                let one = (region != ALL_REGIONS).then_some(region.as_str());
                let found = scope.scan(m, account, one).await;
                scan.add(doc, idx, account, region, found);
            }
        }
    }
    scan
}

/// What a scan found, and the scopes it finished.
#[derive(Default)]
struct Scan {
    items: Vec<DiscoveredItem>,
    complete: Vec<ScanScope>,
    /// For an admin to read; the log has them too.
    errors: Vec<ScanError>,
}

impl Scan {
    fn failed(&mut self, doc: &DiscoveryDoc, account: &str, region: &str, source: &str, why: &str) {
        tracing::warn!(document = %doc.metadata.name, %account, %region, source, error = why, "scan failed; its resources are not counted as missing");
        if self.errors.len() < MAX_ERRORS {
            self.errors.push(ScanError {
                account: account.to_owned(),
                region: region.to_owned(),
                source: source.to_owned(),
                message: why.to_owned(),
            });
        }
    }

    fn add(
        &mut self,
        doc: &DiscoveryDoc,
        matcher: usize,
        account: &str,
        region: &str,
        found: Result<Vec<Found>, String>,
    ) {
        let found = match found {
            Ok(f) => f,
            Err(e) => {
                let source = doc.spec.matchers[matcher].source.as_str();
                self.failed(doc, account, region, source, &e);
                return;
            }
        };
        let room = MAX_ITEMS.saturating_sub(self.items.len());
        let whole = found.len() <= room;
        self.items
            .extend(found.into_iter().take(room).map(|f| to_item(matcher, &f)));
        if whole {
            self.complete.push(ScanScope {
                matcher: u32::try_from(matcher).unwrap_or(u32::MAX),
                account: account.to_owned(),
                region: region.to_owned(),
            });
        }
    }
}

fn to_item(matcher: usize, f: &Found) -> DiscoveredItem {
    DiscoveredItem {
        matcher: u32::try_from(matcher).unwrap_or(u32::MAX),
        source: f.source.as_str().to_owned(),
        account: f.account.clone(),
        region: f.region.clone(),
        provider_id: f.provider_id.clone(),
        target: f.target.clone(),
        tags: f.tags.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        facts: f
            .facts
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod emulator_tests;

#[cfg(test)]
mod cloud_tests;
