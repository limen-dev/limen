//! Cloud accounts (ADR-0058): the accounts discovery looks in, what it found
//! in each, and connecting another. Admins only. An account is a discovery
//! document, so connecting one is a policy write like any other.

use std::collections::BTreeMap;

use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use limen_policy::connect::{Files, Request, generate};
use limen_policy::discovery::{ALL_REGIONS, DiscoveryDoc, Provider, Source};
use limen_policy::origin::Origin;
use limen_proto::v1::{DiscoveredInfo, ScanStatus};
use serde::Deserialize;

use super::pages::{action_error, chrome, console, plural};
use super::policy_edit::{self, Done};
use super::views::{Chrome, error_page, path_segment};
use super::workflows::{back_with_error, decision, done_text, relative, shown_error};
use super::{Auth, html};
use crate::state::AppState;

const HOME: &str = "/console/clouds";

#[derive(Deserialize)]
pub struct NoticeQuery {
    done: Option<String>,
    err: Option<String>,
}

impl NoticeQuery {
    fn notice(&self) -> Option<String> {
        let code = self.done.as_deref();
        done_text(code)
            .map(str::to_owned)
            .or_else(|| policy_edit::notice(code?))
    }

    fn error(&self) -> Option<String> {
        self.err.as_deref().map(shown_error)
    }
}

/// The page of one account.
fn account_path(document: &str) -> String {
    format!("{HOME}/accounts/{}", path_segment(document))
}

// ---- the accounts -----------------------------------------------------------------------

/// One discovery document.
pub struct AccountRow {
    pub name: String,
    pub href: String,
    /// `None` when the document has left the policy.
    pub provider: Option<Provider>,
    pub accounts: String,
    pub regions: String,
    pub last_scan: String,
    pub status: String,
    pub tone: &'static str,
    pub found: i64,
    pub waiting: i64,
}

impl AccountRow {
    fn new(
        name: &str,
        doc: Option<&DiscoveryDoc>,
        scans: &[&ScanStatus],
        (found, waiting): (i64, i64),
    ) -> Self {
        let problems: usize = scans.iter().map(|s| s.errors.len()).sum();
        let last = scans.iter().map(|s| s.scanned_at_unix).max();
        let (status, tone) = match (doc, last) {
            (None, _) => ("not in policy".to_owned(), "bad"),
            (_, None) => ("no recent scan".to_owned(), "warn"),
            _ if problems > 0 => (plural(problems, "problem", "problems"), "bad"),
            _ => ("ok".to_owned(), "ok"),
        };
        AccountRow {
            name: name.to_owned(),
            href: account_path(name),
            provider: doc.map(|d| d.spec.provider),
            accounts: doc.map(accounts_text).unwrap_or_default(),
            regions: doc.map(regions_text).unwrap_or_default(),
            last_scan: last.map_or_else(|| "—".to_owned(), relative),
            status,
            tone,
            found,
            waiting,
        }
    }
}

fn accounts_text(doc: &DiscoveryDoc) -> String {
    if doc.spec.accounts.is_empty() {
        return "the worker's own account".into();
    }
    doc.spec
        .accounts
        .iter()
        .filter_map(|a| a.id())
        .collect::<Vec<_>>()
        .join(", ")
}

fn regions_text(doc: &DiscoveryDoc) -> String {
    if doc.spec.regions.iter().any(|r| r == ALL_REGIONS) {
        return "all regions".into();
    }
    doc.spec.regions.join(", ")
}

#[derive(Template)]
#[template(path = "clouds.html")]
pub struct CloudsPage {
    pub chrome: Chrome,
    pub notice: Option<String>,
    pub error: Option<String>,
    pub rows: Vec<AccountRow>,
}

/// `GET /console/clouds`.
pub async fn index(
    State(state): State<AppState>,
    auth: Auth,
    Query(q): Query<NoticeQuery>,
) -> Response {
    if let Err(r) = auth.admin() {
        return r;
    }
    let counts = match crate::discovery::counts(&state.db).await {
        Ok(v) => v,
        Err(s) => return action_error(&s),
    };
    let scans = match crate::discovery::scans(&state).await {
        Ok(v) => v,
        Err(s) => return action_error(&s),
    };
    let base = state.policy.base();
    // With the documents that are gone while something they found is still here.
    let mut documents: BTreeMap<&str, Option<&DiscoveryDoc>> =
        counts.keys().map(|k| (k.as_str(), None)).collect();
    documents.extend(
        base.policy
            .discovery()
            .map(|d| (d.metadata.name.as_str(), Some(d))),
    );
    let mut rows: Vec<_> = documents
        .into_iter()
        .map(|(name, doc)| {
            let scans: Vec<_> = scans.iter().filter(|s| s.document == name).collect();
            let count = counts.get(name).copied().unwrap_or_default();
            AccountRow::new(name, doc, &scans, count)
        })
        .collect();
    rows.sort_by_key(|r| r.waiting == 0);
    html(
        CloudsPage {
            chrome: chrome(&state, &auth, "clouds"),
            notice: q.notice(),
            error: q.error(),
            rows,
        }
        .render(),
    )
}

/// Where the accounts were before they had a page of their own.
pub async fn moved() -> Redirect {
    Redirect::to(HOME)
}

// ---- one account ------------------------------------------------------------------------

pub struct DiscoveredView {
    pub origin: Option<Origin>,
    /// The account and region it was found in.
    pub place: String,
    pub key: String,
    pub name: String,
    pub kind: String,
    pub icon: &'static str,
    pub kclass: &'static str,
    pub state: String,
    pub tone: &'static str,
    pub labels: Vec<String>,
    pub target: String,
    pub changes: Vec<String>,
    pub blockers: Vec<String>,
    pub seen: String,
    pub change_pending: bool,
    pub reviewable: bool,
    /// New, and nothing stands in the way of accepting it.
    pub ready: bool,
    /// Digest of what is shown, sent back with the decision.
    pub shown: String,
}

impl DiscoveredView {
    fn new(i: &DiscoveredInfo) -> Self {
        let (icon, kclass) = super::views::kind_icon(&i.kind);
        let mut labels: Vec<String> = i
            .labels
            .iter()
            .filter(|(k, _)| !k.starts_with("limen.io/"))
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        labels.sort();
        DiscoveredView {
            origin: Source::parse(&i.source).map(Origin::from),
            place: format!("{} · {}", i.region, i.account),
            key: i.key.clone(),
            name: i.name.clone(),
            kind: i.kind.clone(),
            icon,
            kclass,
            tone: match (i.state.as_str(), i.change_pending) {
                ("accepted", false) => "ok",
                ("stale" | "rejected", _) => "bad",
                _ => "warn",
            },
            state: if i.change_pending {
                "change pending".into()
            } else {
                i.state.clone()
            },
            labels,
            target: i.target.clone(),
            changes: i.changes.clone(),
            blockers: i.blockers.clone(),
            seen: relative(i.last_seen_unix),
            change_pending: i.change_pending,
            reviewable: i.state != "accepted" || i.change_pending,
            ready: i.state == "pending" && i.blockers.is_empty(),
            shown: crate::discovery::shown_digest(&i.name, &i.kind, &i.labels, &i.target),
        }
    }
}

#[derive(Template)]
#[template(path = "cloud_account.html")]
pub struct AccountPage {
    pub chrome: Chrome,
    pub notice: Option<String>,
    pub error: Option<String>,
    pub row: AccountRow,
    pub items: Vec<DiscoveredView>,
    /// How many new ones can be accepted together.
    pub new: usize,
    /// What the last scans could not read: where, and why.
    pub problems: Vec<(String, String)>,
}

/// `GET /console/clouds/accounts/{name}`.
pub async fn account(
    State(state): State<AppState>,
    auth: Auth,
    Path(name): Path<String>,
    Query(q): Query<NoticeQuery>,
) -> Response {
    if let Err(r) = auth.admin() {
        return r;
    }
    let found = match crate::discovery::list(&state.db, "", &name).await {
        Ok(v) => v,
        Err(s) => return action_error(&s),
    };
    let base = state.policy.base();
    let doc = base.policy.discovery().find(|d| d.metadata.name == name);
    if doc.is_none() && found.is_empty() {
        return error_page(
            StatusCode::NOT_FOUND,
            "Not found",
            "There is no such cloud account.",
        );
    }
    let scans = match crate::discovery::scans(&state).await {
        Ok(v) => v,
        Err(s) => return action_error(&s),
    };
    let scans: Vec<_> = scans.iter().filter(|s| s.document == name).collect();
    let problems = scans
        .iter()
        .flat_map(|s| s.errors.iter().map(move |e| (s, e)))
        .map(|(s, e)| {
            let at = [&s.worker, &e.account, &e.region, &e.source]
                .into_iter()
                .filter(|p| !p.is_empty())
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(" · ");
            (at, e.message.clone())
        })
        .collect();
    let items: Vec<_> = found.iter().map(DiscoveredView::new).collect();
    html(
        AccountPage {
            chrome: chrome(&state, &auth, "clouds"),
            notice: q.notice(),
            error: q.error(),
            row: AccountRow::new(&name, doc, &scans, (0, 0)),
            new: items.iter().filter(|v| v.ready).count(),
            items,
            problems,
        }
        .render(),
    )
}

#[derive(Deserialize)]
pub struct DiscoveredForm {
    csrf: String,
    key: String,
    decision: String,
    #[serde(default)]
    note: String,
    /// What the admin was shown; empty fails an accept.
    #[serde(default)]
    shown: String,
}

/// `POST /console/clouds/accounts/{name}/review`.
pub async fn review(
    State(state): State<AppState>,
    auth: Auth,
    Path(name): Path<String>,
    headers: HeaderMap,
    Form(f): Form<DiscoveredForm>,
) -> Response {
    if let Err(r) = auth.admin() {
        return r;
    }
    let console = match console(&state) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = auth.check_post(console, &headers, &f.csrf) {
        return r;
    }
    let home = account_path(&name);
    // A missing or mangled value is refused, not read as a reject: rejecting
    // an accepted resource takes it out of the policy.
    let Some(accept) = decision(&f.decision, "accept", "reject") else {
        return back_with_error(&home, &tonic::Status::invalid_argument("unknown decision"));
    };
    match crate::discovery::review(
        &state,
        &auth.username,
        "console",
        &f.key,
        accept,
        &f.note,
        Some(&f.shown),
    )
    .await
    {
        Ok(_) => Redirect::to(&format!(
            "{home}?done={}",
            if accept { "accepted" } else { "rejected" }
        ))
        .into_response(),
        Err(s) => back_with_error(&home, &s),
    }
}

/// Most resources one form may accept.
const BULK_ACCEPT_LIMIT: usize = 1_000;

/// `POST /console/clouds/accounts/{name}/accept`: accept the ticked new resources. Each goes
/// through the same review as one alone, with what was on screen, so each has
/// its own audit event and one that changed since is refused.
pub async fn accept(
    State(state): State<AppState>,
    auth: Auth,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(r) = auth.admin() {
        return r;
    }
    let console = match console(&state) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let (csrf, note, picked) = super::pages::read_bulk(&body);
    if let Err(r) = auth.check_post(console, &headers, &csrf) {
        return r;
    }
    let home = account_path(&name);
    let back = |text: String| back_with_error(&home, &tonic::Status::invalid_argument(text));
    if picked.is_empty() || picked.len() > BULK_ACCEPT_LIMIT {
        return back(format!("tick between 1 and {BULK_ACCEPT_LIMIT} resources"));
    }
    let (total, mut failed) = (picked.len(), Vec::new());
    for id in picked {
        // `<digest of what was shown> <key>`
        let Some((shown, key)) = id.split_once(' ').filter(|(s, _)| !s.is_empty()) else {
            return back("unreadable selection".into());
        };
        if let Err(s) = crate::discovery::review(
            &state,
            &auth.username,
            "console",
            key,
            true,
            &note,
            Some(shown),
        )
        .await
        {
            failed.push(format!("{key}: {}", s.message()));
        }
    }
    if failed.is_empty() {
        return Redirect::to(&format!("{home}?done=accepted_all")).into_response();
    }
    back(format!(
        "accepted {} of {total}. {}",
        total - failed.len(),
        failed
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ")
    ))
}

// ---- connecting one ---------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ConnectQuery {
    cloud: String,
    account: String,
    worker: String,
    labels: String,
    tags: String,
    regions: String,
}

impl ConnectQuery {
    fn provider(&self) -> Provider {
        Provider::ALL
            .into_iter()
            .find(|p| p.as_str() == self.cloud)
            .unwrap_or(Provider::Aws)
    }

    /// The files for these answers: the same ones each time, so what is added
    /// to the policy is what was on screen.
    fn files(&self) -> Result<Files, String> {
        let worker_labels = list(&self.labels)
            .into_iter()
            .map(|l| {
                l.split_once('=')
                    .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
                    .ok_or_else(|| format!("worker label {l:?} must be key=value"))
            })
            .collect::<Result<_, _>>()?;
        let mut regions = list(&self.regions);
        regions.retain(|r| r != ALL_REGIONS);
        generate(&Request {
            provider: self.provider(),
            account: self.account.clone(),
            workers: list(&self.worker),
            name: None,
            regions,
            worker_labels,
            labels_from_tags: list(&self.tags),
        })
    }
}

fn list(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect()
}

#[derive(Template)]
#[template(path = "connect_cloud.html")]
pub struct ConnectPage {
    pub chrome: Chrome,
    pub clouds: [Provider; 3],
    pub cloud: Provider,
    pub account_label: &'static str,
    pub worker_label: &'static str,
    pub q: ConnectQuery,
    pub files: Option<Files>,
    /// The account's page, when a document of that name is in the policy.
    pub connected: Option<String>,
    pub error: Option<String>,
}

fn connect_form(
    state: &AppState,
    auth: &Auth,
    q: ConnectQuery,
    files: Option<Files>,
    error: Option<String>,
) -> Response {
    let (account_label, worker_label) = match q.provider() {
        Provider::Aws => ("Account number", "ARN of the IAM role the workers run as"),
        Provider::Gcp => ("Project id", "Service account email the workers run as"),
        Provider::Azure => (
            "Subscription id",
            "Object id of the managed identity the workers run as",
        ),
    };
    let base = state.policy.base();
    let connected = files
        .as_ref()
        .filter(|f| base.policy.discovery().any(|d| d.metadata.name == f.name))
        .map(|f| account_path(&f.name));
    html(
        ConnectPage {
            chrome: chrome(state, auth, "clouds"),
            clouds: Provider::ALL,
            cloud: q.provider(),
            account_label,
            worker_label,
            q,
            files,
            connected,
            error,
        }
        .render(),
    )
}

/// `GET /console/clouds/connect`: the files that connect a cloud account. It
/// only writes text, so it is a GET that changes nothing.
pub async fn connect(
    State(state): State<AppState>,
    auth: Auth,
    Query(q): Query<ConnectQuery>,
) -> Response {
    if let Err(r) = auth.admin() {
        return r;
    }
    let (files, error) = if q.account.is_empty() {
        (None, None)
    } else {
        match q.files() {
            Ok(f) => (Some(f), None),
            Err(e) => (None, Some(e)),
        }
    };
    connect_form(&state, &auth, q, files, error)
}

#[derive(Deserialize)]
pub struct AddForm {
    csrf: String,
    #[serde(flatten)]
    q: ConnectQuery,
}

/// `POST /console/clouds/connect`: add the discovery document to the policy,
/// as a document the console owns, with the checks every console write has.
pub async fn add(
    State(state): State<AppState>,
    auth: Auth,
    headers: HeaderMap,
    Form(f): Form<AddForm>,
) -> Response {
    if let Err(r) = auth.admin() {
        return r;
    }
    let console = match console(&state) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = auth.check_post(console, &headers, &f.csrf) {
        return r;
    }
    let files = match f.q.files() {
        Ok(files) => files,
        Err(e) => return connect_form(&state, &auth, f.q, None, Some(e)),
    };
    match policy_edit::create(&state, &auth, &files.document).await {
        Ok(done) => {
            // One that waits for another admin has no page yet.
            let to = if matches!(done, Done::Held(_)) {
                HOME.to_owned()
            } else {
                account_path(&files.name)
            };
            Redirect::to(&format!("{to}?done={}", done.code())).into_response()
        }
        Err(e) => connect_form(&state, &auth, f.q, Some(files), Some(e)),
    }
}
