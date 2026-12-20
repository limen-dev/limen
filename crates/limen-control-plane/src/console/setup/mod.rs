//! Guided resource setup (ADR-0059): pick a type, then Target, Worker,
//! Prepare, Access and Review. It builds the same documents the YAML editor
//! takes and saves them through the same write path, as the console's owner.
//!
//! Nothing is stored before *Save*: earlier answers travel in the form and
//! are checked again on every step.

pub mod fields;
pub mod prepare;

use std::collections::BTreeMap;

use askama::Template;
use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use limen_core::names::NAME_LABEL;
use limen_core::resource::ResourceKind;
use limen_policy::{Document, Policy};
use serde::Deserialize;

use super::pages::{access_roles, chrome, console, db_error, matching_workers, who_can_rows};
use super::policy_edit::{self, Done, console_owner};
use super::views::{self, Chrome, DryRun, RoleAccess, WhoRow, error_page};
use super::{Auth, html};
use crate::policy_store::{self, Change, Input};
use crate::state::AppState;
use fields::{Answers, Problems};

/// Longest single answer.
const MAX_ANSWER: usize = 8 * 1024;
/// Answers every type has, besides its own fields.
const COMMON: [&str; 10] = [
    "name",
    "description",
    "labels",
    "selector",
    "role_mode",
    "role_name",
    "role_as",
    "role_databases",
    "edit",
    "etag",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Target,
    Worker,
    Prepare,
    Access,
    Review,
}

impl Step {
    const ALL: [Self; 5] = [
        Self::Target,
        Self::Worker,
        Self::Prepare,
        Self::Access,
        Self::Review,
    ];

    const fn id(self) -> &'static str {
        match self {
            Self::Target => "target",
            Self::Worker => "worker",
            Self::Prepare => "prepare",
            Self::Access => "access",
            Self::Review => "review",
        }
    }

    const fn title(self) -> &'static str {
        match self {
            Self::Target => "Target",
            Self::Worker => "Worker",
            Self::Prepare => "Prepare the target",
            Self::Access => "Access",
            Self::Review => "Review",
        }
    }

    fn parse(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.id() == id)
    }

    fn before(self) -> Option<Self> {
        Self::ALL.into_iter().rev().find(|s| *s < self)
    }

    fn after(self) -> Option<Self> {
        Self::ALL.into_iter().find(|s| *s > self)
    }

    /// The answers this step shows; the rest travel hidden.
    fn shows(self, name: &str) -> bool {
        match self {
            Self::Target => {
                !name.starts_with("role_") && !["selector", "edit", "etag"].contains(&name)
            }
            Self::Worker => name == "selector",
            Self::Access => name.starts_with("role_"),
            Self::Prepare | Self::Review => false,
        }
    }
}

// ---- the catalogue ---------------------------------------------------------

pub struct Tile {
    pub id: &'static str,
    pub title: &'static str,
    pub text: &'static str,
    pub icon: &'static str,
    pub kclass: &'static str,
}

#[derive(Template)]
#[template(path = "setup.html")]
struct CataloguePage {
    chrome: Chrome,
    tiles: Vec<Tile>,
    /// Each opens *Connect a cloud account* (ADR-0058) for that cloud.
    clouds: [limen_policy::discovery::Provider; 3],
}

/// What people call a type, and what it covers.
const fn about(kind: ResourceKind) -> (&'static str, &'static str) {
    match kind {
        ResourceKind::Ssh => ("SSH server", "A Linux or Unix host running OpenSSH."),
        ResourceKind::Postgres => ("PostgreSQL", "Self-hosted, Amazon RDS or Aurora."),
        ResourceKind::Mysql => ("MySQL", "MySQL or MariaDB, self-hosted, RDS or Aurora."),
        ResourceKind::Redshift => ("Amazon Redshift", "A cluster or a serverless workgroup."),
        ResourceKind::Redis => ("Redis", "Redis or Valkey, self-hosted or ElastiCache."),
        ResourceKind::Kubernetes => ("Kubernetes", "A cluster, through a worker inside it."),
        ResourceKind::Mongodb => ("MongoDB", "Self-hosted, Atlas or DocumentDB."),
        ResourceKind::Opensearch => ("OpenSearch", "Self-hosted, Amazon or Serverless."),
        ResourceKind::Elasticsearch => ("Elasticsearch", "Self-hosted or Elastic Cloud."),
        ResourceKind::Rabbitmq => ("RabbitMQ", "Self-hosted or Amazon MQ."),
        ResourceKind::Kafka => ("Kafka", "Self-hosted or Amazon MSK."),
        ResourceKind::Web => ("Web app", "An internal site, opened in the browser."),
        ResourceKind::Tcp => ("TCP service", "Anything else that listens on a port."),
    }
}

/// `GET /console/setup`: what can be added.
pub async fn catalogue(State(state): State<AppState>, auth: Auth) -> Response {
    if let Err(r) = auth.admin() {
        return r;
    }
    let tiles = ResourceKind::ALL
        .into_iter()
        .map(|kind| {
            let (title, text) = about(kind);
            let (icon, kclass) = views::kind_icon(kind.as_str());
            Tile {
                id: kind.as_str(),
                title,
                text,
                icon,
                kclass,
            }
        })
        .collect();
    html(
        CataloguePage {
            chrome: chrome(&state, &auth, "resources"),
            tiles,
            clouds: limen_policy::discovery::Provider::ALL,
        }
        .render(),
    )
}

// ---- the steps -------------------------------------------------------------

pub struct FieldView {
    pub name: &'static str,
    pub label: &'static str,
    pub hint: &'static str,
    pub placeholder: &'static str,
    pub value: String,
    pub required: bool,
    /// `text`, `list`, `check` or `select`.
    pub input: &'static str,
    /// `(value, label, selected)`
    pub options: Vec<(&'static str, &'static str, bool)>,
    pub error: Option<String>,
}

pub struct StepLink {
    pub number: usize,
    pub title: &'static str,
    pub current: bool,
    pub done: bool,
}

pub struct WorkerChoice {
    pub id: String,
    pub name: Option<String>,
    pub labels: Vec<String>,
    pub connected: bool,
    pub matches: bool,
}

pub struct GrantView {
    pub who: &'static str,
    pub databases: bool,
}

#[derive(Template)]
#[template(path = "setup_step.html")]
#[allow(clippy::struct_excessive_bools)] // independent facts for one page
struct StepPage {
    chrome: Chrome,
    kind: &'static str,
    title: &'static str,
    icon: &'static str,
    kclass: &'static str,
    step: &'static str,
    step_title: &'static str,
    steps: Vec<StepLink>,
    back: Option<&'static str>,
    next: Option<&'static str>,
    /// The resource being edited, or empty.
    edit: String,
    edit_path: String,
    answers: Answers,
    /// Answers given on other steps.
    hidden: Vec<(String, String)>,
    /// Problems by field; the empty name is the whole form.
    problems: BTreeMap<String, String>,
    fields: Vec<FieldView>,
    workers: Vec<WorkerChoice>,
    matching: usize,
    blocks: Vec<prepare::Block>,
    roles: Vec<RoleAccess>,
    who_can: Vec<WhoRow>,
    grant: Option<GrantView>,
    new_role: bool,
    yaml: String,
    preview: Option<DryRun>,
}

impl StepPage {
    fn answer(&self, name: &str) -> &str {
        self.answers.get(name).map_or("", String::as_str)
    }

    fn problem(&self, name: &str) -> Option<&String> {
        self.problems.get(name)
    }
}

/// The document being edited, checked to be the console's.
async fn editing(
    state: &AppState,
    kind: ResourceKind,
    name: &str,
) -> Result<(Document, String), Response> {
    let not_found = || {
        error_page(
            StatusCode::NOT_FOUND,
            "Not found",
            "There is no such resource of this type.",
        )
    };
    let doc = state
        .policy
        .base()
        .policy
        .documents()
        .into_iter()
        .find(|d| matches!(d, Document::Resource(r) if r.metadata.name == name && r.spec.kinds().contains(&kind)))
        .ok_or_else(not_found)?;
    let heads = policy_store::heads(&state.db).await.map_err(|e| {
        tracing::error!(error = %e, "reading document owners");
        error_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Unavailable",
            "The console can't reach its database. Try again shortly.",
        )
    })?;
    let head = heads
        .get(&("resource".to_owned(), name.to_owned()))
        .ok_or_else(not_found)?;
    if head.owner != console_owner() {
        return Err(error_page(
            StatusCode::FORBIDDEN,
            "Managed elsewhere",
            &format!(
                "{} manages this resource: change it there.",
                head.owner.describe()
            ),
        ));
    }
    Ok((doc, head.etag.clone()))
}

fn parse_kind(kind: &str) -> Result<ResourceKind, Response> {
    ResourceKind::ALL
        .into_iter()
        .find(|k| k.as_str() == kind)
        .ok_or_else(|| {
            error_page(
                StatusCode::NOT_FOUND,
                "Not found",
                "There is no such resource type.",
            )
        })
}

#[derive(Deserialize)]
pub struct StartQuery {
    edit: Option<String>,
}

/// `GET /console/setup/{kind}`: the first step, empty or filled in from the
/// resource named by `edit`.
pub async fn start(
    State(state): State<AppState>,
    auth: Auth,
    Path(kind): Path<String>,
    Query(q): Query<StartQuery>,
) -> Response {
    if let Err(r) = auth.admin() {
        return r;
    }
    let kind = match parse_kind(&kind) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let mut answers = Answers::new();
    let mut base = None;
    if let Some(name) = q.edit {
        let (doc, etag) = match editing(&state, kind, &name).await {
            Ok(found) => found,
            Err(r) => return r,
        };
        answers = fields::answers(kind, &doc);
        answers.insert("edit".into(), name);
        answers.insert("etag".into(), etag);
        base = Some(doc);
    }
    let setup = Setup {
        state: &state,
        auth: &auth,
        kind,
        answers,
        base,
    };
    setup.page(Step::Target, Problems::new()).await
}

/// `POST /console/setup/{kind}`: go to a step, or save. Every step before the
/// one asked for is checked again, and the first with a problem is shown.
pub async fn step(
    State(state): State<AppState>,
    auth: Auth,
    Path(kind): Path<String>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    if let Err(r) = auth.admin() {
        return r;
    }
    let console = match console(&state) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let field = |name: &str| {
        form.iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v.as_str())
    };
    if let Err(r) = auth.check_post(console, &headers, field("csrf")) {
        return r;
    }
    let kind = match parse_kind(&kind) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let known =
        |name: &str| COMMON.contains(&name) || fields::fields(kind).iter().any(|f| f.name == name);
    let answers: Answers = form
        .iter()
        .filter(|(k, v)| known(k) && v.len() <= MAX_ANSWER)
        // Browsers send CRLF from a textarea.
        .map(|(k, v)| (k.clone(), v.replace("\r\n", "\n")))
        .collect();
    let base = match answers.get("edit").filter(|n| !n.is_empty()) {
        Some(name) => match editing(&state, kind, name).await {
            Ok((doc, _)) => Some(doc),
            Err(r) => return r,
        },
        None => None,
    };
    let mut setup = Setup {
        state: &state,
        auth: &auth,
        kind,
        answers,
        base,
    };
    let go = field("go");
    if let Some(worker) = go.strip_prefix("use:") {
        return match setup.use_worker(worker).await {
            Ok(()) => setup.page(Step::Worker, Problems::new()).await,
            Err(r) => r,
        };
    }
    let save = go == "save";
    let wanted = if save {
        Step::Review
    } else {
        Step::parse(go).unwrap_or(Step::Target)
    };
    for earlier in Step::ALL.into_iter().filter(|s| *s < wanted) {
        let problems = setup.check(earlier);
        if !problems.is_empty() {
            return setup.page(earlier, problems).await;
        }
    }
    if save {
        return setup.save().await;
    }
    setup.page(wanted, Problems::new()).await
}

struct Setup<'a> {
    state: &'a AppState,
    auth: &'a Auth,
    kind: ResourceKind,
    answers: Answers,
    /// The document being edited.
    base: Option<Document>,
}

impl Setup<'_> {
    fn answer(&self, name: &str) -> &str {
        self.answers.get(name).map_or("", |v| v.trim())
    }

    fn resource(&self) -> Result<Document, Problems> {
        fields::resource(self.kind, &self.answers, self.base.as_ref())
    }

    fn exists(&self, kind: &str, name: &str) -> bool {
        self.state
            .policy
            .base()
            .policy
            .documents()
            .iter()
            .any(|d| d.kind() == kind && d.name() == name)
    }

    /// What is wrong with one step's answers.
    fn check(&self, step: Step) -> Problems {
        let name = self.answer("name");
        match step {
            Step::Target => {
                if self.base.is_some() && name != self.answer("edit") {
                    return vec![(
                        "name".into(),
                        "A resource can't be renamed: add a new one and delete this one.".into(),
                    )];
                }
                if self.base.is_none() && self.exists("resource", name) {
                    return vec![(
                        "name".into(),
                        "There is already a resource with this name.".into(),
                    )];
                }
                // The selector belongs to the next step.
                let mut answers = self.answers.clone();
                answers.remove("selector");
                fields::resource(self.kind, &answers, self.base.as_ref())
                    .err()
                    .unwrap_or_default()
            }
            Step::Worker => self.resource().err().unwrap_or_default(),
            Step::Access => {
                let role = self.answer("role_name");
                if self.answer("role_mode") == "new" && self.exists("role", role) {
                    return vec![(
                        "role_name".into(),
                        "There is already a role with this name.".into(),
                    )];
                }
                fields::role(self.kind, &self.answers)
                    .err()
                    .unwrap_or_default()
            }
            Step::Prepare | Step::Review => Problems::new(),
        }
    }

    /// Fill the selector with the labels of an enrolled worker.
    async fn use_worker(&mut self, id: &str) -> Result<(), Response> {
        let (components, _) = crate::db::list_components(&self.state.db)
            .await
            .map_err(|e| db_error("listing components", &e))?;
        if let Some(worker) = components
            .iter()
            .find(|c| c.kind == "worker" && c.id == id && c.revoked_at.is_none())
        {
            self.answers
                .insert("selector".into(), label_lines(&worker.labels).join("\n"));
        }
        Ok(())
    }

    /// The documents to write: the resource, and the new role if asked for.
    fn documents(&self) -> Result<Vec<Document>, String> {
        let text = |p: Problems| {
            p.into_iter()
                .map(|(_, why)| why)
                .collect::<Vec<_>>()
                .join(" ")
        };
        let mut out = vec![self.resource().map_err(text)?];
        out.extend(fields::role(self.kind, &self.answers).map_err(text)?);
        Ok(out)
    }

    fn changes(&self) -> Result<Vec<Change>, String> {
        self.documents()?
            .iter()
            .map(|doc| {
                let input = Input::document(doc).map_err(|e| e.to_string())?;
                let owner = console_owner();
                Ok(
                    if self.base.is_some() && matches!(doc, Document::Resource(_)) {
                        Change::Update {
                            owner,
                            input,
                            // The one read when editing began, so someone
                            // else's change in between is not overwritten.
                            etag: self.answer("etag").to_owned(),
                        }
                    } else {
                        Change::Create { owner, input }
                    },
                )
            })
            .collect()
    }

    async fn save(&self) -> Response {
        let result = match self.changes() {
            Ok(changes) => policy_edit::write(self.state, self.auth, changes).await,
            Err(e) => Err(e),
        };
        match result {
            Ok(done @ Done::Held(_)) => {
                Redirect::to(&format!("/console/policy?done={}", done.code())).into_response()
            }
            Ok(done) => Redirect::to(&format!(
                "/console/resources/{}?done={}",
                views::path_segment(self.answer("name")),
                done.code()
            ))
            .into_response(),
            Err(message) => {
                self.page(Step::Review, vec![(String::new(), message)])
                    .await
            }
        }
    }

    /// The policy as it would be with this resource, to see who it opens to.
    fn with_resource(&self) -> Option<Policy> {
        let doc = self.resource().ok()?;
        let mut docs: Vec<Document> = self
            .state
            .policy
            .base()
            .policy
            .documents()
            .into_iter()
            .filter(|d| (d.kind(), d.name()) != (doc.kind(), doc.name()))
            .collect();
        docs.push(doc);
        Policy::from_documents(docs).ok()
    }

    fn field_views(&self, problems: &BTreeMap<String, String>) -> Vec<FieldView> {
        fields::fields(self.kind)
            .iter()
            .map(|f| {
                let value = self.answers.get(f.name).cloned().unwrap_or_default();
                let (input, options) = match f.input {
                    fields::Input::Text => ("text", &[][..]),
                    fields::Input::List => ("list", &[][..]),
                    fields::Input::Check => ("check", &[][..]),
                    fields::Input::Choice(o) | fields::Input::Flag(o) => ("select", o),
                };
                FieldView {
                    name: f.name,
                    label: f.label,
                    hint: f.hint,
                    placeholder: f.placeholder,
                    options: options
                        .iter()
                        .map(|(v, label)| (*v, *label, *v == value))
                        .collect(),
                    value,
                    required: f.required,
                    input,
                    error: problems.get(f.name).cloned(),
                }
            })
            .collect()
    }

    async fn page(&self, step: Step, problems: Problems) -> Response {
        let mut problems: BTreeMap<String, String> = problems.into_iter().collect();
        let (title, _) = about(self.kind);
        let (icon, kclass) = views::kind_icon(self.kind.as_str());
        let mut workers = Vec::new();
        let mut matching = 0;
        if step == Step::Worker {
            let (components, tunnels) = match crate::db::list_components(&self.state.db).await {
                Ok(found) => found,
                Err(e) => return db_error("listing components", &e),
            };
            let matches = fields::labels(self.answer("selector"))
                .ok()
                .and_then(|l| limen_core::labels::Labels::try_from(l).ok())
                .map(|selector| matching_workers(&components, &tunnels, &selector))
                .unwrap_or_default();
            matching = matches.iter().filter(|w| w.tunnels > 0).count();
            workers = components
                .iter()
                .filter(|c| c.kind == "worker" && c.revoked_at.is_none())
                .map(|c| WorkerChoice {
                    id: c.id.clone(),
                    name: c.name.clone(),
                    labels: label_lines(&c.labels),
                    connected: tunnels.iter().any(|t| t.worker_id == c.id),
                    matches: matches.iter().any(|m| m.id == c.id),
                })
                .collect();
            workers.sort_by_key(|w| !w.connected);
        }
        let blocks = if step == Step::Prepare {
            match self.state.cas.ssh_user.public_key_openssh() {
                Ok(ca) => prepare::steps(
                    self.kind,
                    &self.answers,
                    &ca,
                    fields::other_cloud(self.kind, self.base.as_ref()),
                ),
                Err(e) => {
                    tracing::error!(error = %e, "reading the SSH user CA's public key");
                    return error_page(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Unavailable",
                        "Limen couldn't read its SSH CA key. Try again shortly.",
                    );
                }
            }
        } else {
            Vec::new()
        };
        let mut answers = self.answers.clone();
        let (mut roles, mut who_can) = (Vec::new(), Vec::new());
        if step == Step::Access {
            let name = self.answer("name");
            if let Some(policy) = self.with_resource() {
                roles = access_roles(&policy, name);
                who_can = who_can_rows(&policy, name);
            }
            if self.answer("role_name").is_empty() && !problems.contains_key("role_name") {
                answers.insert("role_name".into(), format!("{name}-users"));
            }
        }
        // With nothing opening it yet, a new role is the likely answer.
        let new_role = match self.answer("role_mode") {
            "" => roles.is_empty(),
            mode => mode == "new",
        };
        let (mut yaml, mut preview) = (String::new(), None);
        if step == Step::Review {
            match self.documents().and_then(|docs| {
                docs.iter()
                    .map(|d| serde_saphyr::to_string(d).map_err(|e| e.to_string()))
                    .collect::<Result<Vec<_>, _>>()
            }) {
                Ok(parts) => yaml = parts.join("---\n"),
                Err(e) => {
                    problems.insert(String::new(), e);
                }
            }
            match self.changes() {
                Ok(changes) => match policy_edit::dry_run(self.state, self.auth, changes).await {
                    Ok(outcome) => preview = Some(policy_edit::dry_run_view(&outcome, None)),
                    Err(e) => {
                        problems.entry(String::new()).or_insert(e);
                    }
                },
                Err(e) => {
                    problems.entry(String::new()).or_insert(e);
                }
            }
        }
        html(
            StepPage {
                chrome: chrome(self.state, self.auth, "resources"),
                kind: self.kind.as_str(),
                title,
                icon,
                kclass,
                step: step.id(),
                step_title: step.title(),
                steps: Step::ALL
                    .into_iter()
                    .zip(1..)
                    .map(|(s, number)| StepLink {
                        number,
                        title: s.title(),
                        current: s == step,
                        done: s < step,
                    })
                    .collect(),
                back: step.before().map(Step::id),
                next: step.after().map(Step::id),
                edit: self.answer("edit").to_owned(),
                edit_path: views::path_segment(self.answer("edit")),
                hidden: answers
                    .iter()
                    .filter(|(k, _)| !step.shows(k))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                fields: if step == Step::Target {
                    self.field_views(&problems)
                } else {
                    Vec::new()
                },
                answers,
                problems,
                workers,
                matching,
                blocks,
                roles,
                who_can,
                grant: fields::grant(self.kind)
                    .map(|(_, _, who, databases)| GrantView { who, databases }),
                new_role,
                yaml,
                preview,
            }
            .render(),
        )
    }
}

/// `key=value` for each label a selector can match.
fn label_lines(labels: &serde_json::Value) -> Vec<String> {
    let labels: BTreeMap<String, String> =
        serde_json::from_value(labels.clone()).unwrap_or_default();
    labels
        .iter()
        .filter(|(k, _)| *k != NAME_LABEL)
        .map(|(k, v)| format!("{k}={v}"))
        .collect()
}
