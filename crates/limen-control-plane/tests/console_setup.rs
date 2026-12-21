//! Guided resource setup and the connection test (ADR-0059): every resource type goes from an
//! empty form to a saved document, and a test is asked for, taken by a worker that may serve the
//! resource, and answered. Set `LIMEN_TEST_DATABASE_URL` to run them.

#![allow(clippy::large_futures)]

mod common;

use std::fmt::Write as _;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{Harness, csr, forwarded, new_key};
use limen_audit::EventKind;
use limen_control_plane::console;
use limen_control_plane::console::store::{ConsoleSession, create_console_session};
use limen_core::resource::ResourceKind;
use limen_proto::v1::admin_client::AdminClient;
use limen_proto::v1::connection_tests_client::ConnectionTestsClient;
use limen_proto::v1::enrollment_client::EnrollmentClient;
use limen_proto::v1::{
    ClaimConnectionTestsRequest, ConnectionTestOutcome, CreateJoinTokenRequest, EnrollRequest,
    ReportConnectionTestRequest,
};
use limen_tunnel::tls::Identity;
use tower::ServiceExt as _;

const ADMIN: &str = "test-console-token-setup-admin";
const DEV: &str = "test-console-token-setup-dev";
const ORIGIN: &str = "https://console.test";
const HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAkWE808+SBJ5tbkLTrbcpmj4Qg2UvqRG/CYJgBwP1S";

fn get(uri: &str, token: &str, proxy: &Identity) -> Request<Body> {
    let mut request = Request::builder()
        .header(limen_proto::relay::FORWARDED, "1")
        .uri(uri)
        .header("cookie", format!("{}={token}", console::SESSION_COOKIE))
        .header("sec-fetch-site", "same-origin")
        .body(Body::empty())
        .expect("request");
    request.extensions_mut().insert(limen_tunnel::PeerInfo {
        remote_addr: None,
        server_name: None,
        client_certs: proxy.certs.clone(),
    });
    request
}

fn post(uri: &str, token: &str, form: &str, origin: bool, proxy: &Identity) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .header(limen_proto::relay::FORWARDED, "1")
        .uri(uri)
        .header("cookie", format!("{}={token}", console::SESSION_COOKIE))
        .header("sec-fetch-site", "same-origin")
        .header("content-type", "application/x-www-form-urlencoded");
    if origin {
        b = b.header("origin", ORIGIN);
    }
    let mut request = b.body(Body::from(form.to_owned())).expect("request");
    request.extensions_mut().insert(limen_tunnel::PeerInfo {
        remote_addr: None,
        server_name: None,
        client_certs: proxy.certs.clone(),
    });
    request
}

async fn session(h: &Harness, token: &str, user: &str, roles: &[&str]) {
    create_console_session(
        &h.state.db,
        &console::hash(token),
        &ConsoleSession {
            username: user.into(),
            roles: roles.iter().map(|r| (*r).to_owned()).collect(),
            login_id: format!("l-{user}"),
            csrf: "c".into(),
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::hours(1),
        },
    )
    .await
    .expect("session");
}

struct Fixture {
    h: Harness,
    proxy: Identity,
}

struct Reply {
    status: StatusCode,
    location: String,
    body: String,
}

impl Fixture {
    async fn start() -> Option<Self> {
        let h = Harness::start_with(&[
            format!("--console-public-url={ORIGIN}"),
            "--console-oidc-client-secret=s3cr3t".to_owned(),
        ])
        .await?;
        session(&h, ADMIN, "root", &[limen_core::identity::ADMIN_ROLE]).await;
        session(&h, DEV, "dana", &["dev"]).await;
        let (_, proxy) = h.enroll_proxy().await;
        Some(Self { h, proxy })
    }

    async fn send(&self, request: Request<Body>) -> Reply {
        let response = console::router(self.h.state.clone())
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let location = response
            .headers()
            .get("location")
            .map(|l| l.to_str().expect("text").to_owned())
            .unwrap_or_default();
        let bytes = axum::body::to_bytes(response.into_body(), 4 << 20)
            .await
            .expect("body");
        Reply {
            status,
            location,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    async fn get(&self, uri: &str, token: &str) -> Reply {
        self.send(get(uri, token, &self.proxy)).await
    }

    async fn post(&self, uri: &str, token: &str, fields: &[(&str, &str)], origin: bool) -> Reply {
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        self.send(post(uri, token, &form, origin, &self.proxy))
            .await
    }

    /// Send a page's own form back with `typed` filled in, and press `go`.
    async fn press(&self, kind: &str, page: &str, typed: &[(&str, &str)], go: &str) -> Reply {
        let mut fields = hidden(page);
        fields.extend(
            typed
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
        );
        fields.push(("go".into(), go.into()));
        let fields: Vec<(&str, &str)> = fields
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        self.post(&format!("/console/setup/{kind}"), ADMIN, &fields, true)
            .await
    }

    /// Add an SSH resource through the guide.
    async fn add_ssh(&self, name: &str) {
        let first = self.get("/console/setup/ssh?on=self", ADMIN).await;
        let typed = [
            ("name", name),
            ("address", "web-1.internal:22"),
            ("host_key", HOST_KEY),
            ("selector", "pool=dev"),
            ("role_mode", "none"),
        ];
        let saved = self.press("ssh", &first.body, &typed, "save").await;
        assert_eq!(saved.status, StatusCode::SEE_OTHER, "{}", saved.body);
    }

    /// Enroll a worker with `pool=<pool>`.
    async fn worker(&self, pool: &str) -> Identity {
        let (_, admin) = self
            .h
            .login(limen_testkit::users::ADMIN, &["admins"])
            .await
            .expect("admin");
        let channel = self.h.channel(Some(self.proxy.clone()));
        let token = AdminClient::new(channel.clone())
            .create_join_token(forwarded(
                CreateJoinTokenRequest {
                    kind: "worker".into(),
                    ttl_seconds: 300,
                    labels: [("pool".to_owned(), pool.to_owned())].into(),
                    dns_names: vec![],
                    name: String::new(),
                },
                Some(&admin),
            ))
            .await
            .expect("token")
            .into_inner()
            .token;
        let key = new_key();
        let resp = EnrollmentClient::new(channel)
            .enroll(forwarded(
                EnrollRequest {
                    join_token: token,
                    csr_der: csr(&key),
                    kind: "worker".into(),
                    dns_names: vec![],
                    name: String::new(),
                },
                None,
            ))
            .await
            .expect("enroll")
            .into_inner();
        Identity::from_pem(&resp.cert_pem, &key.serialize_pem()).expect("identity")
    }

    fn tests(
        &self,
        identity: &Identity,
    ) -> ConnectionTestsClient<limen_tunnel::connect::TracedChannel> {
        ConnectionTestsClient::new(self.h.channel(Some(identity.clone())))
    }

    async fn claim(&self, worker: &Identity) -> Vec<limen_proto::v1::ConnectionTest> {
        self.tests(worker)
            .claim(ClaimConnectionTestsRequest {})
            .await
            .expect("claim")
            .into_inner()
            .tests
    }
}

/// The hidden fields of the setup form, as a browser would send them back.
fn hidden(page: &str) -> Vec<(String, String)> {
    let start = page.find("setup-form").expect("the form");
    page[start..]
        .split("<input type=\"hidden\" name=\"")
        .skip(1)
        .map(|rest| {
            let (name, rest) = rest.split_once("\" value=\"").expect("a value");
            let value = rest.split('"').next().expect("value");
            let value = value
                .replace("&#34;", "\"")
                .replace("&#39;", "'")
                .replace("&#60;", "<")
                .replace("&#62;", ">")
                .replace("&#38;", "&");
            (name.to_owned(), value)
        })
        .collect()
}

/// Save a page for the browser checks (`tests/console-pages`, runbook: console) when
/// `LIMEN_TEST_SAVE_PAGES` names a directory. These steps answer a POST, so a snapshot of a
/// running stack can't hold them.
fn save_page(path: &str, body: &str) {
    let Ok(root) = std::env::var("LIMEN_TEST_SAVE_PAGES") else {
        return;
    };
    let dir = std::path::Path::new(&root).join("console").join(path);
    std::fs::create_dir_all(&dir).expect("directory");
    let body = body.replace(
        "name=\"csrf\" value=\"c\"",
        "name=\"csrf\" value=\"fixture\"",
    );
    std::fs::write(dir.join("index.html"), format!("{}\n", body.trim_end())).expect("page");
}

/// One form with every sort of field is enough to check the markup.
fn save_step(kind: ResourceKind, place: &str, step: &str, body: &str) {
    if kind == ResourceKind::Postgres && place == "gcp" {
        save_page(&format!("setup/{step}"), body);
    }
}

/// The places each type can run in, as the pages name them.
fn places(kind: ResourceKind) -> &'static [&'static str] {
    use ResourceKind as K;
    match kind {
        K::Ssh | K::Postgres | K::Mysql | K::Redis | K::Kubernetes | K::Kafka => {
            &["self", "aws", "gcp", "azure"]
        }
        K::Mongodb | K::Opensearch | K::Rabbitmq => &["self", "aws"],
        K::Redshift => &["aws"],
        K::Elasticsearch | K::Web | K::Tcp => &["self"],
    }
}

const GCP_IDS: &str = "limen_read = limen-read@acme-prod.iam.gserviceaccount.com";
const AZURE_IDS: &str =
    "limen_read = 0a1b2c3d-0000-1111-2222-333344445555 0a1b2c3d-0000-1111-2222-333344445556";

/// What someone types on the first step for each type and place, with the
/// login that place offers first.
fn typed(kind: ResourceKind, place: &str) -> Vec<(&'static str, &'static str)> {
    let mut out = match kind {
        ResourceKind::Ssh => vec![("address", "web-1.internal:22"), ("host_key", HOST_KEY)],
        ResourceKind::Postgres | ResourceKind::Mysql => vec![
            ("endpoint", "db.internal:5432"),
            ("password_dir", "/etc/limen/db"),
            ("tls_ca_file", "/etc/limen/ca.pem"),
        ],
        ResourceKind::Redshift => vec![
            ("endpoint", "dw.internal:5439"),
            ("workgroup", "dw"),
            ("tls_ca_file", "/etc/limen/ca.pem"),
        ],
        ResourceKind::Redis => vec![("endpoint", "cache:6379"), ("cache_name", "cache")],
        ResourceKind::Kubernetes => vec![("cluster_name", "acme/place/staging")],
        ResourceKind::Mongodb => vec![
            ("endpoint", "mongo:27017"),
            ("credentials_dir", "/etc/limen/mongo"),
            ("tls_ca_file", "/etc/limen/ca.pem"),
        ],
        ResourceKind::Opensearch | ResourceKind::Elasticsearch => vec![("endpoint", "search:9200")],
        ResourceKind::Rabbitmq => vec![("endpoint", "rabbit:5671")],
        ResourceKind::Kafka if place == "azure" => {
            vec![("endpoint", "ns.servicebus.windows.net:9093")]
        }
        ResourceKind::Kafka => vec![("endpoint", "kafka:9093")],
        ResourceKind::Web => vec![
            ("address", "grafana:443"),
            ("host", "grafana.apps.example.com"),
            ("tls_ca_file", "/etc/limen/ca.pem"),
        ],
        ResourceKind::Tcp => vec![("address", "cache:9000")],
    };
    match place {
        "aws" => out.push(("region", "eu-west-1")),
        "gcp" => out.push(("identities", GCP_IDS)),
        "azure" => out.push(("identities", AZURE_IDS)),
        _ => {}
    }
    out
}

#[tokio::test]
async fn every_type_goes_from_an_empty_form_to_a_saved_resource_role_and_group() {
    let Some(f) = Fixture::start().await else {
        return;
    };
    let catalogue = f.get("/console/setup", ADMIN).await;
    save_page("setup", &catalogue.body);
    for cloud in ["aws", "gcp", "azure"] {
        assert!(
            catalogue
                .body
                .contains(&format!("href=\"/console/clouds/connect?cloud={cloud}\"")),
            "the catalogue opens Connect a cloud account for {cloud}"
        );
    }
    assert_eq!(
        f.get("/console/setup/redshift?on=gcp", ADMIN).await.status,
        StatusCode::NOT_FOUND,
        "only where Limen can reach it"
    );
    // A person may save only so many times a minute, so a few types each.
    for kinds in ResourceKind::ALL.chunks(4) {
        let f = Fixture::start().await.expect("a second one");
        f.worker("dev").await;
        for kind in kinds {
            offered(&f, &catalogue.body, *kind).await;
            for place in places(*kind) {
                guide_one(&f, *kind, place).await;
            }
        }
    }
}

/// The catalogue has the type, and asks where it runs if that is a question.
async fn offered(f: &Fixture, catalogue: &str, kind: ResourceKind) {
    let id = kind.as_str();
    assert!(
        catalogue.contains(&format!("href=\"/console/setup/{id}\"")),
        "{id} is in the catalogue"
    );
    let start = f.get(&format!("/console/setup/{id}"), ADMIN).await;
    let offered = ["self", "aws", "gcp", "azure"]
        .into_iter()
        .filter(|on| {
            start
                .body
                .contains(&format!("/console/setup/{id}?on={on}\""))
        })
        .collect::<Vec<_>>();
    match places(kind) {
        // Nothing to choose: the form itself.
        [_] => assert!(start.body.contains("setup-form"), "{id}"),
        all => assert_eq!(offered, all, "{id}"),
    }
    if kind == ResourceKind::Postgres {
        save_page("setup/place", &start.body);
    }
}

/// Every step of one form, then what was stored.
async fn guide_one(f: &Fixture, kind: ResourceKind, place: &str) {
    let id = kind.as_str();
    let what = format!("{id} on {place}");
    let name = format!("guided-{id}-{place}");
    let role = format!("{name}-users");
    let mut first = typed(kind, place);
    first.extend([("name", name.as_str()), ("labels", "env=guided")]);
    let page = f
        .get(&format!("/console/setup/{id}?on={place}"), ADMIN)
        .await;
    assert_eq!(page.status, StatusCode::OK, "{what}");
    save_step(kind, place, "target", &page.body);
    let page = f.press(id, &page.body, &first, "worker").await;
    save_step(kind, place, "worker", &page.body);
    assert!(
        page.body.contains("name=\"selector\""),
        "{what}: {}",
        page.body
    );
    let page = f
        .press(id, &page.body, &[("selector", "pool=dev")], "prepare")
        .await;
    assert!(page.body.contains("setup-blocks"), "{what}: {}", page.body);
    save_step(kind, place, "prepare", &page.body);
    let page = f.press(id, &page.body, &[], "access").await;
    assert!(
        page.body.contains("name=\"role_mode\""),
        "{what}: {}",
        page.body
    );
    save_step(kind, place, "access", &page.body);
    let access = [
        ("role_mode", "new"),
        ("role_name", role.as_str()),
        ("role_as", "limen_read"),
        ("role_groups", "guided-people\r\nCN=ops,OU=eng"),
    ];
    let page = f.press(id, &page.body, &access, "review").await;
    assert!(
        page.body.contains("What saving this would do") && page.body.contains("value=\"save\""),
        "{what}: {}",
        page.body
    );
    save_step(kind, place, "review", &page.body);
    assert!(
        f.h.state.policy.base().policy.resource(&name).is_none(),
        "{what}: nothing is stored before Save"
    );
    let saved = f.press(id, &page.body, &[], "save").await;
    assert_eq!(
        saved.status,
        StatusCode::SEE_OTHER,
        "{what}: {}",
        saved.body
    );
    assert!(
        saved
            .location
            .starts_with(&format!("/console/resources/{name}?done=applied-")),
        "{what}: {}",
        saved.location
    );
    let policy = f.h.state.policy.base().policy.clone();
    let stored = policy.resource(&name).expect("stored");
    assert_eq!(stored.spec.kinds(), vec![kind]);
    assert!(
        policy
            .accessible(std::slice::from_ref(&role))
            .iter()
            .any(|r| r.name == name),
        "{what}: the role opens it"
    );
    for group in ["guided-people", "CN=ops,OU=eng"] {
        assert!(
            policy.roles_for_groups([group], &[]).contains(&role),
            "{what}: {group} holds the role"
        );
    }
    assert_eq!(f.get(&saved.location, ADMIN).await.status, StatusCode::OK);
}

#[tokio::test]
async fn cloud_identities_are_edited_in_the_form_and_a_resource_can_move() {
    let Some(f) = Fixture::start().await else {
        return;
    };
    let first = f.get("/console/setup/postgres?on=gcp", ADMIN).await;
    let mut answers = typed(ResourceKind::Postgres, "gcp");
    answers.extend([("name", "orders"), ("role_mode", "none")]);
    let saved = f.press("postgres", &first.body, &answers, "save").await;
    assert_eq!(saved.status, StatusCode::SEE_OTHER, "{}", saved.body);
    let stored = || {
        let policy = f.h.state.policy.base().policy.clone();
        let doc = policy.resource("orders").expect("stored").clone();
        doc.spec.postgres.expect("postgres")
    };
    assert_eq!(stored().identities.len(), 1);
    let form = f.get("/console/setup/postgres?edit=orders", ADMIN).await;
    assert!(
        form.body.contains("Google Cloud") && form.body.contains("limen-read@acme-prod"),
        "{}",
        form.body
    );
    let choose = f
        .get("/console/setup/postgres?edit=orders&on=choose", ADMIN)
        .await;
    assert!(
        choose.body.contains("edit=orders&amp;on=azure"),
        "{}",
        choose.body
    );
    let moved = f
        .get("/console/setup/postgres?edit=orders&on=azure", ADMIN)
        .await;
    assert!(
        !moved.body.contains("limen-read@acme-prod"),
        "the old cloud's accounts aren't offered"
    );
    let mut answers = typed(ResourceKind::Postgres, "azure");
    answers.extend([("name", "orders"), ("role_mode", "none")]);
    let saved = f.press("postgres", &moved.body, &answers, "save").await;
    assert_eq!(saved.status, StatusCode::SEE_OTHER, "{}", saved.body);
    let id = &stored().identities["limen_read"];
    assert!(id.service_account.is_none() && id.client_id.is_some());
}

#[tokio::test]
async fn every_mistake_on_a_step_shows_at_once_and_a_taken_mapping_is_refused() {
    let Some(f) = Fixture::start().await else {
        return;
    };
    f.add_ssh("web-1").await;
    let first = f.get("/console/setup/ssh?on=aws", ADMIN).await;
    assert!(first.body.contains("limen.io/source=ec2"), "prefilled");
    let bad = [
        ("name", "web-1"),
        ("address", "web-1"),
        ("host_key", "nope"),
        ("labels", "env"),
    ];
    let page = f.press("ssh", &first.body, &bad, "worker").await;
    for text in [
        "already a resource with this name",
        "Write it as host:port",
        "not an SSH public key",
        "must be written key=value",
    ] {
        assert!(page.body.contains(text), "{text}: {}", page.body);
    }
    // *Check* on the Worker step counts, or says what is wrong.
    f.worker("dev").await;
    let good = [
        ("name", "web-2"),
        ("address", "web-2:22"),
        ("host_key", HOST_KEY),
    ];
    let worker = f.press("ssh", &first.body, &good, "worker").await;
    let wrong = f
        .press("ssh", &worker.body, &[("selector", "pool")], "worker")
        .await;
    assert!(
        wrong.body.contains("must be written key=value")
            && wrong.body.contains("name=\"selector\""),
        "{}",
        wrong.body
    );
    // A role mapping's name can be taken while the role's is free.
    let access = |name: &'static str, role: &'static str| {
        [
            ("name", name),
            ("address", "web-2:22"),
            ("host_key", HOST_KEY),
            ("role_mode", "new"),
            ("role_name", role),
            ("role_as", "ops"),
            ("role_groups", "ops"),
        ]
    };
    let saved = f
        .press("ssh", &first.body, &access("web-2", "ops-ssh"), "save")
        .await;
    assert_eq!(saved.status, StatusCode::SEE_OTHER, "{}", saved.body);
    let again = f
        .press("ssh", &first.body, &access("web-3", "ops-ssh"), "save")
        .await;
    assert!(
        again.body.contains("already a role with this name")
            && again.body.contains("already a role mapping"),
        "{}",
        again.body
    );
    assert!(f.h.state.policy.base().policy.resource("web-3").is_none());
}

#[tokio::test]
async fn a_bad_answer_comes_back_marked_and_nothing_is_saved() {
    let Some(f) = Fixture::start().await else {
        return;
    };
    let first = f.get("/console/setup/ssh?on=self", ADMIN).await;
    let bad = [
        ("name", "web-1"),
        ("address", "web-1.internal"),
        ("description", "kept <b>"),
        ("host_key", HOST_KEY),
    ];
    // Jumping straight to Save checks every step too.
    for go in ["worker", "review", "save"] {
        let page = f.press("ssh", &first.body, &bad, go).await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(page.body.contains("role=\"alert\""), "{go}: {}", page.body);
        assert!(
            page.body.contains("name=\"address\""),
            "{go}: the first step"
        );
        assert!(!page.body.contains("kept <b>"), "escaped");
    }
    let refused = f
        .press(
            "ssh",
            &first.body,
            &[
                ("name", "web-1"),
                ("address", "web-1:22"),
                ("host_key", HOST_KEY),
                ("selector", "pool"),
            ],
            "save",
        )
        .await;
    assert!(refused.body.contains("must be written key=value"));
    assert!(f.h.state.policy.base().policy.resource("web-1").is_none());

    f.add_ssh("web-1").await;
    let again = f
        .press(
            "ssh",
            &first.body,
            &[
                ("name", "web-1"),
                ("address", "other:22"),
                ("host_key", HOST_KEY),
            ],
            "worker",
        )
        .await;
    assert!(again.body.contains("already a resource with this name"));
    assert_eq!(
        f.get("/console/setup/nothing", ADMIN).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn editing_is_for_what_the_console_owns_and_never_overwrites_a_newer_change() {
    let Some(f) = Fixture::start().await else {
        return;
    };
    f.add_ssh("web-1").await;
    let detail = f.get("/console/resources/web-1", ADMIN).await;
    assert!(detail.body.contains("/console/setup/ssh?edit=web-1"));
    let form = f.get("/console/setup/ssh?edit=web-1", ADMIN).await;
    assert!(form.body.contains("web-1.internal:22"), "filled in");
    let change = |address| {
        [
            ("name", "web-1"),
            ("address", address),
            ("host_key", HOST_KEY),
            ("role_mode", "none"),
        ]
    };
    let saved = f.press("ssh", &form.body, &change("new:22"), "save").await;
    assert_eq!(saved.status, StatusCode::SEE_OTHER, "{}", saved.body);
    let address = || {
        let policy = f.h.state.policy.base().policy.clone();
        let spec = &policy.resource("web-1").expect("stored").spec;
        assert!(
            spec.worker_selector.get("pool").is_some(),
            "the selector is kept"
        );
        spec.ssh.as_ref().expect("ssh").address.clone()
    };
    assert_eq!(address(), "new:22");
    // The same form again: its etag is old now.
    let stale = f
        .press("ssh", &form.body, &change("stale:22"), "save")
        .await;
    assert_eq!(stale.status, StatusCode::OK);
    assert!(
        stale.body.contains("changed since it was read"),
        "{}",
        stale.body
    );
    assert_eq!(address(), "new:22");
    // Renaming through the form is refused.
    let mut renamed = change("new:22");
    renamed[0].1 = "web-2";
    let page = f.press("ssh", &form.body, &renamed, "save").await;
    assert!(page.body.contains("be renamed"), "{}", page.body);

    // A document someone else manages stays read-only, also for a forged form.
    sqlx::query("UPDATE policy_document_heads SET channel = 'git' WHERE kind = 'resource'")
        .execute(&f.h.state.db)
        .await
        .expect("hand it to another owner");
    let fresh = f.get("/console/setup/ssh?edit=web-1", ADMIN).await;
    assert_eq!(fresh.status, StatusCode::FORBIDDEN);
    let forged = f
        .press("ssh", &form.body, &change("forged:22"), "save")
        .await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    assert!(
        !f.get("/console/resources/web-1", ADMIN)
            .await
            .body
            .contains("?edit=web-1")
    );
}

#[tokio::test]
async fn only_admins_from_the_console_itself_may_set_up_or_test() {
    let Some(f) = Fixture::start().await else {
        return;
    };
    f.add_ssh("web-1").await;
    let tests = || async {
        let kinds = f.h.audit_kinds().await;
        kinds
            .into_iter()
            .filter(|k| *k == EventKind::ResourceTest)
            .count()
    };
    // Saving it asked for one.
    let before = tests().await;
    assert_eq!(before, 1);
    for uri in ["/console/setup", "/console/setup/ssh"] {
        assert_eq!(f.get(uri, DEV).await.status, StatusCode::FORBIDDEN, "{uri}");
    }
    for uri in ["/console/setup/ssh", "/console/resources/web-1/test"] {
        let ok = [("csrf", "c"), ("go", "target")];
        let refused = [
            f.post(uri, DEV, &ok, true).await,
            f.post(uri, ADMIN, &ok, false).await,
            f.post(uri, ADMIN, &[("csrf", "wrong"), ("go", "target")], true)
                .await,
        ];
        for r in refused {
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{uri}");
        }
    }
    assert_eq!(tests().await, before, "a refused request tests nothing");
    let unknown = f
        .post(
            "/console/resources/nope/test",
            ADMIN,
            &[("csrf", "c")],
            true,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_test_goes_to_one_worker_that_may_serve_it_and_only_it_answers() {
    let Some(f) = Fixture::start().await else {
        return;
    };
    f.add_ssh("web-1").await;
    let (right, twin, wrong) = (
        f.worker("dev").await,
        f.worker("dev").await,
        f.worker("prod").await,
    );
    let uri = "/console/resources/web-1/test";
    let asked = f.post(uri, ADMIN, &[("csrf", "c")], true).await;
    assert_eq!(asked.location, "/console/resources/web-1#test");
    // Saving started the test, and each click joins it.
    f.post(uri, ADMIN, &[("csrf", "c")], true).await;
    let audited = || async {
        f.h.audit_kinds()
            .await
            .into_iter()
            .filter(|k| *k == EventKind::ResourceTest)
            .count()
    };
    assert_eq!(audited().await, 1, "one test, one event");
    let page = f.get("/console/resources/web-1", ADMIN).await;
    assert!(page.body.contains(">testing</span>"), "{}", page.body);

    assert!(f.claim(&wrong).await.is_empty(), "its labels don't match");
    let taken = f.claim(&right).await;
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].resource, "web-1");
    assert!(f.claim(&twin).await.is_empty(), "taken once");
    let answer = |outcome: ConnectionTestOutcome| ReportConnectionTestRequest {
        id: taken[0].id.clone(),
        outcome: outcome.into(),
    };
    // Another worker's answer, and a second one, change nothing.
    for (who, outcome) in [
        (&wrong, ConnectionTestOutcome::Passed),
        (&right, ConnectionTestOutcome::HostKeyMismatch),
        (&right, ConnectionTestOutcome::Passed),
    ] {
        f.tests(who).report(answer(outcome)).await.expect("report");
    }
    let page = f.get("/console/resources/web-1", ADMIN).await;
    assert!(
        page.body.contains(">wrong host key</span>"),
        "{}",
        page.body
    );

    // Only workers may use the API.
    let refused = f
        .tests(&f.proxy)
        .claim(ClaimConnectionTestsRequest {})
        .await
        .expect_err("a proxy");
    assert_eq!(refused.code(), tonic::Code::PermissionDenied);
}

#[tokio::test]
async fn a_worker_that_lacks_a_setting_is_told_which_one() {
    let Some(f) = Fixture::start().await else {
        return;
    };
    let worker = f.worker("dev").await;
    let first = f.get("/console/setup/redis?on=self", ADMIN).await;
    let typed = [
        ("name", "cache"),
        ("endpoint", "cache:6379"),
        ("selector", "pool=dev"),
        ("role_mode", "none"),
    ];
    let saved = f.press("redis", &first.body, &typed, "save").await;
    assert!(saved.location.ends_with("#test"), "{}", saved.location);
    // Saving it asked for the test.
    let taken = f.claim(&worker).await;
    assert_eq!(taken.len(), 1);
    let report = ReportConnectionTestRequest {
        id: taken[0].id.clone(),
        outcome: ConnectionTestOutcome::WorkerNotSetUp.into(),
    };
    f.tests(&worker).report(report).await.expect("report");
    let page = f.get("/console/resources/cache", ADMIN).await;
    assert!(page.body.contains("LIMEN_REDIS_CA_FILE"), "{}", page.body);
}

#[tokio::test]
async fn a_test_nobody_takes_says_so_and_asking_is_limited() {
    let Some(f) = Fixture::start().await else {
        return;
    };
    f.add_ssh("web-1").await;
    let uri = "/console/resources/web-1/test";
    f.post(uri, ADMIN, &[("csrf", "c")], true).await;
    sqlx::query("UPDATE connection_tests SET requested_at = now() - interval '20 seconds'")
        .execute(&f.h.state.db)
        .await
        .expect("time passes");
    let page = f.get("/console/resources/web-1", ADMIN).await;
    assert!(page.body.contains(">no worker</span>"), "{}", page.body);
    let late = f.worker("dev").await;
    assert!(f.claim(&late).await.is_empty(), "too late to take it");
    // Asking again is a new test, not the one that is over.
    f.post(uri, ADMIN, &[("csrf", "c")], true).await;
    assert_eq!(f.claim(&late).await.len(), 1, "the new one is taken");

    sqlx::query(
        "INSERT INTO connection_tests (id, resource, policy_version, requested_by)
         SELECT gen_random_uuid(), 'other', 1, 'root' FROM generate_series(1, 20)",
    )
    .execute(&f.h.state.db)
    .await
    .expect("many tests");
    sqlx::query("UPDATE connection_tests SET finished_at = now() WHERE resource = 'web-1'")
        .execute(&f.h.state.db)
        .await
        .expect("the first is over");
    let limited = f.post(uri, ADMIN, &[("csrf", "c")], true).await;
    assert!(
        limited.body.contains("too many connection tests"),
        "{}",
        limited.body
    );
}

/// Accepted resources from all three clouds, labelled the way discovery labels them, beside
/// self-hosted ones: `(name, spec, source, region, account)`.
const FROM_CLOUDS: [(&str, &str, &str, &str, &str); 17] = [
    (
        "web-1",
        r#"ssh: { address: "10.27.171.149:22" }"#,
        "ec2",
        "eu-west-1",
        "123456789012",
    ),
    (
        "orders",
        r#"postgres: { endpoint: "orders.abcdefghij.eu-west-1.rds.amazonaws.com:5432", region: eu-west-1 }"#,
        "rds",
        "eu-west-1",
        "123456789012",
    ),
    (
        "billing",
        r#"mysql: { endpoint: "billing.abcdefghij.eu-west-1.rds.amazonaws.com:3306", region: eu-west-1 }"#,
        "rds",
        "eu-west-1",
        "123456789012",
    ),
    (
        "platform",
        "kubernetes: { cluster_name: platform }",
        "eks",
        "eu-west-1",
        "123456789012",
    ),
    (
        "sessions",
        r#"redis: { endpoint: "master.sessions.abcdef.euw1.cache.amazonaws.com:6379", cache_name: sessions, region: eu-west-1 }"#,
        "elasticache",
        "eu-west-1",
        "123456789012",
    ),
    (
        "europe-west1-b-web-eu",
        r#"ssh: { address: "10.20.0.4:22" }"#,
        "gce",
        "europe-west1",
        "acme-prod",
    ),
    (
        "orders-eu",
        r#"postgres: { cloud: gcp, endpoint: "orders-eu.a1b2.europe-west1.sql.goog:5432", iam_auth: false, password_dir: /etc/limen/passwords, region: europe-west1 }"#,
        "cloud_sql",
        "europe-west1",
        "acme-prod",
    ),
    (
        "europe-west1-apps",
        "kubernetes: { cluster_name: acme-prod/europe-west1/apps }",
        "gke",
        "europe-west1",
        "acme-prod",
    ),
    (
        "europe-west1-events",
        r#"kafka: { cloud: gcp, endpoint: "bootstrap.events.europe-west1.managedkafka.acme-prod.cloud.goog:9092", identities: { limen_read: { service_account: limen-read@acme-prod.iam.gserviceaccount.com } }, region: europe-west1 }"#,
        "managed_kafka",
        "europe-west1",
        "acme-prod",
    ),
    (
        "shop-api-1",
        r#"ssh: { address: "10.30.0.4:22" }"#,
        "azure_vm",
        "westeurope",
        "0a1b2c3d-0000-1111-2222-333344445555",
    ),
    (
        "postgres-shop-billing",
        r#"postgres: { cloud: azure, endpoint: "billing.postgres.database.azure.com:5432", identities: { limen_read: { client_id: 0a1b2c3d-0000-1111-2222-333344445557, object_id: 0a1b2c3d-0000-1111-2222-333344445558 } }, region: westeurope }"#,
        "azure_database",
        "westeurope",
        "0a1b2c3d-0000-1111-2222-333344445555",
    ),
    (
        "platform-main",
        "kubernetes: { cluster_name: 0a1b2c3d-0000-1111-2222-333344445555/platform/main }",
        "aks",
        "westeurope",
        "0a1b2c3d-0000-1111-2222-333344445555",
    ),
    (
        "redis-shop-sessions",
        r#"redis: { cloud: azure, endpoint: "sessions.redis.cache.windows.net:6380", identities: { limen_read: { client_id: 0a1b2c3d-0000-1111-2222-333344445557, object_id: 0a1b2c3d-0000-1111-2222-333344445558 } }, region: westeurope }"#,
        "azure_redis",
        "westeurope",
        "0a1b2c3d-0000-1111-2222-333344445555",
    ),
    (
        "shop-orders",
        r#"kafka: { cloud: azure, endpoint: "orders.servicebus.windows.net:9093", identities: { limen_read: { client_id: 0a1b2c3d-0000-1111-2222-333344445557, object_id: 0a1b2c3d-0000-1111-2222-333344445558 } }, region: westeurope }"#,
        "event_hubs",
        "westeurope",
        "0a1b2c3d-0000-1111-2222-333344445555",
    ),
    (
        "ledger",
        r#"mysql: { endpoint: "ledger.abcdefghij.eu-west-1.rds.amazonaws.com:3306", engine: mariadb, region: eu-west-1 }"#,
        "rds",
        "eu-west-1",
        "123456789012",
    ),
    (
        "warehouse",
        r#"redshift: { endpoint: "warehouse.abc.eu-west-1.redshift.amazonaws.com:5439", cluster_identifier: warehouse, region: eu-west-1 }"#,
        "redshift",
        "eu-west-1",
        "123456789012",
    ),
    (
        "europe-west1-carts",
        r#"redis: { cloud: gcp, endpoint: "10.0.0.5:6379", engine: valkey, iam_auth: false, region: europe-west1 }"#,
        "memorystore",
        "europe-west1",
        "acme-prod",
    ),
];

#[tokio::test]
async fn the_resources_list_shows_where_each_cloud_resource_is() {
    let Some(f) = Fixture::start().await else {
        return;
    };
    let mut yaml = String::from(
        "kind: resource\nversion: v1\nmetadata: { name: web-staging-1, labels: { env: staging, team: payments } }\nspec: { ssh: { address: \"sshd-target:22\" }, worker_selector: { pool: dev } }\n---\nkind: role\nversion: v1\nmetadata: { name: platform-oncall-engineers }\nspec:\n  allow:\n    - resources: { kind: [ssh], labels: { env: [prod, staging] } }\n      ssh: { logins: [ubuntu] }\n    - resources: { kind: [redis], labels: { env: [prod] } }\n      redis: { users: [read] }\n",
    );
    for (name, spec, source, region, account) in FROM_CLOUDS {
        write!(
            yaml,
            "---\nkind: resource\nversion: v1\nmetadata:\n  name: {name}\n  labels: {{ env: prod, limen.io/source: {source}, limen.io/region: {region}, limen.io/account: \"{account}\", limen.io/discovered: \"true\" }}\nspec:\n  {spec}\n  worker_selector: {{ pool: dev }}\n"
        )
        .expect("text");
    }
    f.h.set_policy(&[("clouds.yaml", &yaml)]);
    sqlx::query(
        "INSERT INTO audit_events (event_id, at, kind, username, summary)
         VALUES (gen_random_uuid(), now(), 'auth.denied', 'mallory', 'resource=web-1  reason=no role')",
    )
    .execute(&f.h.state.db)
    .await
    .expect("a refusal");
    let page = f.get("/console/resources", ADMIN).await;
    assert_eq!(page.status, StatusCode::OK);
    save_page("resources/clouds", &page.body);
    // The same list for someone who isn't an admin, who gets a command to copy instead.
    let token = "test-console-token-setup-oncall";
    session(&f.h, token, "olive", &["platform-oncall-engineers"]).await;
    let theirs = f.get("/console/resources", token).await;
    assert!(
        theirs.body.contains("limen ssh ubuntu@web-1"),
        "{}",
        theirs.body
    );
    save_page("resources/clouds-member", &theirs.body);
    // The service, its region, and the account in the tooltip; not Limen's own labels again.
    for text in [
        ">Virtual Machines<div class=\"cell-sub\" title=\"westeurope · 0a1b2c3d-0000-1111-2222-333344445555\">westeurope</div>",
        ">env=prod</a>",
        "<span class=\"muted\">Other</span>",
        "<div class=\"cell-sub\">valkey",
        "<div class=\"cell-sub\">mariadb",
        "#g-cache\"",
        "#g-db\"",
        "#g-k8s\"",
    ] {
        assert!(page.body.contains(text), "{text}: {}", page.body);
    }
    assert!(!page.body.contains("limen.io/"), "{}", page.body);
    // They still filter and search, and the resource's own page lists them.
    let found = f
        .get(
            "/console/resources?label=limen.io/account%3Dacme-prod",
            ADMIN,
        )
        .await
        .body;
    assert!(found.contains("/resources/orders-eu\"") && !found.contains("/resources/web-1\""));
    let found = f.get("/console/resources?q=westeurope", ADMIN).await.body;
    assert!(found.contains("/resources/shop-orders\"") && !found.contains("/resources/web-1\""));
    // By product too, though the kind stays redis.
    let found = f.get("/console/resources?q=valkey", ADMIN).await.body;
    assert!(
        found.contains("/resources/europe-west1-carts\"")
            && !found.contains("/resources/sessions\"")
    );
    let own = f
        .get("/console/resources/europe-west1-carts", ADMIN)
        .await
        .body;
    assert!(
        own.contains("#g-cache\"") && own.contains("<p class=\"sub\">valkey"),
        "{own}"
    );
    // The overview's list says the same, without Limen's own labels.
    let overview = f.get("/console/", token).await.body;
    for text in ["<div class=\"cell-sub\">valkey</div>", ">env=prod<"] {
        assert!(overview.contains(text), "{text}: {overview}");
    }
    assert!(!overview.contains("limen.io/"), "{overview}");
    let own = f.get("/console/resources/web-1", ADMIN).await.body;
    assert!(own.contains("limen.io/region=eu-west-1"), "{own}");
}
