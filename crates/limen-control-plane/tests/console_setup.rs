//! Guided resource setup and the connection test (ADR-0059): every resource type goes from an
//! empty form to a saved document, and a test is asked for, taken by a worker that may serve the
//! resource, and answered. Set `LIMEN_TEST_DATABASE_URL` to run them.

#![allow(clippy::large_futures)]

mod common;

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
        let first = self.get("/console/setup/ssh", ADMIN).await;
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
    let dir = std::path::Path::new(&root).join("console/setup").join(path);
    std::fs::create_dir_all(&dir).expect("directory");
    let body = body.replace(
        "name=\"csrf\" value=\"c\"",
        "name=\"csrf\" value=\"fixture\"",
    );
    std::fs::write(dir.join("index.html"), format!("{}\n", body.trim_end())).expect("page");
}

/// One type's steps are enough to check the markup.
fn save_step(kind: ResourceKind, step: &str, body: &str) {
    if kind == ResourceKind::Postgres {
        save_page(step, body);
    }
}

/// What someone types on the first step for each type.
fn typed(kind: ResourceKind) -> Vec<(&'static str, &'static str)> {
    match kind {
        ResourceKind::Ssh => vec![("address", "web-1.internal:22"), ("host_key", HOST_KEY)],
        ResourceKind::Postgres | ResourceKind::Mysql => vec![
            ("endpoint", "db.internal:5432"),
            ("iam_auth", "false"),
            ("password_dir", "/etc/limen/db"),
            ("tls_ca_file", "/etc/limen/ca.pem"),
        ],
        ResourceKind::Redshift => vec![
            ("endpoint", "dw.internal:5439"),
            ("iam_auth", "true"),
            ("region", "eu-west-1"),
            ("workgroup", "dw"),
            ("tls_ca_file", "/etc/limen/ca.pem"),
        ],
        ResourceKind::Redis => vec![("endpoint", "cache:6379"), ("iam_auth", "false")],
        ResourceKind::Kubernetes => vec![("cluster_name", "staging")],
        ResourceKind::Mongodb => vec![
            ("endpoint", "mongo:27017"),
            ("flavor", "standard"),
            ("auth", "scram"),
            ("credentials_dir", "/etc/limen/mongo"),
            ("tls_ca_file", "/etc/limen/ca.pem"),
        ],
        ResourceKind::Opensearch | ResourceKind::Elasticsearch => vec![("endpoint", "search:9200")],
        ResourceKind::Rabbitmq => vec![("endpoint", "rabbit:5671")],
        ResourceKind::Kafka => vec![("endpoint", "kafka:9093"), ("sasl", "")],
        ResourceKind::Web => vec![
            ("address", "grafana:443"),
            ("host", "grafana.apps.example.com"),
            ("tls_ca_file", "/etc/limen/ca.pem"),
        ],
        ResourceKind::Tcp => vec![("address", "cache:9000")],
    }
}

#[tokio::test]
async fn every_type_goes_from_an_empty_form_to_a_saved_resource_and_role() {
    let Some(f) = Fixture::start().await else {
        return;
    };
    let catalogue = f.get("/console/setup", ADMIN).await;
    save_page("", &catalogue.body);
    for cloud in ["aws", "gcp", "azure"] {
        assert!(
            catalogue
                .body
                .contains(&format!("href=\"/console/clouds/connect?cloud={cloud}\"")),
            "the catalogue opens Connect a cloud account for {cloud}"
        );
    }
    f.worker("dev").await;
    for kind in ResourceKind::ALL {
        let id = kind.as_str();
        assert!(
            catalogue
                .body
                .contains(&format!("href=\"/console/setup/{id}\"")),
            "{id} is in the catalogue"
        );
        let name = format!("guided-{id}");
        let role = format!("{name}-users");
        let mut first = typed(kind);
        first.extend([("name", name.as_str()), ("labels", "env=guided")]);
        let page = f.get(&format!("/console/setup/{id}"), ADMIN).await;
        assert_eq!(page.status, StatusCode::OK, "{id}");
        save_step(kind, "target", &page.body);
        let page = f.press(id, &page.body, &first, "worker").await;
        save_step(kind, "worker", &page.body);
        assert!(
            page.body.contains("name=\"selector\""),
            "{id}: {}",
            page.body
        );
        let page = f
            .press(id, &page.body, &[("selector", "pool=dev")], "prepare")
            .await;
        assert!(page.body.contains("setup-blocks"), "{id}: {}", page.body);
        save_step(kind, "prepare", &page.body);
        let page = f.press(id, &page.body, &[], "access").await;
        assert!(
            page.body.contains("name=\"role_mode\""),
            "{id}: {}",
            page.body
        );
        save_step(kind, "access", &page.body);
        let access = [
            ("role_mode", "new"),
            ("role_name", role.as_str()),
            ("role_as", "limen_read"),
        ];
        let page = f.press(id, &page.body, &access, "review").await;
        assert!(
            page.body.contains("What saving this would do") && page.body.contains("value=\"save\""),
            "{id}: {}",
            page.body
        );
        save_step(kind, "review", &page.body);
        assert!(
            f.h.state.policy.base().policy.resource(&name).is_none(),
            "{id}: nothing is stored before Save"
        );
        let saved = f.press(id, &page.body, &[], "save").await;
        assert_eq!(saved.status, StatusCode::SEE_OTHER, "{id}: {}", saved.body);
        assert!(
            saved
                .location
                .starts_with(&format!("/console/resources/{name}?done=applied-")),
            "{id}: {}",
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
            "{id}: the role opens it"
        );
        assert_eq!(f.get(&saved.location, ADMIN).await.status, StatusCode::OK);
    }
}

#[tokio::test]
async fn a_bad_answer_comes_back_marked_and_nothing_is_saved() {
    let Some(f) = Fixture::start().await else {
        return;
    };
    let first = f.get("/console/setup/ssh", ADMIN).await;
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
    assert!(
        !f.h.audit_kinds().await.contains(&EventKind::ResourceTest),
        "a refused request tests nothing"
    );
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
    // A second click joins the running test.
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
