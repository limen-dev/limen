//! The guided setup's forms (ADR-0059): which fields each resource type asks
//! for, and how answers become the same typed document the YAML parser reads.
//! Pure: no database and no request.
//!
//! What weakens a check (`insecure_dev`, `tls: false`) is not offered here.
//! It needs the YAML.

use std::collections::BTreeMap;

use limen_core::resource::ResourceKind;
use limen_policy::{Document, Policy};
use serde_json::{Map, Value, json};

/// What the person typed, by field name. Nothing here is trusted.
pub type Answers = BTreeMap<String, String>;
/// Field name (empty for the whole form) and what is wrong with it.
pub type Problems = Vec<(String, String)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    Text,
    /// Several values, separated by commas or new lines.
    List,
    /// Ticked is `true`.
    Check,
    /// One of these (value, label).
    Choice(&'static [(&'static str, &'static str)]),
    /// A choice between `true` and `false`.
    Flag(&'static [(&'static str, &'static str)]),
}

#[derive(Debug, Clone, Copy)]
pub struct FieldDef {
    /// The key in the target's section of the spec, unless it is one of the
    /// [`BOOTSTRAP`] helpers.
    pub name: &'static str,
    pub label: &'static str,
    pub hint: &'static str,
    pub placeholder: &'static str,
    pub input: Input,
    pub required: bool,
}

const fn f(
    name: &'static str,
    label: &'static str,
    placeholder: &'static str,
    hint: &'static str,
) -> FieldDef {
    FieldDef {
        name,
        label,
        hint,
        placeholder,
        input: Input::Text,
        required: false,
    }
}

impl FieldDef {
    const fn required(mut self) -> Self {
        self.required = true;
        self
    }
    const fn input(mut self, input: Input) -> Self {
        self.input = input;
        self
    }
}

/// Not a key of the spec: the database in which Limen creates its roles.
pub const BOOTSTRAP: &str = "bootstrap_database";

const IAM_OR_PASSWORD: Input = Input::Flag(&[
    ("false", "Passwords held by the worker"),
    ("true", "IAM, without a password"),
]);
const REGION: FieldDef = f(
    "region",
    "AWS region",
    "eu-west-1",
    "Needed with IAM on AWS.",
);
const TLS_CA: FieldDef = f(
    "tls_ca_file",
    "CA file on the worker",
    "/etc/limen/db-ca.pem",
    "The PEM bundle that signs the server's certificate. Limen won't connect unverified. For AWS databases, the RDS bundle.",
)
.required();
const TLS_NAME: FieldDef = f(
    "tls_server_name",
    "Certificate name",
    "",
    "Only when the certificate carries another name than the address.",
);
const PASSWORD_DIR: FieldDef = f(
    "password_dir",
    "Password directory on the worker",
    "/etc/limen/db/orders",
    "One file per database role, named for the role. Needed with passwords. Limen never asks for a password here.",
);
const DEFAULT_DB: FieldDef = f(
    "default_database",
    "Default database",
    "orders",
    "Used when someone doesn't name one.",
);
const ADMIN_USER: FieldDef = f(
    "admin_user",
    "Admin login",
    "limen_admin",
    "Only for letting Limen create its own database roles.",
);
const ADMIN_FILE: FieldDef = f(
    "admin_password_file",
    "Admin password file on the worker",
    "/etc/limen/db/orders-admin",
    "A path, not the password.",
);
const BOOTSTRAP_FIELD: FieldDef = f(
    BOOTSTRAP,
    "Create roles in this database",
    "orders",
    "Declares limen_read and limen_write for this database. Needs the admin login above. Leave empty to create the roles yourself.",
);
const FOLLOW_HOSTS: FieldDef = f(
    "hosts",
    "Other hosts it may follow",
    "*.db.example.com",
    "Where the server may send the worker next. Empty: only hosts in the same domain as the address.",
)
.input(Input::List);

const fn endpoint(placeholder: &'static str) -> FieldDef {
    f(
        "endpoint",
        "Address",
        placeholder,
        "host:port, as the worker reaches it.",
    )
    .required()
}
const fn address(placeholder: &'static str) -> FieldDef {
    f(
        "address",
        "Address",
        placeholder,
        "host:port, as the worker reaches it.",
    )
    .required()
}

const SSH: &[FieldDef] = &[
    address("web-1.internal:22"),
    f(
        "host_key",
        "Host key",
        "ssh-ed25519 AAAA...",
        "The server's public key, from /etc/ssh/ssh_host_ed25519_key.pub on the host. Step 3 has a command to compare it over the network. Limen refuses hosts without one.",
    )
    .required(),
];
const POSTGRES: &[FieldDef] = &[
    endpoint("orders.internal:5432"),
    f("iam_auth", "The worker logs in with", "", "").input(IAM_OR_PASSWORD),
    REGION,
    PASSWORD_DIR,
    TLS_CA,
    TLS_NAME,
    DEFAULT_DB,
    ADMIN_USER,
    ADMIN_FILE,
    BOOTSTRAP_FIELD,
];
const MYSQL: &[FieldDef] = &[
    endpoint("orders.internal:3306"),
    f("iam_auth", "The worker logs in with", "", "").input(IAM_OR_PASSWORD),
    REGION,
    PASSWORD_DIR,
    TLS_CA,
    TLS_NAME,
    DEFAULT_DB,
    ADMIN_USER,
    ADMIN_FILE,
    BOOTSTRAP_FIELD,
];
const REDSHIFT: &[FieldDef] = &[
    endpoint("analytics.abc123.eu-west-1.redshift.amazonaws.com:5439"),
    f("iam_auth", "The worker logs in with", "", "").input(IAM_OR_PASSWORD),
    REGION,
    f(
        "cluster_identifier",
        "Cluster identifier",
        "analytics",
        "With AWS IAM, for a provisioned cluster.",
    ),
    f(
        "workgroup",
        "Workgroup",
        "analytics",
        "With AWS IAM, for Redshift Serverless.",
    ),
    PASSWORD_DIR,
    TLS_CA,
    TLS_NAME,
    DEFAULT_DB,
];
const REDIS: &[FieldDef] = &[
    endpoint("cache.internal:6379"),
    f("iam_auth", "The worker logs in with", "", "").input(IAM_OR_PASSWORD),
    REGION,
    f(
        "cache_name",
        "Replication group ID",
        "cache-prod",
        "Needed with IAM on AWS (ElastiCache).",
    ),
];
const MONGODB: &[FieldDef] = &[
    endpoint("mongo-0.internal:27017"),
    f("flavor", "Server", "", "").input(Input::Choice(&[
        ("standard", "MongoDB"),
        ("atlas", "MongoDB Atlas"),
        ("documentdb", "Amazon DocumentDB"),
    ])),
    f("auth", "The worker logs in with", "", "").input(Input::Choice(&[
        ("scram", "Password (SCRAM-SHA-256)"),
        ("scram_sha1", "Password (SCRAM-SHA-1, older servers)"),
        ("x509", "Client certificate"),
        ("aws", "AWS IAM (Atlas and DocumentDB)"),
    ])),
    f(
        "credentials_dir",
        "Credentials directory on the worker",
        "/etc/limen/mongo/catalog",
        "One file per role: its password, or <role>.pem. Not needed with AWS IAM.",
    ),
    TLS_CA,
    TLS_NAME,
    DEFAULT_DB,
    f(
        "auth_source",
        "Authentication database",
        "admin",
        "Where the users are defined. Empty: the usual one for the login method.",
    ),
    FOLLOW_HOSTS,
];
const OPENSEARCH: &[FieldDef] = &[
    endpoint("search.internal:9200"),
    f(
        "aws",
        "Amazon OpenSearch Service",
        "",
        "The worker signs requests with its AWS identity.",
    )
    .input(Input::Check),
    f("serverless", "OpenSearch Serverless", "", "").input(Input::Check),
    f(
        "region",
        "AWS region",
        "eu-west-1",
        "Needed for Amazon OpenSearch Service.",
    ),
];
const ELASTICSEARCH: &[FieldDef] = &[endpoint("es.internal:9200")];
const RABBITMQ: &[FieldDef] = &[
    endpoint("rabbit.internal:5671"),
    f("aws", "Amazon MQ", "", "").input(Input::Check),
];
const KAFKA: &[FieldDef] = &[
    endpoint("kafka-0.internal:9093"),
    f("aws", "Amazon MSK", "", "").input(Input::Check),
    f(
        "region",
        "AWS region",
        "eu-west-1",
        "Needed for Amazon MSK.",
    ),
    f("sasl", "The worker logs in with", "", "").input(Input::Choice(&[
        ("", "The usual way (PLAIN, or IAM for MSK)"),
        ("plain", "PLAIN"),
        ("scram-sha-256", "SCRAM-SHA-256"),
        ("scram-sha-512", "SCRAM-SHA-512"),
        ("aws-msk-iam", "AWS IAM (MSK)"),
        ("none", "No SASL (mutual TLS or an open listener)"),
    ])),
    FOLLOW_HOSTS,
];
const KUBERNETES: &[FieldDef] = &[f(
    "cluster_name",
    "Cluster name",
    "staging",
    "Must equal --kube-cluster on the worker that serves it.",
)
.required()];
const WEB: &[FieldDef] = &[
    address("grafana.internal:443"),
    f(
        "host",
        "Public host name",
        "grafana.apps.example.com",
        "What people open. It must point at the Limen proxy.",
    )
    .required(),
    TLS_CA,
    TLS_NAME,
    f("health_path", "Health path", "/api/health", ""),
    f(
        "identity_headers",
        "Send Limen's signed identity headers",
        "",
        "Only for an app that checks them.",
    )
    .input(Input::Check),
];
const TCP: &[FieldDef] = &[address("cache.internal:9000")];

/// The form of one type. Every type has one: the match has no default.
#[must_use]
pub fn fields(kind: ResourceKind) -> &'static [FieldDef] {
    match kind {
        ResourceKind::Ssh => SSH,
        ResourceKind::Postgres => POSTGRES,
        ResourceKind::Mysql => MYSQL,
        ResourceKind::Redshift => REDSHIFT,
        ResourceKind::Redis => REDIS,
        ResourceKind::Kubernetes => KUBERNETES,
        ResourceKind::Mongodb => MONGODB,
        ResourceKind::Opensearch => OPENSEARCH,
        ResourceKind::Elasticsearch => ELASTICSEARCH,
        ResourceKind::Rabbitmq => RABBITMQ,
        ResourceKind::Kafka => KAFKA,
        ResourceKind::Web => WEB,
        ResourceKind::Tcp => TCP,
    }
}

/// The grant a new role gets: its section in the rule, the field that names
/// who people act as there, and whether it also names databases. `None` for
/// types where access is all there is to grant.
#[must_use]
pub fn grant(kind: ResourceKind) -> Option<(&'static str, &'static str, &'static str, bool)> {
    Some(match kind {
        ResourceKind::Ssh => ("ssh", "logins", "Unix logins", false),
        ResourceKind::Postgres | ResourceKind::Mysql | ResourceKind::Redshift => {
            ("db", "roles", "Database roles (limen_*)", true)
        }
        ResourceKind::Redis => ("redis", "users", "Redis users", false),
        ResourceKind::Kubernetes => ("kube", "groups", "Kubernetes groups", false),
        ResourceKind::Mongodb => ("mongo", "roles", "MongoDB roles", true),
        ResourceKind::Opensearch | ResourceKind::Elasticsearch => {
            ("search", "roles", "Engine roles", false)
        }
        ResourceKind::Rabbitmq => ("mq", "users", "Broker users", false),
        ResourceKind::Kafka => ("kafka", "users", "Broker users", false),
        ResourceKind::Web | ResourceKind::Tcp => return None,
    })
}

fn answer<'a>(a: &'a Answers, name: &str) -> &'a str {
    a.get(name).map_or("", |v| v.trim())
}

/// Values separated by commas or new lines.
#[must_use]
pub fn list(text: &str) -> Vec<String> {
    text.split([',', '\n'])
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `key=value`, one per line or separated by commas.
pub fn labels(text: &str) -> Result<BTreeMap<String, String>, String> {
    list(text)
        .iter()
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) if !k.trim().is_empty() && !v.trim().is_empty() => {
                Ok((k.trim().to_owned(), v.trim().to_owned()))
            }
            _ => Err(format!("“{pair}” must be written key=value.")),
        })
        .collect()
}

/// Whether `doc` runs on another cloud than AWS (ADR-0057). Its identities
/// are only in the YAML: the form keeps them, and asks for nothing of AWS's.
#[must_use]
pub fn other_cloud(kind: ResourceKind, doc: Option<&Document>) -> bool {
    doc.and_then(|d| serde_json::to_value(d).ok())
        .is_some_and(|v| on_other_cloud(&v["spec"][kind.as_str()]))
}

fn on_other_cloud(target: &Value) -> bool {
    target["cloud"].as_str().is_some_and(|c| c != "aws")
}

/// The target's section from the answers, over `base` when editing: fields
/// the form doesn't show keep their value.
fn target(kind: ResourceKind, a: &Answers, base: Option<&Value>) -> Result<Value, Problems> {
    let mut problems = Problems::new();
    let mut out: Map<String, Value> = base
        .and_then(|b| b.as_object().cloned())
        .unwrap_or_default();
    for field in fields(kind) {
        let text = answer(a, field.name);
        if field.required && text.is_empty() {
            problems.push((field.name.to_owned(), "Fill this in.".to_owned()));
            continue;
        }
        if field.name == BOOTSTRAP {
            continue;
        }
        let value = match field.input {
            Input::Check | Input::Flag(_) => Some(Value::Bool(text == "true")),
            _ if text.is_empty() => None,
            Input::List => Some(json!(list(text))),
            Input::Choice(options) if !options.iter().any(|(v, _)| *v == text) => {
                problems.push((field.name.to_owned(), "Pick one of the choices.".to_owned()));
                None
            }
            Input::Text | Input::Choice(_) => Some(Value::String(text.to_owned())),
        };
        match value {
            Some(v) => out.insert(field.name.to_owned(), v),
            None => out.remove(field.name),
        };
    }
    let mut need = |name: &str, why: &str| {
        if answer(a, name).is_empty() {
            problems.push((name.to_owned(), why.to_owned()));
        }
    };
    let iam = answer(a, "iam_auth") == "true";
    let aws = !base.is_some_and(on_other_cloud);
    match kind {
        ResourceKind::Postgres | ResourceKind::Mysql | ResourceKind::Redshift => {
            if iam && aws {
                need("region", "IAM on AWS needs the region.");
            } else if !iam {
                need("password_dir", "Passwords need a directory on the worker.");
            }
            if kind == ResourceKind::Redshift && iam && answer(a, "workgroup").is_empty() {
                need(
                    "cluster_identifier",
                    "AWS IAM needs the cluster identifier, or a workgroup.",
                );
            }
            if !answer(a, BOOTSTRAP).is_empty() {
                need("admin_user", "Creating roles needs an admin login.");
                need(
                    "admin_password_file",
                    "Creating roles needs the admin's password file.",
                );
            }
        }
        ResourceKind::Redis if iam && aws => {
            need("region", "IAM on AWS needs the region.");
            need("cache_name", "AWS IAM needs the replication group ID.");
        }
        ResourceKind::Opensearch | ResourceKind::Kafka if answer(a, "aws") == "true" => {
            need("region", "The AWS service needs the region.");
        }
        _ => {}
    }
    let database = answer(a, BOOTSTRAP);
    if !database.is_empty() {
        let role = |name: &str, access: &str| json!({ "role": name, "grants": [{ "database": database, "access": access }] });
        out.insert(
            "bootstrap".into(),
            json!([role("limen_read", "read"), role("limen_write", "write")]),
        );
    }
    if problems.is_empty() {
        Ok(Value::Object(out))
    } else {
        Err(problems)
    }
}

/// The resource document, checked the way the policy checks it. `base` is
/// the document being edited.
pub fn resource(
    kind: ResourceKind,
    a: &Answers,
    base: Option<&Document>,
) -> Result<Document, Problems> {
    let mut problems = Problems::new();
    let name = answer(a, "name");
    if name.is_empty() {
        problems.push(("name".into(), "Fill this in.".into()));
    }
    let mut pairs = |field: &str| {
        labels(answer(a, field)).unwrap_or_else(|e| {
            problems.push((field.to_owned(), e));
            BTreeMap::new()
        })
    };
    let (own, selector) = (pairs("labels"), pairs("selector"));
    let mut doc = base
        .and_then(|b| serde_json::to_value(b).ok())
        .unwrap_or_else(
            || json!({ "kind": "resource", "version": "v1", "metadata": {}, "spec": {} }),
        );
    match target(kind, a, doc["spec"].get(kind.as_str())) {
        Ok(t) => doc["spec"][kind.as_str()] = t,
        Err(more) => problems.extend(more),
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    doc["metadata"]["name"] = json!(name);
    doc["metadata"]["labels"] = json!(own);
    doc["spec"]["worker_selector"] = json!(selector);
    let description = answer(a, "description");
    if let Some(meta) = doc["metadata"].as_object_mut() {
        if description.is_empty() {
            meta.remove("description");
        } else {
            meta.insert("description".into(), json!(description));
        }
    }
    checked(doc)
}

/// The new role, or `None` when the answers ask for none. It selects this one
/// resource by name, so it can't open anything else.
pub fn role(kind: ResourceKind, a: &Answers) -> Result<Option<Document>, Problems> {
    if answer(a, "role_mode") != "new" {
        return Ok(None);
    }
    let mut problems = Problems::new();
    let name = answer(a, "role_name");
    if name.is_empty() {
        problems.push(("role_name".into(), "Name the role.".into()));
    }
    let mut rule = json!({
        "resources": { "kind": [kind.as_str()], "names": [answer(a, "name")] }
    });
    if let Some((section, who, _, databases)) = grant(kind) {
        let principals = list(answer(a, "role_as"));
        if principals.is_empty() {
            problems.push(("role_as".into(), "Say who people act as there.".into()));
        }
        rule[section] = json!({ who: principals });
        let named = list(answer(a, "role_databases"));
        if databases && !named.is_empty() {
            rule[section]["databases"] = json!(named);
        }
    } else {
        rule[kind.as_str()] = json!({});
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    checked(json!({
        "kind": "role", "version": "v1",
        "metadata": { "name": name },
        "spec": { "allow": [rule] },
    }))
    .map(Some)
}

/// Parse a built document strictly, and run the policy's own checks on it.
fn checked(value: Value) -> Result<Document, Problems> {
    let whole = |e: String| vec![(String::new(), e)];
    let doc: Document = serde_json::from_value(value).map_err(|e| whole(e.to_string()))?;
    Policy::from_documents([doc.clone()]).map_err(|e| whole(e.to_string()))?;
    Ok(doc)
}

/// The answers that would produce `doc`, for editing it.
#[must_use]
pub fn answers(kind: ResourceKind, doc: &Document) -> Answers {
    let value = serde_json::to_value(doc).unwrap_or_default();
    let pairs = |v: &Value| {
        v.as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| v.as_str().map(|v| format!("{k}={v}")))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let text = |v: &Value| match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    };
    let mut out = Answers::from([
        ("name".to_owned(), text(&value["metadata"]["name"])),
        (
            "description".to_owned(),
            text(&value["metadata"]["description"]),
        ),
        ("labels".to_owned(), pairs(&value["metadata"]["labels"])),
        (
            "selector".to_owned(),
            pairs(&value["spec"]["worker_selector"]),
        ),
    ]);
    for field in fields(kind).iter().filter(|f| f.name != BOOTSTRAP) {
        out.insert(
            field.name.to_owned(),
            text(&value["spec"][kind.as_str()][field.name]),
        );
    }
    out
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// Good answers for every type: a new type fails to compile here until it
    /// has some.
    pub fn sample(kind: ResourceKind) -> Answers {
        let own: &[(&str, &str)] = match kind {
            ResourceKind::Ssh => &[
                ("address", "web-1.internal:22"),
                (
                    "host_key",
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAkWE808+SBJ5tbkLTrbcpmj4Qg2UvqRG/CYJgBwP1S",
                ),
            ],
            ResourceKind::Postgres | ResourceKind::Mysql => &[
                ("endpoint", "db.internal:5432"),
                ("iam_auth", "false"),
                ("password_dir", "/etc/limen/db"),
                ("tls_ca_file", "/etc/limen/ca.pem"),
                ("admin_user", "limen_admin"),
                ("admin_password_file", "/etc/limen/admin"),
                (BOOTSTRAP, "orders"),
            ],
            ResourceKind::Redshift => &[
                ("endpoint", "dw.internal:5439"),
                ("iam_auth", "true"),
                ("region", "eu-west-1"),
                ("workgroup", "dw"),
                ("tls_ca_file", "/etc/limen/ca.pem"),
            ],
            ResourceKind::Redis => &[("endpoint", "cache:6379"), ("iam_auth", "false")],
            ResourceKind::Kubernetes => &[("cluster_name", "staging")],
            ResourceKind::Mongodb => &[
                ("endpoint", "mongo-0.internal:27017"),
                ("flavor", "standard"),
                ("auth", "scram"),
                ("credentials_dir", "/etc/limen/mongo"),
                ("tls_ca_file", "/etc/limen/ca.pem"),
                ("hosts", "*.internal"),
            ],
            ResourceKind::Opensearch => &[
                ("endpoint", "search:443"),
                ("aws", "true"),
                ("region", "eu-west-1"),
            ],
            ResourceKind::Elasticsearch => &[("endpoint", "es:9200")],
            ResourceKind::Rabbitmq => &[("endpoint", "rabbit:5671")],
            ResourceKind::Kafka => &[("endpoint", "kafka:9093"), ("sasl", "scram-sha-512")],
            ResourceKind::Web => &[
                ("address", "grafana:443"),
                ("host", "grafana.apps.example.com"),
                ("tls_ca_file", "/etc/limen/ca.pem"),
            ],
            ResourceKind::Tcp => &[("address", "cache:9000")],
        };
        [
            ("name", "thing"),
            ("labels", "env=dev"),
            ("selector", "pool=dev"),
        ]
        .iter()
        .chain(own)
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
    }

    #[test]
    fn every_type_builds_a_document_that_reads_back_the_same_from_yaml() {
        for kind in ResourceKind::ALL {
            let doc = resource(kind, &sample(kind), None)
                .unwrap_or_else(|p| panic!("{}: {p:?}", kind.as_str()));
            let yaml = serde_saphyr::to_string(&doc).expect("yaml");
            let back = Policy::parse_yaml_documents([("x.yaml", yaml.as_str())]).expect("parses");
            assert_eq!(back, vec![doc.clone()], "{yaml}");
            let Document::Resource(r) = &doc else {
                panic!("not a resource")
            };
            assert_eq!(r.spec.kinds(), vec![kind]);
            // Editing it without touching anything changes nothing.
            let again = resource(kind, &answers(kind, &doc), Some(&doc))
                .unwrap_or_else(|p| panic!("editing {}: {p:?}", kind.as_str()));
            assert_eq!(again, doc);
        }
    }

    #[test]
    fn every_type_gets_a_role_for_that_resource_only() {
        for kind in ResourceKind::ALL {
            let mut a = sample(kind);
            assert_eq!(role(kind, &a), Ok(None), "no role unless asked for");
            a.insert("role_mode".into(), "new".into());
            a.insert("role_name".into(), "thing-users".into());
            a.insert("role_as".into(), "limen_read".into());
            let doc = role(kind, &a)
                .unwrap_or_else(|p| panic!("{}: {p:?}", kind.as_str()))
                .expect("a role");
            let Document::Role(r) = &doc else {
                panic!("not a role")
            };
            assert_eq!(
                r.spec.allow[0].resources.names,
                Some(vec!["thing".to_owned()])
            );
            let both = [resource(kind, &a, None).expect("resource"), doc];
            Policy::from_documents(both).expect("they go together");
        }
    }

    #[test]
    fn nothing_that_weakens_a_check_is_offered() {
        for kind in ResourceKind::ALL {
            for field in fields(kind) {
                assert!(!["insecure_dev", "tls", "delegated"].contains(&field.name));
            }
            let mut a = sample(kind);
            a.insert("insecure_dev".into(), "true".into());
            a.insert("tls".into(), "false".into());
            assert_eq!(
                resource(kind, &a, None),
                resource(kind, &sample(kind), None),
                "a forged field is ignored"
            );
        }
    }

    /// Fields this version doesn't know, as a later one will have them.
    #[test]
    fn another_clouds_identities_survive_an_edit_and_nothing_of_awss_is_asked() {
        let ids =
            json!({ "limen_ro": { "service_account": "limen-ro@p.iam.gserviceaccount.com" } });
        let base = json!({ "endpoint": "old:5432", "cloud": "gcp", "identities": ids });
        for kind in [
            ResourceKind::Postgres,
            ResourceKind::Mysql,
            ResourceKind::Redis,
        ] {
            let a = Answers::from(
                [
                    ("endpoint", "new:5432"),
                    ("iam_auth", "true"),
                    ("tls_ca_file", "/ca.pem"),
                ]
                .map(|(k, v)| (k.to_owned(), v.to_owned())),
            );
            let edited = target(kind, &a, Some(&base)).expect("no region asked for");
            assert_eq!(edited["cloud"], "gcp");
            assert_eq!(edited["identities"], ids);
            assert_eq!(edited["endpoint"], "new:5432");
            assert!(target(kind, &a, None).is_err(), "AWS still needs a region");
        }
    }

    /// Resources on Google Cloud and Azure, as their YAML has them (ADR-0057),
    /// come back from the form exactly as they were.
    #[test]
    fn cloud_documents_survive_the_form() {
        const A: &str = "0a1b2c3d-0000-1111-2222-333344445555";
        const B: &str = "0a1b2c3d-0000-1111-2222-333344445556";
        let gcp = "identities: { limen_ro: { service_account: limen-ro@acme-prod.iam.gserviceaccount.com } }";
        let azure = format!("identities: {{ limen_ro: {{ client_id: {A}, object_id: {B} }} }}");
        for (kind, spec) in [
            (
                ResourceKind::Postgres,
                format!(
                    "postgres: {{ endpoint: \"db:5432\", cloud: gcp, tls_ca_file: /ca.pem, {gcp} }}"
                ),
            ),
            (
                ResourceKind::Mysql,
                format!(
                    "mysql: {{ endpoint: \"db:3306\", cloud: azure, tls_ca_file: /ca.pem, {azure} }}"
                ),
            ),
            (
                ResourceKind::Redis,
                format!(
                    "redis: {{ endpoint: \"c.redis.azure.net:10000\", cloud: azure, {azure} }}"
                ),
            ),
            (
                ResourceKind::Kafka,
                format!(
                    "kafka: {{ endpoint: \"ns.servicebus.windows.net:9093\", cloud: azure, {azure} }}"
                ),
            ),
        ] {
            let yaml = format!(
                "kind: resource\nversion: v1\nmetadata: {{ name: thing }}\nspec:\n  {spec}\n"
            );
            let doc = Policy::parse_yaml_documents([("x", yaml.as_str())])
                .expect("parses")
                .remove(0);
            assert!(other_cloud(kind, Some(&doc)), "{}", kind.as_str());
            let again = resource(kind, &answers(kind, &doc), Some(&doc))
                .unwrap_or_else(|p| panic!("{}: {p:?}", kind.as_str()));
            assert_eq!(again, doc, "{}", kind.as_str());
        }
    }

    #[test]
    fn problems_name_their_field() {
        let mut a = sample(ResourceKind::Postgres);
        a.insert("iam_auth".into(), "true".into());
        a.remove("endpoint");
        a.insert("labels".into(), "env".into());
        let problems = resource(ResourceKind::Postgres, &a, None).expect_err("refused");
        let named: Vec<&str> = problems.iter().map(|(f, _)| f.as_str()).collect();
        assert_eq!(named, ["labels", "endpoint", "region"]);
    }

    #[test]
    fn editing_keeps_what_the_form_does_not_show() {
        let yaml = "kind: resource\nversion: v1\nmetadata: { name: thing }\nspec:\n  redis: { endpoint: \"cache:6379\", iam_auth: false, tls: false, audit: { redact_keys: true } }\n";
        let doc = Policy::parse_yaml_documents([("x", yaml)])
            .expect("parses")
            .remove(0);
        let mut a = answers(ResourceKind::Redis, &doc);
        a.insert("endpoint".into(), "cache-2:6379".into());
        let Document::Resource(r) = resource(ResourceKind::Redis, &a, Some(&doc)).expect("edits")
        else {
            panic!("not a resource")
        };
        let t = r.spec.redis.expect("redis");
        assert_eq!(t.endpoint, "cache-2:6379");
        assert!(!t.tls && t.audit.redact_keys);
    }
}
