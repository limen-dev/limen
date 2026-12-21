//! The guided setup's forms (ADR-0059): which fields each resource type asks
//! for in each place it can run, and how answers become the same typed
//! document the YAML parser reads. Pure: no database and no request.
//!
//! What weakens a check (`insecure_dev`, `tls: false`) is not offered here.
//! It needs the YAML.

use std::collections::BTreeMap;

use limen_core::resource::ResourceKind;
use limen_policy::cloud::CloudIdentity;
use limen_policy::discovery::{LABEL_SOURCE, Provider};
use limen_policy::origin::Origin;
use limen_policy::{Document, Policy};
use serde_json::{Map, Value, json};

/// What the person typed, by field name. Nothing here is trusted.
pub type Answers = BTreeMap<String, String>;
/// Field name (empty for the whole form) and what is wrong with it.
pub type Problems = Vec<(String, String)>;

/// Where the target runs. It decides the fields, the ways to log in and what
/// *Prepare the target* says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// Run by the people themselves, in a cloud or not.
    Own,
    Cloud(Provider),
}

const AWS: Place = Place::Cloud(Provider::Aws);
const GCP: Place = Place::Cloud(Provider::Gcp);
const AZURE: Place = Place::Cloud(Provider::Azure);

impl Place {
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Place::Own => "self",
            Place::Cloud(p) => p.as_str(),
        }
    }

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Place::Own => "Self-managed",
            Place::Cloud(p) => p.label(),
        }
    }
}

const OWN: (Place, &str) = (
    Place::Own,
    "On your own machines, in any cloud or data centre.",
);

/// The places a type can run in that Limen knows how to reach, and the
/// service there. One place means there is nothing to choose.
#[must_use]
pub fn places(kind: ResourceKind) -> &'static [(Place, &'static str)] {
    match kind {
        ResourceKind::Ssh => &[
            OWN,
            (AWS, "Amazon EC2."),
            (GCP, "Compute Engine."),
            (AZURE, "Azure Virtual Machines."),
        ],
        ResourceKind::Postgres => &[
            OWN,
            (AWS, "Amazon RDS or Aurora."),
            (GCP, "Cloud SQL or AlloyDB."),
            (AZURE, "Azure Database for PostgreSQL."),
        ],
        ResourceKind::Mysql => &[
            OWN,
            (AWS, "Amazon RDS or Aurora."),
            (GCP, "Cloud SQL."),
            (AZURE, "Azure Database for MySQL."),
        ],
        ResourceKind::Redshift => &[(AWS, "A cluster or a serverless workgroup.")],
        ResourceKind::Redis => &[
            OWN,
            (AWS, "Amazon ElastiCache."),
            (GCP, "Memorystore."),
            (AZURE, "Azure Managed Redis or Azure Cache for Redis."),
        ],
        ResourceKind::Kubernetes => &[
            OWN,
            (AWS, "Amazon EKS."),
            (GCP, "Google Kubernetes Engine."),
            (AZURE, "Azure Kubernetes Service."),
        ],
        ResourceKind::Mongodb => &[
            (Place::Own, "Your own servers, or MongoDB Atlas."),
            (AWS, "Amazon DocumentDB."),
        ],
        ResourceKind::Opensearch => &[OWN, (AWS, "Amazon OpenSearch Service or Serverless.")],
        ResourceKind::Rabbitmq => &[OWN, (AWS, "Amazon MQ.")],
        ResourceKind::Kafka => &[
            OWN,
            (AWS, "Amazon MSK."),
            (GCP, "Managed Service for Apache Kafka."),
            (AZURE, "Azure Event Hubs."),
        ],
        ResourceKind::Elasticsearch | ResourceKind::Web | ResourceKind::Tcp => &[OWN],
    }
}

/// The place `id` names, if this type can run there.
#[must_use]
pub fn place(kind: ResourceKind, id: &str) -> Option<Place> {
    places(kind).iter().map(|(p, _)| *p).find(|p| p.id() == id)
}

/// Where a resource that already exists runs. Settings decide before names
/// do, because the form for a place must be able to hold the settings.
#[must_use]
pub fn place_of(kind: ResourceKind, doc: &Document) -> Place {
    let Document::Resource(r) = doc else {
        return Place::Own;
    };
    let value = serde_json::to_value(doc).unwrap_or_default();
    let t = &value["spec"][kind.as_str()];
    let cloud = match t["cloud"].as_str() {
        Some("gcp") => Some(Provider::Gcp),
        Some("azure") => Some(Provider::Azure),
        _ => None,
    };
    let aws = t["iam_auth"] == true
        || t["aws"] == true
        || t["sasl"] == "aws-msk-iam"
        || t["flavor"] == "documentdb";
    let found = match kind {
        // Without `aws` the worker doesn't sign requests, wherever it runs.
        ResourceKind::Opensearch | ResourceKind::Mongodb => None,
        _ => Origin::of(r).map(|o| o.provider),
    };
    let first = places(kind)[0].0;
    cloud
        .or(aws.then_some(Provider::Aws))
        .or(found)
        .and_then(|p| place(kind, p.as_str()))
        .unwrap_or(first)
}

/// The label that says which service a new resource is, for the types whose
/// settings can't (docs/guides/cloud.md). People see it in the form.
#[must_use]
pub fn source_label(kind: ResourceKind, place: Place) -> Option<String> {
    let source = match (kind, place) {
        (ResourceKind::Ssh, AWS) => "ec2",
        (ResourceKind::Ssh, GCP) => "gce",
        (ResourceKind::Ssh, AZURE) => "azure_vm",
        (ResourceKind::Kubernetes, AWS) => "eks",
        (ResourceKind::Kubernetes, GCP) => "gke",
        (ResourceKind::Kubernetes, AZURE) => "aks",
        _ => return None,
    };
    Some(format!("{LABEL_SOURCE}={source}"))
}

/// What the worker proves itself with, which decides what else is needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Login {
    /// A cloud identity: no password anywhere.
    Identity,
    /// Something the worker holds.
    Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    Text,
    /// Several values, separated by commas or new lines.
    List,
    /// Ticked is `true`.
    Check,
    /// One of these (value, label).
    Choice(&'static [(&'static str, &'static str)]),
    /// How the worker logs in (value, label, what it needs). The first is
    /// the default.
    Login(&'static [(&'static str, &'static str, Login)]),
    /// `role = identity`, one per line.
    Identities,
    /// One identity.
    Identity,
}

/// Where on the first step a field is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    Main,
    /// Letting Limen create database roles.
    Roles,
    More,
}

#[derive(Debug, Clone, Copy)]
pub struct FieldDef {
    /// The key in the target's section of the spec, unless it is
    /// [`BOOTSTRAP`].
    pub name: &'static str,
    pub label: &'static str,
    pub hint: &'static str,
    pub placeholder: &'static str,
    pub input: Input,
    pub required: bool,
    /// Only asked for with this kind of login.
    pub when: Option<Login>,
    pub group: Group,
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
        when: None,
        group: Group::Main,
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
    const fn when(mut self, login: Login) -> Self {
        self.when = Some(login);
        self
    }
    const fn group(mut self, group: Group) -> Self {
        self.group = group;
        self
    }
}

/// Not a key of the spec: the database in which Limen creates its roles.
pub const BOOTSTRAP: &str = "bootstrap_database";

const IAM_AWS: Input = Input::Login(&[
    (
        "true",
        "Its AWS role (IAM), without a password",
        Login::Identity,
    ),
    ("false", "Passwords held by the worker", Login::Secret),
]);
const IAM_GCP: Input = Input::Login(&[
    (
        "true",
        "Google Cloud service accounts, without a password",
        Login::Identity,
    ),
    ("false", "Passwords held by the worker", Login::Secret),
]);
const IAM_AZURE: Input = Input::Login(&[
    (
        "true",
        "Azure managed identities (Microsoft Entra), without a password",
        Login::Identity,
    ),
    ("false", "Passwords held by the worker", Login::Secret),
]);
const TLS_NAME: FieldDef = f(
    "tls_server_name",
    "Certificate name",
    "",
    "Only when the certificate carries another name than the address.",
)
.group(Group::More);
const DEFAULT_DB: FieldDef = f(
    "default_database",
    "Default database",
    "orders",
    "Used when someone doesn't name one.",
)
.group(Group::More);
const FOLLOW_HOSTS: FieldDef = f(
    "hosts",
    "Other hosts it may follow",
    "*.db.example.com",
    "Where the server may send the worker next. Empty: only hosts in the same domain as the address.",
)
.input(Input::List)
.group(Group::More);
const REGION_AWS: FieldDef = f("region", "AWS region", "eu-west-1", "").required();

const fn address(name: &'static str, placeholder: &'static str) -> FieldDef {
    f(
        name,
        "Address",
        placeholder,
        "host:port, as the worker reaches it.",
    )
    .required()
}

const fn ca(hint: &'static str) -> FieldDef {
    f(
        "tls_ca_file",
        "CA file on the worker",
        "/etc/limen/db-ca.pem",
        hint,
    )
    .required()
}

/// The field that chooses how the worker logs in, for a server in `place`.
fn iam(place: Place) -> Option<FieldDef> {
    let input = match place {
        Place::Own => return None,
        AWS => IAM_AWS,
        GCP => IAM_GCP,
        AZURE => IAM_AZURE,
    };
    Some(f("iam_auth", "The worker logs in with", "", "").input(input))
}

/// The identity of each role, for the clouds where a token is one user.
fn identities(place: Place, db: bool) -> Option<FieldDef> {
    let (placeholder, hint) = match (place, db) {
        (GCP, true) => (
            "limen_read = limen-read@acme-prod.iam.gserviceaccount.com",
            "One per line: database role = service account. Names start with limen_ and limen-. Step 3 has the commands that create the accounts.",
        ),
        (GCP, false) => (
            "reader = events-read@acme-prod.iam.gserviceaccount.com",
            "One per line: user = service account. Your roles name these users. Step 3 has the commands that create the accounts.",
        ),
        (AZURE, true) => (
            "limen_read = <client id> <object id>",
            "One per line: database role = client id, then object id, of its managed identity. `az identity create --name limen-read --resource-group RG --query '[clientId,principalId]'` makes one and prints both.",
        ),
        (AZURE, false) => (
            "reader = <client id> <object id>",
            "One per line: user = client id, then object id, of its managed identity. `az identity create --name events-read --resource-group RG --query '[clientId,principalId]'` makes one and prints both.",
        ),
        _ => return None,
    };
    let label = if db {
        "Identity of each database role"
    } else {
        "Identity of each user"
    };
    Some(
        f("identities", label, placeholder, hint)
            .input(Input::Identities)
            .required()
            .when(Login::Identity),
    )
}

fn database(kind: ResourceKind, place: Place) -> Vec<FieldDef> {
    let mysql = kind == ResourceKind::Mysql;
    let endpoint = match (kind, place) {
        (ResourceKind::Redshift, _) => "analytics.abc123.eu-west-1.redshift.amazonaws.com:5439",
        (_, AWS) if mysql => "orders.abc123.eu-west-1.rds.amazonaws.com:3306",
        (_, AWS) => "orders.abc123.eu-west-1.rds.amazonaws.com:5432",
        (_, GCP) if mysql => "abc.def.europe-west1.sql.goog:3306",
        (_, GCP) => "abc.def.europe-west1.sql.goog:5432",
        (_, AZURE) if mysql => "orders.mysql.database.azure.com:3306",
        (_, AZURE) => "orders.postgres.database.azure.com:5432",
        (_, Place::Own) if mysql => "orders.internal:3306",
        (_, Place::Own) => "orders.internal:5432",
    };
    let mut out = vec![address("endpoint", endpoint)];
    // Google Cloud's and Azure's are MySQL.
    if mysql && matches!(place, Place::Own | AWS) {
        out.push(engine(&[("mysql", "MySQL"), ("mariadb", "MariaDB")]));
    }
    out.extend(iam(place));
    if place == AWS {
        out.push(REGION_AWS.when(Login::Identity));
    }
    out.extend(identities(place, true));
    if kind == ResourceKind::Redshift {
        out.push(
            f(
                "cluster_identifier",
                "Cluster identifier",
                "analytics",
                "For a provisioned cluster. Leave it empty for Redshift Serverless.",
            )
            .when(Login::Identity),
        );
        out.push(
            f(
                "workgroup",
                "Workgroup",
                "analytics",
                "For Redshift Serverless.",
            )
            .when(Login::Identity),
        );
    }
    out.push(
        f(
            "password_dir",
            "Password directory on the worker",
            "/etc/limen/db/orders",
            "One file per database role, named for the role. A path: Limen never asks for a password here.",
        )
        .required()
        .when(Login::Secret),
    );
    out.push(ca(match place {
        AWS => "The Amazon RDS bundle. Limen won't connect unverified.",
        GCP => "The CA that signs the server's certificate, which must carry the host name: use a shared or customer-managed CA, not Cloud SQL's default one. Limen won't connect unverified.",
        AZURE => "The root certificates Azure publishes for its databases. Limen won't connect unverified.",
        Place::Own => "The PEM bundle that signs the server's certificate. Limen won't connect unverified.",
    }));
    if kind != ResourceKind::Redshift {
        out.extend(bootstrap(place));
    }
    out.extend([TLS_NAME, DEFAULT_DB]);
    out
}

/// Letting Limen create its database roles. Who the admin is differs: only
/// an Entra administrator can create the users on Azure.
fn bootstrap(place: Place) -> Vec<FieldDef> {
    let user = f(
        "admin_user",
        "Admin login",
        "limen_admin",
        match place {
            AZURE => {
                "A login of its own, never the server's administrator. With managed identities, the name of an Entra administrator."
            }
            GCP => {
                "A login of its own, never postgres or root. Leave it empty to use the admin identity below."
            }
            _ => "A login of its own, never the master user. Step 3 has the SQL that creates it.",
        },
    );
    let file = f(
        "admin_password_file",
        "Admin password file on the worker",
        "/etc/limen/db/orders-admin",
        "A path, not the password.",
    );
    let identity = f(
        "admin_identity",
        "Admin identity",
        if place == GCP {
            "limen-admin@acme-prod.iam.gserviceaccount.com"
        } else {
            "<client id> <object id>"
        },
        if place == GCP {
            "A service account, instead of a password file. Not one of the roles' accounts."
        } else {
            "The managed identity of that Entra administrator. Not one of the roles' identities."
        },
    )
    .input(Input::Identity)
    .when(Login::Identity);
    let mut out = vec![
        f(
            BOOTSTRAP,
            "Create roles in this database",
            "orders",
            "Declares limen_read and limen_write there. Leave it empty to create the roles yourself.",
        ),
        user,
    ];
    match place {
        AZURE => out.extend([file.when(Login::Secret), identity]),
        GCP => out.extend([file, identity]),
        _ => out.push(file),
    }
    out.into_iter().map(|f| f.group(Group::Roles)).collect()
}

/// Which of the servers that speak one protocol it is.
fn engine(choices: &'static [(&'static str, &'static str)]) -> FieldDef {
    f(
        "engine",
        "Server",
        "",
        "They work the same here. This is the name and logo people see.",
    )
    .input(Input::Choice(choices))
}

fn redis(place: Place) -> Vec<FieldDef> {
    let mut out = vec![address(
        "endpoint",
        match place {
            Place::Own => "cache.internal:6379",
            AWS => "master.cache-prod.abc123.euw1.cache.amazonaws.com:6379",
            GCP => "10.0.0.9:6379",
            AZURE => "cache-prod.westeurope.redis.azure.net:10000",
        },
    )];
    // Azure's are Redis.
    if place != AZURE {
        out.push(engine(&[("redis", "Redis"), ("valkey", "Valkey")]));
    }
    out.extend(iam(place));
    if place == AWS {
        out.push(REGION_AWS.when(Login::Identity));
        out.push(
            f(
                "cache_name",
                "Replication group ID",
                "cache-prod",
                "The token the worker signs is made for it.",
            )
            .required()
            .when(Login::Identity),
        );
    }
    out.extend(identities(place, false));
    out
}

fn mongodb(place: Place) -> Vec<FieldDef> {
    let mut out = vec![address(
        "endpoint",
        if place == AWS {
            "shop.cluster-abc123.eu-west-1.docdb.amazonaws.com:27017"
        } else {
            "mongo-0.internal:27017"
        },
    )];
    let login = f("auth", "The worker logs in with", "", "");
    if place == AWS {
        out.push(login.input(Input::Login(&[
            (
                "aws",
                "Its AWS role (IAM), without a password",
                Login::Identity,
            ),
            (
                "scram",
                "Passwords (SCRAM-SHA-256, DocumentDB 5.0)",
                Login::Secret,
            ),
            (
                "scram_sha1",
                "Passwords (SCRAM-SHA-1, DocumentDB 4.0)",
                Login::Secret,
            ),
        ])));
    } else {
        out.push(f("flavor", "Server", "", "").input(Input::Choice(&[
            ("standard", "MongoDB"),
            ("atlas", "MongoDB Atlas"),
        ])));
        out.push(login.input(Input::Login(&[
            ("scram", "Passwords (SCRAM-SHA-256)", Login::Secret),
            (
                "scram_sha1",
                "Passwords (SCRAM-SHA-1, older servers)",
                Login::Secret,
            ),
            ("x509", "Client certificates", Login::Secret),
            ("aws", "Its AWS role (IAM), for Atlas only", Login::Identity),
        ])));
    }
    out.extend([
        f(
            "credentials_dir",
            "Credentials directory on the worker",
            "/etc/limen/mongo/catalog",
            "One file per role: its password, or <role>.pem.",
        )
        .required()
        .when(Login::Secret),
        ca(if place == AWS {
            "The AWS global bundle. Limen won't connect unverified."
        } else {
            "The PEM bundle that signs the server's certificate. For Atlas, the system bundle. Limen won't connect unverified."
        }),
        TLS_NAME,
        DEFAULT_DB,
        f(
            "auth_source",
            "Authentication database",
            "admin",
            "Where the users are defined. Empty: the usual one for the login method.",
        )
        .group(Group::More),
        FOLLOW_HOSTS,
    ]);
    out
}

const SASL_AWS: Input = Input::Login(&[
    (
        "aws-msk-iam",
        "Its AWS role (IAM), without a password",
        Login::Identity,
    ),
    ("scram-sha-512", "Passwords (SCRAM-SHA-512)", Login::Secret),
    ("scram-sha-256", "Passwords (SCRAM-SHA-256)", Login::Secret),
    ("plain", "Passwords (PLAIN)", Login::Secret),
    ("none", "Nothing, or a client certificate", Login::Secret),
]);
const SASL_OWN: Input = Input::Login(&[
    ("plain", "Passwords (PLAIN)", Login::Secret),
    ("scram-sha-256", "Passwords (SCRAM-SHA-256)", Login::Secret),
    ("scram-sha-512", "Passwords (SCRAM-SHA-512)", Login::Secret),
    ("none", "Nothing, or a client certificate", Login::Secret),
]);
// No `sasl` in the document is what turns identity sign-in on.
const SASL_GCP: Input = Input::Login(&[
    (
        "",
        "Google Cloud service accounts, without a password",
        Login::Identity,
    ),
    ("plain", "Passwords (PLAIN)", Login::Secret),
    ("scram-sha-256", "Passwords (SCRAM-SHA-256)", Login::Secret),
    ("scram-sha-512", "Passwords (SCRAM-SHA-512)", Login::Secret),
    ("none", "Nothing, or a client certificate", Login::Secret),
]);
const SASL_AZURE: Input = Input::Login(&[
    (
        "",
        "Azure managed identities (Microsoft Entra), without a password",
        Login::Identity,
    ),
    ("plain", "Passwords (PLAIN)", Login::Secret),
    ("scram-sha-256", "Passwords (SCRAM-SHA-256)", Login::Secret),
    ("scram-sha-512", "Passwords (SCRAM-SHA-512)", Login::Secret),
    ("none", "Nothing, or a client certificate", Login::Secret),
]);

fn kafka(place: Place) -> Vec<FieldDef> {
    let (endpoint, sasl) = match place {
        Place::Own => ("kafka-0.internal:9093", SASL_OWN),
        AWS => (
            "b-1.events.abc123.c2.kafka.eu-west-1.amazonaws.com:9098",
            SASL_AWS,
        ),
        GCP => (
            "bootstrap.events.europe-west1.managedkafka.acme-prod.cloud.goog:9092",
            SASL_GCP,
        ),
        AZURE => ("acme-events.servicebus.windows.net:9093", SASL_AZURE),
    };
    let mut endpoint = address("endpoint", endpoint);
    if place == AZURE {
        endpoint.hint =
            "The namespace's own address, with port 9093. The Basic tier has no Kafka endpoint.";
    }
    let mut out = vec![
        endpoint,
        f("sasl", "The worker logs in with", "", "").input(sasl),
    ];
    if place == AWS {
        out.push(REGION_AWS.when(Login::Identity));
    }
    out.extend(identities(place, false));
    out.push(FOLLOW_HOSTS);
    out
}

fn ssh(place: Place) -> Vec<FieldDef> {
    vec![
        address(
            "address",
            match place {
                AWS => "ip-10-0-0-9.eu-west-1.compute.internal:22",
                GCP => "web-1.europe-west1-b.c.acme-prod.internal:22",
                AZURE => "web-1.internal.cloudapp.net:22",
                Place::Own => "web-1.internal:22",
            },
        ),
        f(
            "host_key",
            "Host key",
            "ssh-ed25519 AAAA...",
            match place {
                AWS => "The server's public key. Most images print it at first boot: `aws ec2 get-console-output --instance-id ID --latest --output text`. Or read /etc/ssh/ssh_host_ed25519_key.pub on the host.",
                GCP => "The server's public key. With guest attributes on: `gcloud compute instances get-guest-attributes NAME --zone ZONE --query-path hostkeys/`. Or read /etc/ssh/ssh_host_ed25519_key.pub on the host.",
                AZURE => "The server's public key. With boot diagnostics on, most images print it: `az vm boot-diagnostics get-boot-log --name NAME --resource-group RG`. Or read /etc/ssh/ssh_host_ed25519_key.pub on the host.",
                Place::Own => "The server's public key, from /etc/ssh/ssh_host_ed25519_key.pub on the host. Step 3 has a command to compare it over the network. Limen refuses hosts without one.",
            },
        )
        .required(),
    ]
}

fn kubernetes(place: Place) -> Vec<FieldDef> {
    let (placeholder, hint) = match place {
        GCP => (
            "acme-prod/europe-west1/staging",
            "The full name, project/location/name, as discovery writes it. It must equal --kube-cluster on the worker that serves it.",
        ),
        AZURE => (
            "0a1b2c3d-0000-1111-2222-333344445555/platform/staging",
            "The full name, subscription/resource group/name in lower case, as discovery writes it. It must equal --kube-cluster on the worker that serves it.",
        ),
        _ => (
            "staging",
            "Must equal --kube-cluster on the worker that serves it.",
        ),
    };
    vec![f("cluster_name", "Cluster name", placeholder, hint).required()]
}

/// The form of one type in one place. Every type has one: the match has no
/// default.
#[must_use]
pub fn fields(kind: ResourceKind, place: Place) -> Vec<FieldDef> {
    match kind {
        ResourceKind::Ssh => ssh(place),
        ResourceKind::Postgres | ResourceKind::Mysql | ResourceKind::Redshift => {
            database(kind, place)
        }
        ResourceKind::Redis => redis(place),
        ResourceKind::Kubernetes => kubernetes(place),
        ResourceKind::Mongodb => mongodb(place),
        ResourceKind::Opensearch if place == AWS => vec![
            address(
                "endpoint",
                "search-logs-abc123.eu-west-1.es.amazonaws.com:443",
            ),
            REGION_AWS,
            f(
                "serverless",
                "This is OpenSearch Serverless",
                "",
                "The worker signs requests with its AWS role either way.",
            )
            .input(Input::Check),
        ],
        ResourceKind::Opensearch => vec![address("endpoint", "search.internal:9200")],
        ResourceKind::Elasticsearch => vec![address("endpoint", "es.internal:9200")],
        ResourceKind::Rabbitmq => vec![address(
            "endpoint",
            if place == AWS {
                "b-abc123.mq.eu-west-1.amazonaws.com:5671"
            } else {
                "rabbit.internal:5671"
            },
        )],
        ResourceKind::Kafka => kafka(place),
        ResourceKind::Web => vec![
            address("address", "grafana.internal:443"),
            f(
                "host",
                "Public host name",
                "grafana.apps.example.com",
                "What people open. It must point at the Limen proxy.",
            )
            .required(),
            ca("The PEM bundle that signs the app's certificate. Limen won't connect unverified."),
            TLS_NAME,
            f(
                "health_path",
                "Health path",
                "/api/health",
                "A page the worker can ask for to see that the app is up.",
            )
            .group(Group::More),
            f(
                "identity_headers",
                "Send Limen's signed identity headers",
                "",
                "Only for an app that checks them.",
            )
            .input(Input::Check)
            .group(Group::More),
        ],
        ResourceKind::Tcp => vec![address("address", "cache.internal:9000")],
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

pub(super) fn answer<'a>(a: &'a Answers, name: &str) -> &'a str {
    a.get(name).map_or("", |v| v.trim())
}

/// Values separated by commas or new lines.
#[must_use]
pub fn list(text: &str) -> Vec<String> {
    split(text, &[',', '\n'])
}

fn split(text: &str, at: &[char]) -> Vec<String> {
    text.split(at)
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

/// One cloud identity: a service account, or a client id and an object id.
fn identity(text: &str, cloud: Provider) -> Result<CloudIdentity, String> {
    let words: Vec<String> = split(text, &[' ', ',', '\t']);
    let found = match (cloud, words.as_slice()) {
        (Provider::Gcp, [account]) => CloudIdentity {
            service_account: Some(account.clone()),
            ..CloudIdentity::default()
        },
        (Provider::Azure, [client, object]) => CloudIdentity {
            client_id: Some(client.clone()),
            object_id: Some(object.clone()),
            ..CloudIdentity::default()
        },
        _ => CloudIdentity::default(),
    };
    match found.check(cloud) {
        Ok(()) => Ok(found),
        Err(_) if cloud == Provider::Azure => {
            Err("Write the client id, a space, and the object id, both in lower case.".into())
        }
        Err(_) => Err("Write the whole address: name@project.iam.gserviceaccount.com.".into()),
    }
}

/// `role = identity`, one per line.
pub fn identity_map(
    text: &str,
    cloud: Provider,
) -> Result<BTreeMap<String, CloudIdentity>, String> {
    let mut out = BTreeMap::new();
    for line in split(text, &['\n']) {
        let Some((role, id)) = line.split_once('=') else {
            return Err(format!("“{line}” must be written role = identity."));
        };
        let role = role.trim();
        let id = identity(id, cloud).map_err(|e| format!("{role}: {e}"))?;
        if out.insert(role.to_owned(), id).is_some() {
            return Err(format!("{role} is there twice."));
        }
    }
    Ok(out)
}

fn identity_text(id: &Value) -> String {
    ["service_account", "client_id", "object_id"]
        .iter()
        .filter_map(|k| id[k].as_str())
        .collect::<Vec<_>>()
        .join(" ")
}

/// What the worker logs in with, from the answers.
#[must_use]
pub fn login(kind: ResourceKind, place: Place, a: &Answers) -> Login {
    fields(kind, place)
        .iter()
        .find_map(|f| match f.input {
            Input::Login(options) => {
                let picked = a.get(f.name).map(|v| v.trim());
                options
                    .iter()
                    .find(|(v, _, _)| Some(*v) == picked)
                    .or(options.first())
                    .map(|(_, _, l)| *l)
            }
            _ => None,
        })
        .unwrap_or(Login::Secret)
}

/// What the form's `bootstrap` answer declares.
fn declared_roles(database: &str) -> Value {
    let role = |name: &str, access: &str| json!({ "role": name, "grants": [{ "database": database, "access": access, "schemas": [] }] });
    json!([role("limen_read", "read"), role("limen_write", "write")])
}

/// The database whose roles the form's own answer would declare the same way.
fn simple_bootstrap(target: &Value) -> Option<&str> {
    let database = target["bootstrap"][0]["grants"][0]["database"].as_str()?;
    (target["bootstrap"] == declared_roles(database)).then_some(database)
}

/// Whether `doc` declares database roles the form can't show. It keeps them.
#[must_use]
pub fn custom_roles(kind: ResourceKind, doc: Option<&Document>) -> bool {
    doc.and_then(|d| serde_json::to_value(d).ok())
        .is_some_and(|v| {
            let t = &v["spec"][kind.as_str()];
            t["bootstrap"].as_array().is_some_and(|b| !b.is_empty())
                && simple_bootstrap(t).is_none()
        })
}

/// Settings that follow from the place, not from a field.
fn place_settings(
    kind: ResourceKind,
    place: Place,
    login: Login,
    moved: bool,
    out: &mut Map<String, Value>,
) {
    let identity = login == Login::Identity;
    match kind {
        ResourceKind::Postgres | ResourceKind::Mysql | ResourceKind::Redis
            if place == Place::Own =>
        {
            out.insert("iam_auth".into(), json!(false));
        }
        ResourceKind::Mongodb if place == AWS => {
            out.insert("flavor".into(), json!("documentdb"));
        }
        ResourceKind::Opensearch | ResourceKind::Rabbitmq | ResourceKind::Kafka if moved => {
            out.insert("aws".into(), json!(place == AWS));
        }
        _ => {}
    }
    // An unmoved resource that says nothing keeps saying nothing, unless its
    // login needs it.
    if let Place::Cloud(cloud @ (Provider::Gcp | Provider::Azure)) = place
        && (moved || identity)
        && matches!(
            kind,
            ResourceKind::Postgres
                | ResourceKind::Mysql
                | ResourceKind::Redis
                | ResourceKind::Kafka
        )
    {
        out.insert("cloud".into(), json!(cloud.as_str()));
    }
}

/// The target's section from the answers, over `base` when editing: fields
/// the form doesn't show keep their value.
fn target(
    kind: ResourceKind,
    place: Place,
    a: &Answers,
    base: Option<&Document>,
) -> (Value, Problems) {
    let mut problems = Problems::new();
    let before = base.map(|doc| {
        let old = place_of(kind, doc);
        (old, login(kind, old, &answers(kind, old, doc)))
    });
    let login = login(kind, place, a);
    let moved = before.is_none_or(|(old, _)| old != place);
    let mut out: Map<String, Value> = base
        .and_then(|d| serde_json::to_value(d).ok())
        .and_then(|v| v["spec"][kind.as_str()].as_object().cloned())
        .unwrap_or_default();
    let kept = Value::Object(out.clone());
    let own_roles = custom_roles(kind, base);
    if let Some((old, _)) = before.filter(|_| moved) {
        for field in fields(kind, old) {
            out.remove(field.name);
        }
        for name in ["cloud", "aws", "flavor"] {
            out.remove(name);
        }
    }
    place_settings(kind, place, login, moved, &mut out);
    for field in fields(kind, place) {
        if field.when.is_some_and(|w| w != login) {
            // Another kind of login: its settings go when the login does.
            if before.is_none_or(|(_, old)| old != login) {
                out.remove(field.name);
            }
            continue;
        }
        if field.name == BOOTSTRAP {
            continue;
        }
        let text = answer(a, field.name);
        let mut bad = |why: String| problems.push((field.name.to_owned(), why));
        if field.required && text.is_empty() {
            bad("Fill this in.".into());
            continue;
        }
        let value = match field.input {
            Input::Check => Some(json!(text == "true")),
            Input::Login(options) => {
                let picked = match a.get(field.name) {
                    None => options.first().map(|(v, _, _)| *v),
                    Some(_) => options.iter().map(|(v, _, _)| *v).find(|v| *v == text),
                };
                match picked {
                    None => {
                        bad("Pick one of the choices.".into());
                        None
                    }
                    // What it already meant stays written as it was.
                    Some(v) if !moved && login_value(kind, place, field.name, &kept) == v => {
                        kept.get(field.name).cloned()
                    }
                    Some("") => None,
                    Some(v) if field.name == "iam_auth" => Some(json!(v == "true")),
                    Some(v) => Some(json!(v)),
                }
            }
            _ if text.is_empty() => None,
            Input::List => Some(json!(list(text))),
            Input::Choice(options) if !options.iter().any(|(v, _)| *v == text) => {
                bad("Pick one of the choices.".into());
                None
            }
            Input::Identities | Input::Identity => {
                let Place::Cloud(cloud) = place else { continue };
                let read = if field.input == Input::Identities {
                    identity_map(text, cloud).map(|m| json!(m))
                } else {
                    identity(text, cloud).map(|i| json!(i))
                };
                read.map_err(bad).ok()
            }
            Input::Text | Input::Choice(_) => {
                if let Some(why) = malformed(field.name, text) {
                    bad(why.to_owned());
                }
                Some(json!(text))
            }
        };
        match value {
            Some(v) => out.insert(field.name.to_owned(), v),
            None => out.remove(field.name),
        };
    }
    problems.extend(goes_together(kind, place, login, a, own_roles));
    if !own_roles && kind != ResourceKind::Redshift {
        match answer(a, BOOTSTRAP) {
            "" => out.remove("bootstrap"),
            database => out.insert("bootstrap".into(), declared_roles(database)),
        };
    }
    (Value::Object(out), problems)
}

/// The login option a saved target means, also when it leaves it out.
fn login_value(kind: ResourceKind, place: Place, field: &str, target: &Value) -> String {
    match &target[field] {
        Value::Bool(b) => b.to_string(),
        Value::String(s) => s.clone(),
        _ if kind == ResourceKind::Kafka => match place {
            AWS if target["aws"] == true => "aws-msk-iam".into(),
            GCP | AZURE if target["cloud"].is_string() => String::new(),
            _ => "plain".into(),
        },
        _ => String::new(),
    }
}

/// What a value must look like, said before the policy's own check so that
/// every mistake on the step shows at once.
fn malformed(field: &str, text: &str) -> Option<&'static str> {
    let ok = match field {
        "address" | "endpoint" => text.rsplit_once(':').is_some_and(|(host, port)| {
            !host.is_empty()
                && !host.contains("://")
                && !host.contains(char::is_whitespace)
                && port.parse::<u16>().is_ok_and(|p| p != 0)
        }),
        "host_key" => ssh_key::PublicKey::from_openssh(text).is_ok(),
        _ => true,
    };
    if ok {
        return None;
    }
    Some(if field == "host_key" {
        "This is not an SSH public key. It looks like: ssh-ed25519 AAAA..."
    } else {
        "Write it as host:port, such as db.internal:5432."
    })
}

/// Fields that need each other.
fn goes_together(
    kind: ResourceKind,
    place: Place,
    login: Login,
    a: &Answers,
    own_roles: bool,
) -> Problems {
    let mut problems = Problems::new();
    let given = |name: &str| !answer(a, name).is_empty();
    let mut need = |ok: bool, name: &str, why: &str| {
        if !ok {
            problems.push((name.to_owned(), why.to_owned()));
        }
    };
    let identity = login == Login::Identity;
    if kind == ResourceKind::Redshift && identity {
        need(
            given("cluster_identifier") || given("workgroup"),
            "cluster_identifier",
            "Give the cluster identifier, or a workgroup.",
        );
    }
    if kind == ResourceKind::Mongodb && place == Place::Own && identity {
        need(
            answer(a, "flavor") == "atlas",
            "auth",
            "Only MongoDB Atlas takes an AWS role. Pick Atlas, or another login.",
        );
    }
    if given(BOOTSTRAP) && !own_roles {
        let by_identity = identity && given("admin_identity");
        let azure = identity && place == AZURE;
        need(
            given("admin_user") || (place == GCP && by_identity),
            "admin_user",
            "Creating roles needs an admin login.",
        );
        if azure {
            need(
                by_identity,
                "admin_identity",
                "Only an Entra administrator can create the roles: give its identity.",
            );
        } else {
            need(
                given("admin_password_file") || by_identity,
                "admin_password_file",
                "Creating roles needs the admin's password file.",
            );
        }
        if identity && let Place::Cloud(cloud @ (Provider::Gcp | Provider::Azure)) = place {
            let known = identity_map(answer(a, "identities"), cloud).unwrap_or_default();
            need(
                known.is_empty()
                    || ["limen_read", "limen_write"]
                        .iter()
                        .all(|r| known.contains_key(*r)),
                "identities",
                "Creating roles needs an identity for limen_read and one for limen_write.",
            );
        }
    }
    problems
}

/// The resource document, checked the way the policy checks it. `base` is
/// the document being edited.
pub fn resource(
    kind: ResourceKind,
    place: Place,
    a: &Answers,
    base: Option<&Document>,
) -> Result<Document, Problems> {
    let mut problems = Problems::new();
    let name = answer(a, "name");
    if name.is_empty() {
        problems.push(("name".into(), "Fill this in.".into()));
    } else if !valid_name(name) {
        problems.push(("name".into(), BAD_NAME.into()));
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
    let (section, more) = target(kind, place, a, base);
    doc["spec"][kind.as_str()] = section;
    problems.extend(more);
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
    checked(doc).map_err(|why| vec![(blame(kind, place, &why), why)])
}

const BAD_NAME: &str = "Use lower-case letters, digits, dots, dashes and underscores.";

fn valid_name(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
}

/// The field a refusal by the policy's own checks is about, if it names one
/// that is on the form.
fn blame(kind: ResourceKind, place: Place, why: &str) -> String {
    if why.contains("worker_selector") {
        return "selector".into();
    }
    fields(kind, place)
        .iter()
        .map(|f| f.name)
        // `admin_identity must not be a role's identity` is about the first.
        .chain(["identities"])
        .filter(|name| why.contains(name))
        .min_by_key(|name| why.find(name))
        .unwrap_or_default()
        .to_owned()
}

/// Who people can act as there, as far as the answers say.
#[must_use]
pub fn known_principals(place: Place, a: &Answers) -> Vec<String> {
    if let Place::Cloud(cloud) = place
        && let Ok(known) = identity_map(answer(a, "identities"), cloud)
        && !known.is_empty()
    {
        return known.into_keys().collect();
    }
    if answer(a, BOOTSTRAP).is_empty() {
        Vec::new()
    } else {
        vec!["limen_read".into(), "limen_write".into()]
    }
}

/// The new role and, when groups are named, the mapping that gives it to
/// them. Empty when the answers ask for none. The role selects this one
/// resource by name, so it can't open anything else.
pub fn role(kind: ResourceKind, a: &Answers) -> Result<Vec<Document>, Problems> {
    if answer(a, "role_mode") != "new" {
        return Ok(Vec::new());
    }
    let mut problems = Problems::new();
    let name = answer(a, "role_name");
    if name.is_empty() {
        problems.push(("role_name".into(), "Name the role.".into()));
    } else if !valid_name(name) {
        problems.push(("role_name".into(), BAD_NAME.into()));
    }
    let mut rule = json!({
        "resources": { "kind": [kind.as_str()], "names": [answer(a, "name")] }
    });
    if let Some((section, who, _, databases)) = grant(kind) {
        let principals = list(answer(a, "role_as"));
        if principals.is_empty() {
            problems.push(("role_as".into(), "Say who people act as there.".into()));
        } else if section == "db" && !principals.iter().all(|r| limen_policy::valid_db_role(r)) {
            problems.push((
                "role_as".into(),
                "Database roles start with limen_, then lower-case letters, digits or underscores."
                    .into(),
            ));
        }
        rule[section] = json!({ who: principals });
        let named = list(answer(a, "role_databases"));
        if databases && !named.is_empty() {
            rule[section]["databases"] = json!(named);
        }
    } else {
        rule[kind.as_str()] = json!({});
    }
    // One per line only: a directory's group names can hold commas.
    let groups = split(answer(a, "role_groups"), &['\n']);
    if groups.iter().any(|g| g.len() > 256) {
        problems.push((
            "role_groups".into(),
            "A group name has at most 256 characters.".into(),
        ));
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    let mut out = vec![json!({
        "kind": "role", "version": "v1",
        "metadata": { "name": name },
        "spec": { "allow": [rule] },
    })];
    if !groups.is_empty() {
        out.push(json!({
            "kind": "role_mapping", "version": "v1",
            "metadata": { "name": name },
            "spec": groups.iter().map(|g| json!({ "idp_group": g, "roles": [name] })).collect::<Vec<_>>(),
        }));
    }
    let whole = |e: String| vec![(String::new(), e)];
    let docs = out
        .into_iter()
        .map(serde_json::from_value)
        .collect::<Result<Vec<Document>, _>>()
        .map_err(|e| whole(e.to_string()))?;
    Policy::from_documents(docs.clone()).map_err(|e| whole(e.to_string()))?;
    Ok(docs)
}

/// Parse a built document strictly, and run the policy's own checks on it.
fn checked(value: Value) -> Result<Document, String> {
    let doc: Document = serde_json::from_value(value).map_err(|e| e.to_string())?;
    Policy::from_documents([doc.clone()]).map_err(|e| e.to_string())?;
    Ok(doc)
}

/// `doc` as YAML a person would write: without the lines that only repeat a
/// default. A line goes only if the document still reads back the same.
pub fn yaml(doc: &Document) -> Result<String, String> {
    let full = serde_saphyr::to_string(doc).map_err(|e| e.to_string())?;
    let mut lines: Vec<&str> = full.lines().collect();
    let mut i = lines.len();
    while i > 0 {
        i -= 1;
        // How the worker logs in is worth reading, default or not.
        let filler = lines[i].split_once(": ").is_some_and(|(key, value)| {
            key.trim() != "iam_auth" && ["{}", "[]", "false", "true", "null"].contains(&value)
        });
        if !filler {
            continue;
        }
        let mut without = lines.clone();
        without.remove(i);
        let text = without.join("\n");
        if Policy::parse_yaml_documents([("x.yaml", text.as_str())])
            .is_ok_and(|back| back.len() == 1 && back[0] == *doc)
        {
            lines = without;
        }
    }
    Ok(format!("{}\n", lines.join("\n")))
}

/// The answers that would produce `doc`, for editing it in `place`.
#[must_use]
pub fn answers(kind: ResourceKind, place: Place, doc: &Document) -> Answers {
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
    let t = &value["spec"][kind.as_str()];
    let moved = place_of(kind, doc) != place;
    for field in fields(kind, place) {
        let v = &t[field.name];
        let shown = match field.input {
            // Another cloud's identities mean nothing here.
            Input::Identities | Input::Identity if moved => String::new(),
            _ if field.name == BOOTSTRAP => simple_bootstrap(t).unwrap_or_default().to_owned(),
            Input::Login(options) => {
                let now = login_value(kind, place, field.name, t);
                // Moving to another place: its first choice, if this one isn't there.
                if options.iter().any(|(v, _, _)| *v == now) {
                    now
                } else {
                    options[0].0.to_owned()
                }
            }
            Input::Identities => v
                .as_object()
                .into_iter()
                .flatten()
                .map(|(role, id)| format!("{role} = {}", identity_text(id)))
                .collect::<Vec<_>>()
                .join("\n"),
            Input::Identity => identity_text(v),
            _ => text(v),
        };
        out.insert(field.name.to_owned(), shown);
    }
    out
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    const A: &str = "0a1b2c3d-0000-1111-2222-333344445555";
    const B: &str = "0a1b2c3d-0000-1111-2222-333344445556";

    /// Good answers for every type in every place: a new type fails to
    /// compile here until it has some. The first way to log in is picked.
    pub fn sample(kind: ResourceKind, place: Place) -> Answers {
        let mut own: Vec<(&str, String)> = match kind {
            ResourceKind::Ssh => vec![
                ("address", "web-1.internal:22".into()),
                (
                    "host_key",
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAkWE808+SBJ5tbkLTrbcpmj4Qg2UvqRG/CYJgBwP1S".into(),
                ),
            ],
            ResourceKind::Postgres | ResourceKind::Mysql => vec![
                ("engine", "mariadb".into()),
                ("endpoint", "db.internal:5432".into()),
                ("password_dir", "/etc/limen/db".into()),
                ("tls_ca_file", "/etc/limen/ca.pem".into()),
                ("admin_user", "limen_admin".into()),
                ("admin_password_file", "/etc/limen/admin".into()),
                (BOOTSTRAP, "orders".into()),
            ],
            ResourceKind::Redshift => vec![
                ("endpoint", "dw.internal:5439".into()),
                ("password_dir", "/etc/limen/db".into()),
                ("workgroup", "dw".into()),
                ("tls_ca_file", "/etc/limen/ca.pem".into()),
            ],
            ResourceKind::Redis => vec![
                ("endpoint", "cache:6379".into()),
                ("cache_name", "cache".into()),
                ("engine", "valkey".into()),
            ],
            ResourceKind::Kubernetes => vec![(
                "cluster_name",
                if place == Place::Own { "staging" } else { "acme/place/staging" }.into(),
            )],
            ResourceKind::Mongodb => vec![
                ("endpoint", "mongo-0.internal:27017".into()),
                ("flavor", "standard".into()),
                ("credentials_dir", "/etc/limen/mongo".into()),
                ("tls_ca_file", "/etc/limen/ca.pem".into()),
                ("hosts", "*.internal".into()),
            ],
            ResourceKind::Opensearch => vec![("endpoint", "search:443".into())],
            ResourceKind::Elasticsearch => vec![("endpoint", "es:9200".into())],
            ResourceKind::Rabbitmq => vec![("endpoint", "rabbit:5671".into())],
            ResourceKind::Kafka => vec![(
                "endpoint",
                if place == AZURE { "ns.servicebus.windows.net:9093" } else { "kafka:9093" }.into(),
            )],
            ResourceKind::Web => vec![
                ("address", "grafana:443".into()),
                ("host", "grafana.apps.example.com".into()),
                ("tls_ca_file", "/etc/limen/ca.pem".into()),
            ],
            ResourceKind::Tcp => vec![("address", "cache:9000".into())],
        };
        if place == AWS {
            own.push(("region", "eu-west-1".into()));
        }
        match place {
            GCP => {
                own.push(("identities", "limen_read = limen-read@acme-prod.iam.gserviceaccount.com\nlimen_write = limen-write@acme-prod.iam.gserviceaccount.com".into()));
            }
            AZURE => {
                own.push((
                    "identities",
                    format!("limen_read = {A} {B}\nlimen_write = {B} {A}"),
                ));
                own.push((
                    "admin_identity",
                    "1a1b2c3d-0000-1111-2222-333344445555 1a1b2c3d-0000-1111-2222-333344445556"
                        .into(),
                ));
            }
            _ => {}
        }
        [
            ("name", "thing"),
            ("labels", "env=dev"),
            ("selector", "pool=dev"),
        ]
        .into_iter()
        .map(|(k, v)| (k, v.to_owned()))
        .chain(own)
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
    }

    /// Every type, in every place, with every way to log in there.
    pub fn every_form() -> Vec<(ResourceKind, Place, Answers)> {
        let mut out = Vec::new();
        for kind in ResourceKind::ALL {
            for (place, _) in places(kind) {
                let base = sample(kind, *place);
                let login = fields(kind, *place)
                    .into_iter()
                    .find_map(|f| match f.input {
                        Input::Login(options) => Some((f.name, options)),
                        _ => None,
                    });
                let Some((name, options)) = login else {
                    out.push((kind, *place, base));
                    continue;
                };
                for (value, _, login) in options {
                    let mut a = base.clone();
                    a.insert(name.into(), (*value).into());
                    if kind == ResourceKind::Mongodb && *login == Login::Identity {
                        a.insert("flavor".into(), "atlas".into());
                    }
                    out.push((kind, *place, a));
                }
            }
        }
        out
    }

    fn parse(yaml: &str) -> Document {
        Policy::parse_yaml_documents([("x", yaml)])
            .expect("parses")
            .remove(0)
    }

    #[test]
    fn every_type_in_every_place_builds_and_an_untouched_edit_changes_nothing() {
        let forms = every_form();
        assert!(forms.len() > 40, "{}", forms.len());
        for (kind, place, a) in forms {
            let what = format!("{} on {}: {a:?}", kind.as_str(), place.label());
            let doc = resource(kind, place, &a, None).unwrap_or_else(|p| panic!("{what}: {p:?}"));
            let Document::Resource(r) = &doc else {
                panic!("not a resource")
            };
            assert_eq!(r.spec.kinds(), vec![kind]);
            assert_eq!(parse(&yaml(&doc).expect("yaml")), doc, "{what}");
            // Editing it without touching anything changes nothing, whether
            // the document gives its place away or not.
            let on = place_of(kind, &doc);
            let again = resource(kind, on, &answers(kind, on, &doc), Some(&doc))
                .unwrap_or_else(|p| panic!("editing {what}: {p:?}"));
            assert_eq!(again, doc, "{what}");
            if login(kind, place, &a) == Login::Identity && kind != ResourceKind::Mongodb {
                assert_eq!(on, place, "{what}");
            }
        }
    }

    #[test]
    fn each_cloud_gets_its_own_settings_and_no_other() {
        for (kind, place, a) in every_form() {
            let doc = resource(kind, place, &a, None).expect("builds");
            let t = serde_json::to_value(&doc).expect("json")["spec"][kind.as_str()].clone();
            let what = format!("{} on {}: {t}", kind.as_str(), place.label());
            match place {
                GCP | AZURE if fields(kind, place).iter().any(|f| f.name == "identities") => {
                    assert_eq!(t["cloud"], place.id(), "{what}");
                    let identity = login(kind, place, &a) == Login::Identity;
                    let given = t["identities"].as_object().is_some_and(|m| !m.is_empty());
                    assert_eq!(given, identity, "{what}");
                    assert!(t["region"].is_null() && t["aws"] != true, "{what}");
                }
                _ => assert!(
                    t["cloud"].is_null()
                        && t["identities"].as_object().is_none_or(Map::is_empty)
                        && t["admin_identity"].is_null(),
                    "{what}"
                ),
            }
        }
    }

    #[test]
    fn moving_a_resource_leaves_nothing_of_the_old_place_behind() {
        let kind = ResourceKind::Postgres;
        for (from, _) in places(kind) {
            let old = resource(kind, *from, &sample(kind, *from), None).expect("builds");
            for (to, _) in places(kind) {
                let mut a = answers(kind, *to, &old);
                for (k, v) in sample(kind, *to) {
                    a.insert(k, v);
                }
                if let Some(options) = fields(kind, *to).iter().find_map(|f| match f.input {
                    Input::Login(o) => Some(o),
                    _ => None,
                }) {
                    a.insert("iam_auth".into(), options[0].0.into());
                }
                let moved = resource(kind, *to, &a, Some(&old)).expect("moves");
                let fresh = resource(kind, *to, &sample(kind, *to), None).expect("builds");
                assert_eq!(moved, fresh, "{} to {}", from.label(), to.label());
            }
        }
    }

    #[test]
    fn every_type_gets_a_role_for_that_resource_only() {
        for (kind, place, mut a) in every_form() {
            assert_eq!(role(kind, &a), Ok(Vec::new()), "no role unless asked for");
            a.insert("role_mode".into(), "new".into());
            a.insert("role_name".into(), "thing-users".into());
            a.insert("role_as".into(), "limen_read".into());
            let docs = role(kind, &a).unwrap_or_else(|p| panic!("{}: {p:?}", kind.as_str()));
            let [Document::Role(r)] = docs.as_slice() else {
                panic!("not one role")
            };
            assert_eq!(
                r.spec.allow[0].resources.names,
                Some(vec!["thing".to_owned()])
            );
            // Named groups get it, commas and all.
            a.insert("role_groups".into(), "ops\nCN=dba,OU=eng\n".into());
            let mut docs = role(kind, &a).expect("with groups");
            let Some(Document::RoleMapping(m)) = docs.get(1) else {
                panic!("no mapping")
            };
            let groups: Vec<_> = m.spec.iter().map(|g| g.idp_group.as_str()).collect();
            assert_eq!(groups, ["ops", "CN=dba,OU=eng"]);
            assert!(m.spec.iter().all(|g| g.roles == ["thing-users"]));
            docs.push(resource(kind, place, &a, None).expect("resource"));
            Policy::from_documents(docs).expect("they go together");
        }
    }

    #[test]
    fn nothing_that_weakens_a_check_is_offered() {
        for (kind, place, good) in every_form() {
            for field in fields(kind, place) {
                assert!(!["insecure_dev", "tls", "delegated"].contains(&field.name));
            }
            let mut a = good.clone();
            a.insert("insecure_dev".into(), "true".into());
            a.insert("tls".into(), "false".into());
            assert_eq!(
                resource(kind, place, &a, None),
                resource(kind, place, &good, None),
                "a forged field is ignored"
            );
        }
    }

    #[test]
    fn every_problem_on_the_step_names_its_field_at_once() {
        let mut a = sample(ResourceKind::Postgres, AWS);
        for (k, v) in [
            ("name", "Bad Name"),
            ("endpoint", "no-port"),
            ("labels", "env"),
            ("region", ""),
        ] {
            a.insert(k.into(), v.into());
        }
        let problems = resource(ResourceKind::Postgres, AWS, &a, None).expect_err("refused");
        let named: Vec<&str> = problems.iter().map(|(f, _)| f.as_str()).collect();
        assert_eq!(named, ["name", "labels", "endpoint", "region"]);

        let mut a = sample(ResourceKind::Ssh, Place::Own);
        a.insert("host_key".into(), "ssh-ed25519 nonsense".into());
        a.insert("address".into(), "https://web-1:22".into());
        let problems = resource(ResourceKind::Ssh, Place::Own, &a, None).expect_err("refused");
        let named: Vec<&str> = problems.iter().map(|(f, _)| f.as_str()).collect();
        assert_eq!(named, ["address", "host_key"]);
    }

    #[test]
    fn identities_are_checked_line_by_line() {
        let refused = |place, text: &str| {
            let mut a = sample(ResourceKind::Mysql, place);
            a.insert("identities".into(), text.into());
            let p = resource(ResourceKind::Mysql, place, &a, None).expect_err("refused");
            assert_eq!(p[0].0, "identities", "{p:?}");
        };
        for text in [
            "",
            "limen_read",
            "limen_read = someone@example.com",
            "limen_read = a b",
        ] {
            refused(GCP, text);
            refused(AZURE, text);
        }
        // One per role, for the roles Limen creates too, and never shared.
        refused(
            GCP,
            "limen_read = limen-read@acme-prod.iam.gserviceaccount.com",
        );
        let shared = "limen-read@acme-prod.iam.gserviceaccount.com";
        refused(
            GCP,
            &format!("limen_read = {shared}\nlimen_write = {shared}"),
        );
        refused(
            GCP,
            &format!("limen_read = {shared}\nlimen_read = {shared}"),
        );
        refused(AZURE, &format!("limen_read = {A}"));
    }

    #[test]
    fn editing_keeps_what_the_form_does_not_show() {
        let doc = parse(
            "kind: resource\nversion: v1\nmetadata: { name: thing }\nspec:\n  redis: { endpoint: \"cache:6379\", iam_auth: false, tls: false, audit: { redact_keys: true } }\n",
        );
        let kind = ResourceKind::Redis;
        let mut a = answers(kind, Place::Own, &doc);
        a.insert("endpoint".into(), "cache-2:6379".into());
        let Document::Resource(r) = resource(kind, Place::Own, &a, Some(&doc)).expect("edits")
        else {
            panic!("not a resource")
        };
        let t = r.spec.redis.expect("redis");
        assert_eq!(t.endpoint, "cache-2:6379");
        assert!(!t.tls && t.audit.redact_keys);
    }

    #[test]
    fn simple_roles_can_be_edited_and_others_are_kept() {
        let kind = ResourceKind::Postgres;
        let doc = resource(kind, AWS, &sample(kind, AWS), None).expect("builds");
        assert!(!custom_roles(kind, Some(&doc)));
        let mut a = answers(kind, AWS, &doc);
        assert_eq!(a[BOOTSTRAP], "orders", "shown");
        a.insert(BOOTSTRAP.into(), String::new());
        let Document::Resource(r) = resource(kind, AWS, &a, Some(&doc)).expect("edits") else {
            panic!("not a resource")
        };
        assert_eq!(r.spec.postgres.expect("postgres").bootstrap, Vec::new());

        let custom = parse(
            &yaml(&doc)
                .expect("yaml")
                .replace("limen_write", "limen_app"),
        );
        assert!(custom_roles(kind, Some(&custom)));
        let a = answers(kind, AWS, &custom);
        assert_eq!(a[BOOTSTRAP], "");
        assert_eq!(resource(kind, AWS, &a, Some(&custom)), Ok(custom.clone()));
    }

    #[test]
    fn copied_yaml_has_no_filler_and_still_says_how_the_worker_logs_in() {
        let kind = ResourceKind::Postgres;
        let mut a = sample(kind, Place::Own);
        a.insert(BOOTSTRAP.into(), String::new());
        let text = yaml(&resource(kind, Place::Own, &a, None).expect("builds")).expect("yaml");
        for filler in ["{}", "[]", "null", "insecure_dev"] {
            assert!(!text.contains(filler), "{text}");
        }
        assert!(text.contains("iam_auth: false"), "{text}");
    }
}
