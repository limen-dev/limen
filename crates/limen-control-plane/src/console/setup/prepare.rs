//! What to run on the target and on the worker, filled in with the answers
//! (ADR-0059, step 3). Text to copy: Limen runs none of it. Pure.

use limen_core::resource::ResourceKind;

use super::fields::{Answers, BOOTSTRAP};

/// One thing to do, with something to copy when there is a command or a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub title: String,
    pub text: String,
    pub code: Option<String>,
}

fn block(title: &str, text: &str, code: impl Into<Option<String>>) -> Block {
    Block {
        title: title.to_owned(),
        text: text.to_owned(),
        code: code.into(),
    }
}

/// A shell word. What was typed may hold anything, and people paste these.
fn sh(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_./:@%+=-".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// An SQL identifier, quoted the way the server does it.
fn ident(name: &str, quote: char) -> String {
    let doubled = format!("{quote}{quote}");
    format!("{quote}{}{quote}", name.replace(quote, &doubled))
}

fn json_text(value: &serde_json::Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_default()
}

/// The steps for one type. `ssh_ca` is the public key of the SSH user CA;
/// `other_cloud` is a target on Google Cloud or Azure (ADR-0057).
#[must_use]
pub fn steps(kind: ResourceKind, a: &Answers, ssh_ca: &str, other_cloud: bool) -> Vec<Block> {
    let get = |name: &str| a.get(name).map_or("", |v| v.trim());
    let identities =
        get("iam_auth") == "true" || (kind == ResourceKind::Kafka && get("sasl").is_empty());
    if other_cloud && identities {
        return vec![block(
            "Check the cloud identities",
            "This resource signs in with one Google Cloud or Azure identity per role. They are in its YAML, on the Policy page: this form keeps them and can't change them. The guide for your cloud says what each one needs.",
            None,
        )];
    }
    let (name, endpoint) = (get("name"), get("endpoint"));
    match kind {
        ResourceKind::Ssh => ssh(get("address"), ssh_ca),
        ResourceKind::Postgres | ResourceKind::Mysql | ResourceKind::Redshift => database(kind, a),
        ResourceKind::Redis if get("iam_auth") == "true" => vec![
            block(
                "Create an ElastiCache user for IAM",
                "Its name must equal its ID, with authentication mode IAM, in the replication group's user group. Needs Redis OSS 7.0 or Valkey 7.2, with encryption in transit.",
                None,
            ),
            block(
                "Let the worker connect",
                "Allow elasticache:Connect on the replication group and the user, on the worker's AWS role.",
                None,
            ),
            ca_flag("LIMEN_REDIS_CA_FILE", "the Amazon bundle for ElastiCache"),
        ],
        ResourceKind::Redis => vec![
            block(
                "Create a Redis user",
                "One per Redis user your roles will name. The worker needs the connection commands and COMMAND.",
                "ACL SETUSER read on '>CHANGE_ME' '~*' +@read +@connection +command".to_owned(),
            ),
            credentials(
                "LIMEN_REDIS_CREDENTIALS_FILE",
                &serde_json::json!({ name: { "read": "CHANGE_ME" } }),
            ),
            ca_flag("LIMEN_REDIS_CA_FILE", "the bundle that signs the server's certificate"),
        ],
        ResourceKind::Mongodb => mongodb(a),
        ResourceKind::Opensearch if get("aws") == "true" => vec![
            block(
                "Map the worker's AWS role",
                "With fine-grained access control, map the worker's IAM role as a backend role to an OpenSearch role with the privileges your Limen roles need.",
                None,
            ),
            ca_flag("LIMEN_SEARCH_CA_FILE", "the Amazon bundle"),
        ],
        ResourceKind::Opensearch | ResourceKind::Elasticsearch => vec![
            block(
                "Create the engine's users and roles",
                "One login per engine role your Limen roles will name, with least privilege.",
                None,
            ),
            credentials(
                "LIMEN_SEARCH_CREDENTIALS_FILE",
                &serde_json::json!({ name: { "read": { "basic": { "username": "read", "password": "CHANGE_ME" } } } }),
            ),
            ca_flag("LIMEN_SEARCH_CA_FILE", "the bundle that signs the server's certificate"),
        ],
        ResourceKind::Rabbitmq => vec![
            block(
                "Create a broker user",
                "With only the permissions its Limen roles need. This one may read in the vhost /.",
                "rabbitmqctl add_user consumer CHANGE_ME\nrabbitmqctl set_permissions -p / consumer '' '' '.*'".to_owned(),
            ),
            credentials(
                "LIMEN_BROKER_CREDENTIALS_FILE",
                &serde_json::json!({ name: { "consumer": "CHANGE_ME" } }),
            ),
            ca_flag("LIMEN_BROKER_CA_FILE", "the AWS bundle for Amazon MQ"),
        ],
        ResourceKind::Kafka if get("sasl") == "aws-msk-iam"
            || (get("aws") == "true" && get("sasl").is_empty()) => vec![
            block(
                "Let the worker connect",
                "Allow kafka-cluster:Connect, and the topic and group actions your Limen roles need, on the worker's AWS role.",
                None,
            ),
            ca_flag("LIMEN_BROKER_CA_FILE", "the AWS bundle"),
        ],
        ResourceKind::Kafka => vec![
            block(
                "Create a broker user and its ACLs",
                "With only what its Limen roles need. This one may read every topic.",
                format!(
                    "kafka-acls --bootstrap-server {} --add --allow-principal User:consumer --operation Read --topic '*' --group '*'",
                    sh(endpoint)
                ),
            ),
            credentials(
                "LIMEN_BROKER_CREDENTIALS_FILE",
                &serde_json::json!({ name: { "consumer": "CHANGE_ME" } }),
            ),
            ca_flag("LIMEN_BROKER_CA_FILE", "the bundle that signs the brokers' certificates"),
        ],
        ResourceKind::Kubernetes => vec![
            block(
                "Apply Limen's service account and your groups",
                "From a checkout of the Limen repository: a service account that can only impersonate, and the groups your roles will name, bound to cluster roles.",
                "kubectl apply -f deploy/kubernetes/access/limen-kube-worker.yaml\nkubectl apply -f deploy/kubernetes/access/limen-groups.yaml".to_owned(),
            ),
            block(
                "Run one worker in the cluster",
                "It serves exactly this cluster. In a pod, the API server address, CA and token come from the pod.",
                format!("LIMEN_KUBE_CLUSTER={}", sh(get("cluster_name"))),
            ),
        ],
        ResourceKind::Web => vec![
            block(
                "Point the public name at Limen",
                "The DNS name must lead to the Limen proxy, and the proxy's certificate must cover it.",
                get("host").to_owned(),
            ),
            block(
                "Put the CA file on the worker",
                "It must be the bundle that signs the app's own certificate. Plain HTTP apps aren't offered here.",
                get("tls_ca_file").to_owned(),
            ),
        ],
        ResourceKind::Tcp => vec![block(
            "Let the worker reach it",
            "Allow the worker's network to connect to this address, and nothing else it doesn't need. Limen can't see inside a raw TCP stream, so access is decided when it opens.",
            get("address").to_owned(),
        )],
    }
}

fn ssh(address: &str, ssh_ca: &str) -> Vec<Block> {
    let (host, port) = address.rsplit_once(':').unwrap_or((address, "22"));
    let host = host.trim_matches(['[', ']']);
    vec![
        block(
            "Trust Limen's SSH CA on the host",
            "The logins your roles name must exist on the host.",
            format!(
                "sudo tee /etc/ssh/limen-user-ca.pub >/dev/null <<'CA'\n{}\nCA\nsudo tee /etc/ssh/sshd_config.d/limen.conf >/dev/null <<'CONF'\nTrustedUserCAKeys /etc/ssh/limen-user-ca.pub\nLogLevel VERBOSE\nCONF\nsudo sshd -t && sudo systemctl reload sshd",
                ssh_ca.trim()
            ),
        ),
        block(
            "Check the host key",
            "This prints the key the host shows on the network. Compare it with one you got another way (the cloud console, the image's build log), and with the one in step 1.",
            format!(
                "ssh-keyscan -p {} -t ed25519 {} 2>/dev/null | cut -d' ' -f2,3",
                sh(port),
                sh(host)
            ),
        ),
    ]
}

fn database(kind: ResourceKind, a: &Answers) -> Vec<Block> {
    let get = |name: &str| a.get(name).map_or("", |v| v.trim());
    let mut out = vec![block(
        "Put the CA file on the worker",
        "It signs the database's certificate. Limen won't connect unverified.",
        get("tls_ca_file").to_owned(),
    )];
    let iam = get("iam_auth") == "true";
    let database = get(BOOTSTRAP);
    if !database.is_empty() {
        let (admin, mysql) = (get("admin_user"), kind == ResourceKind::Mysql);
        let sql = if mysql {
            let (admin, db) = (
                format!("'{}'@'%'", admin.replace('\'', "''")),
                ident(database, '`'),
            );
            format!(
                "CREATE USER {admin} IDENTIFIED BY 'CHANGE_ME' REQUIRE SSL;\nGRANT CREATE USER ON *.* TO {admin};\nGRANT SELECT, INSERT, UPDATE, DELETE ON {db}.* TO {admin} WITH GRANT OPTION;\nGRANT SELECT ON mysql.* TO {admin};"
            )
        } else {
            let (admin, db) = (ident(admin, '"'), ident(database, '"'));
            let rds = if iam {
                format!("\nGRANT rds_iam TO {admin} WITH ADMIN OPTION;")
            } else {
                String::new()
            };
            format!(
                "CREATE ROLE {admin} LOGIN CREATEROLE PASSWORD 'CHANGE_ME';\nALTER DATABASE {db} OWNER TO {admin};\nGRANT ALL ON ALL TABLES IN SCHEMA public TO {admin} WITH GRANT OPTION;{rds}"
            )
        };
        out.push(block(
            "Create the admin login",
            "Run it on the database. Limen uses this login only to create limen_read and limen_write. Never give it the master user.",
            sql,
        ));
        out.push(block(
            "Give the worker its password",
            "As a file with mode 0400, from your secret store.",
            get("admin_password_file").to_owned(),
        ));
        out.push(block(
            "After saving: create the roles",
            "With the worker's usual flags, as a separate task. The first command only shows what would change.",
            "limen-worker --db-bootstrap-once --db-bootstrap-check\nlimen-worker --db-bootstrap-once".to_owned(),
        ));
    } else if !iam {
        out.push(block(
            "Create the database roles",
            "One login per role your Limen roles will name. Names start with limen_. Put each password in a file named for the role, in this directory on the worker, with mode 0400.",
            get("password_dir").to_owned(),
        ));
    }
    if iam && kind != ResourceKind::Redshift {
        out.push(block(
            "Let the worker log in",
            "Allow rds-db:connect on the limen_* users of this database, on the worker's AWS role.",
            json_text(&serde_json::json!({
                "Effect": "Allow",
                "Action": "rds-db:connect",
                "Resource": format!("arn:aws:rds-db:{}:ACCOUNT_ID:dbuser:DB_RESOURCE_ID/limen_*", get("region")),
            })),
        ));
    } else if iam {
        out.push(block(
            "Let the worker log in",
            "Allow redshift:GetClusterCredentials (or redshift-serverless:GetCredentials) on the worker's AWS role, and create the limen_* users.",
            None,
        ));
    }
    out
}

fn mongodb(a: &Answers) -> Vec<Block> {
    let get = |name: &str| a.get(name).map_or("", |v| v.trim());
    let mut out = vec![block(
        "Put the CA file on the worker",
        "It signs the server's certificate. For Atlas use the system bundle, for DocumentDB the AWS global bundle.",
        get("tls_ca_file").to_owned(),
    )];
    if get("auth") == "aws" {
        out.push(block(
            "Let the worker's AWS role log in",
            "Add it as a database user ($external) with only the privileges your roles need.",
            None,
        ));
    } else {
        let database = match get("default_database") {
            "" => "shop",
            d => d,
        };
        out.push(block(
            "Create the MongoDB users",
            "One per role your Limen roles will name, with least privilege.",
            format!(
                "db.getSiblingDB(\"admin\").createUser({{ user: \"read\", pwd: passwordPrompt(), roles: [{{ role: \"read\", db: {} }}] }})",
                serde_json::json!(database)
            ),
        ));
        out.push(block(
            "Give the worker their credentials",
            "One file per role in this directory, with mode 0400: the password in <role>, or the client certificate and key in <role>.pem.",
            get("credentials_dir").to_owned(),
        ));
    }
    out
}

fn credentials(variable: &str, example: &serde_json::Value) -> Block {
    block(
        "Give the worker the login",
        &format!(
            "Add it to the JSON file {variable} names on the worker (mode 0400, from your secret store), and restart the worker. The name must be this resource's."
        ),
        json_text(example),
    )
}

fn ca_flag(variable: &str, which: &str) -> Block {
    block(
        "Put the CA file on the worker",
        &format!("Limen won't connect unverified. Use {which}."),
        format!("{variable}=/etc/limen/ca.pem"),
    )
}

#[cfg(test)]
mod tests {
    use super::super::fields::tests::sample;
    use super::*;

    #[test]
    fn every_type_has_something_to_do() {
        for kind in ResourceKind::ALL {
            let steps = steps(kind, &sample(kind), "ssh-ed25519 CA", false);
            assert!(!steps.is_empty(), "{}", kind.as_str());
            for s in steps {
                assert!(s.code.is_none_or(|c| !c.is_empty()), "{}", s.title);
            }
        }
    }

    #[test]
    fn another_cloud_gets_no_aws_instructions() {
        let mut a = sample(ResourceKind::Postgres);
        a.insert("iam_auth".into(), "true".into());
        assert!(format!("{:?}", steps(ResourceKind::Postgres, &a, "", false)).contains("rds-db"));
        for kind in [ResourceKind::Postgres, ResourceKind::Redis] {
            let text = format!("{:?}", steps(kind, &a, "", true));
            assert!(
                !text.contains("rds-db") && !text.contains("ElastiCache"),
                "{text}"
            );
        }
    }

    #[test]
    fn what_was_typed_cannot_add_a_command() {
        let mut a = sample(ResourceKind::Ssh);
        a.insert("address".into(), "x; rm -rf ~ #:22".into());
        let all = steps(ResourceKind::Ssh, &a, "ssh-ed25519 CA", false);
        let code = all[1].code.as_deref().expect("a command");
        assert!(code.contains("'x; rm -rf ~ #'"), "{code}");
        let mut a = sample(ResourceKind::Postgres);
        a.insert(BOOTSTRAP.into(), "o\"; DROP DATABASE x; --".into());
        let sql = steps(ResourceKind::Postgres, &a, "", false)[1]
            .code
            .clone()
            .expect("sql");
        assert!(sql.contains("\"o\"\"; DROP DATABASE x; --\""), "{sql}");
        assert_eq!(sh("it's"), r"'it'\''s'");
    }
}
