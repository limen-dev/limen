//! What to run on the target and on the worker, filled in with the answers
//! (ADR-0059, step 3). Text to copy: Limen runs none of it. Pure.

use limen_core::resource::ResourceKind;
use limen_policy::cloud::{CloudIdentity, database_user};
use limen_policy::discovery::Provider;

use super::fields::{self, Answers, BOOTSTRAP, Login, Place, answer};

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

/// What the steps are for.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    pub kind: ResourceKind,
    pub place: Place,
    pub answers: &'a Answers,
    /// The public key of the SSH user CA.
    pub ssh_ca: &'a str,
    /// It declares database roles that only its YAML shows.
    pub custom_roles: bool,
}

impl<'a> Target<'a> {
    fn get(&self, name: &str) -> &'a str {
        answer(self.answers, name)
    }

    fn by_identity(&self) -> bool {
        fields::login(self.kind, self.place, self.answers) == Login::Identity
    }

    /// Each role and the identity the answers give it.
    fn identities(&self) -> Vec<(String, CloudIdentity)> {
        let Place::Cloud(cloud) = self.place else {
            return Vec::new();
        };
        fields::identity_map(self.get("identities"), cloud)
            .unwrap_or_default()
            .into_iter()
            .collect()
    }
}

/// The steps for one type, in the place it runs.
#[must_use]
pub fn steps(t: &Target<'_>) -> Vec<Block> {
    match t.kind {
        ResourceKind::Ssh => ssh(t.get("address"), t.ssh_ca),
        ResourceKind::Postgres | ResourceKind::Mysql | ResourceKind::Redshift => database(t),
        ResourceKind::Redis => redis(t),
        ResourceKind::Mongodb => mongodb(t),
        ResourceKind::Opensearch if t.place == Place::Cloud(Provider::Aws) => vec![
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
                &serde_json::json!({ t.get("name"): { "read": { "basic": { "username": "read", "password": "CHANGE_ME" } } } }),
            ),
            ca_flag("LIMEN_SEARCH_CA_FILE", SERVER_CA),
        ],
        ResourceKind::Rabbitmq => rabbitmq(t),
        ResourceKind::Kafka => kafka(t),
        ResourceKind::Kubernetes => kubernetes(t),
        ResourceKind::Web => vec![
            block(
                "Point the public name at Limen",
                "The DNS name must lead to the Limen proxy, and the proxy's certificate must cover it.",
                t.get("host").to_owned(),
            ),
            block(
                "Put the CA file on the worker",
                "It must be the bundle that signs the app's own certificate. Plain HTTP apps aren't offered here.",
                t.get("tls_ca_file").to_owned(),
            ),
        ],
        ResourceKind::Tcp => vec![block(
            "Let the worker reach it",
            "Allow the worker's network to connect to this address, and nothing else it doesn't need. Limen can't see inside a raw TCP stream, so access is decided when it opens.",
            t.get("address").to_owned(),
        )],
    }
}

const SERVER_CA: &str = "the bundle that signs the server's certificate";

/// The identities themselves: making them, and letting the worker use each.
/// `grant` is what the identity may do at the service, one command each.
fn cloud_identities(t: &Target<'_>, grant: impl Fn(&str, &CloudIdentity) -> String) -> Vec<Block> {
    let ids = t.identities();
    let each = |line: &dyn Fn(&str, &CloudIdentity) -> String| {
        ids.iter()
            .map(|(role, id)| line(role, id))
            .collect::<Vec<_>>()
            .join("\n")
    };
    match t.place {
        Place::Cloud(Provider::Gcp) => vec![
            block(
                "Create the service accounts",
                "One per user, so that each has only its own rights. Skip the ones you already have.",
                each(&|_, id| {
                    let (name, project) = account(id);
                    format!(
                        "gcloud iam service-accounts create {} --project={}",
                        sh(name),
                        sh(project)
                    )
                }),
            ),
            block(
                "Let the worker use them",
                "Replace WORKER with the worker's own service account. Give it this on each account, never on the project.",
                each(&|_, id| {
                    let (_, project) = account(id);
                    format!(
                        "gcloud iam service-accounts add-iam-policy-binding {} --project={} --member=serviceAccount:WORKER --role=roles/iam.serviceAccountTokenCreator",
                        sh(id.service_account.as_deref().unwrap_or_default()),
                        sh(project)
                    )
                }),
            ),
            block(
                "Let them sign in to the service",
                "In the project the server is in: change it here if the accounts are in another one.",
                each(&|role, id| grant(role, id)),
            ),
        ],
        Place::Cloud(Provider::Azure) => vec![block(
            "Assign the identities to the worker",
            "For a worker on a virtual machine, give the machine each managed identity (IDENTITY is its resource id). On AKS, federate each identity with the worker's service account instead.",
            "az vm identity assign --name WORKER_VM --resource-group WORKER_GROUP --identities IDENTITY"
                .to_owned(),
        )],
        _ => Vec::new(),
    }
}

/// The name and the project of a service account.
fn account(id: &CloudIdentity) -> (&str, &str) {
    let (name, rest) = id
        .service_account
        .as_deref()
        .and_then(|a| a.split_once('@'))
        .unwrap_or_default();
    (
        name,
        rest.strip_suffix(".iam.gserviceaccount.com")
            .unwrap_or(rest),
    )
}

/// A Google Cloud role for an account, in its own project.
fn project_role(id: &CloudIdentity, role: &str) -> String {
    format!(
        "gcloud projects add-iam-policy-binding {} --member=serviceAccount:{} --role={role}",
        sh(account(id).1),
        sh(id.service_account.as_deref().unwrap_or_default())
    )
}

fn redis(t: &Target<'_>) -> Vec<Block> {
    let name = t.get("name");
    let mut out = match (t.place, t.by_identity()) {
        (Place::Cloud(Provider::Aws), true) => vec![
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
        ],
        (Place::Cloud(Provider::Gcp), true) => {
            let mut out = vec![block(
                "Turn on IAM and TLS",
                "On the Memorystore for Valkey instance: IAM authorization and in-transit encryption. Memorystore for Redis has no IAM sign-in: go back and pick passwords. Every identity is the same user to the server, so only your Limen role's limits separate them.",
                None,
            )];
            out.extend(cloud_identities(t, |_, id| {
                project_role(id, "roles/memorystore.dbConnectionUser")
            }));
            out
        }
        (Place::Cloud(Provider::Azure), true) => {
            let mut out = vec![block(
                "Let the identities in",
                "Turn on Microsoft Entra authentication on the cache, and give each identity's object id an access policy with least privilege.",
                t.identities()
                    .iter()
                    .filter_map(|(user, id)| Some(format!("{user}: {}", id.object_id.as_ref()?)))
                    .collect::<Vec<_>>()
                    .join("\n"),
            )];
            out.extend(cloud_identities(t, |_, _| String::new()));
            out
        }
        (Place::Cloud(Provider::Gcp), false) => vec![credentials(
            "LIMEN_REDIS_CREDENTIALS_FILE",
            &serde_json::json!({ name: { "default": "CHANGE_ME" } }),
        )],
        _ => vec![
            block(
                "Create a Redis user",
                "One per Redis user your roles will name. The worker needs the connection commands and COMMAND.",
                "ACL SETUSER read on '>CHANGE_ME' '~*' +@read +@connection +command".to_owned(),
            ),
            credentials(
                "LIMEN_REDIS_CREDENTIALS_FILE",
                &serde_json::json!({ name: { "read": "CHANGE_ME" } }),
            ),
        ],
    };
    out.push(ca_flag(
        "LIMEN_REDIS_CA_FILE",
        if t.place == Place::Cloud(Provider::Aws) {
            "the Amazon bundle for ElastiCache"
        } else {
            SERVER_CA
        },
    ));
    out
}

fn rabbitmq(t: &Target<'_>) -> Vec<Block> {
    vec![
        block(
            "Create a broker user",
            "With only the permissions its Limen roles need. This one may read in the vhost /. On Amazon MQ, do the same in the broker's web console.",
            "rabbitmqctl add_user consumer CHANGE_ME\nrabbitmqctl set_permissions -p / consumer '' '' '.*'".to_owned(),
        ),
        credentials(
            "LIMEN_BROKER_CREDENTIALS_FILE",
            &serde_json::json!({ t.get("name"): { "consumer": "CHANGE_ME" } }),
        ),
        ca_flag(
            "LIMEN_BROKER_CA_FILE",
            if t.place == Place::Cloud(Provider::Aws) {
                "the Amazon bundle"
            } else {
                SERVER_CA
            },
        ),
    ]
}

fn kafka(t: &Target<'_>) -> Vec<Block> {
    let mut out = match (t.place, t.by_identity()) {
        (Place::Cloud(Provider::Aws), true) => vec![block(
            "Let the worker connect",
            "Allow kafka-cluster:Connect, and the topic and group actions your Limen roles need, on the worker's AWS role.",
            None,
        )],
        (Place::Cloud(Provider::Gcp), true) => {
            cloud_identities(t, |_, id| project_role(id, "roles/managedkafka.client"))
        }
        (Place::Cloud(Provider::Azure), true) => {
            let mut out = vec![block(
                "Let the identities in",
                "Give each one Data Receiver to read, or Data Sender to write. NAMESPACE is the resource id of the Event Hubs namespace.",
                t.identities()
                    .iter()
                    .filter_map(|(_, id)| id.object_id.as_deref())
                    .map(|id| format!("az role assignment create --assignee-object-id {} --assignee-principal-type ServicePrincipal --role 'Azure Event Hubs Data Receiver' --scope NAMESPACE", sh(id)))
                    .collect::<Vec<_>>()
                    .join("\n"),
            )];
            out.extend(cloud_identities(t, |_, _| String::new()));
            out
        }
        _ if t.get("sasl") == "none" => vec![block(
            "Let the worker reach it",
            "Nothing logs in, so the network decides who can connect. With mutual TLS, add client_cert_file and client_key_file for each user in the JSON file LIMEN_BROKER_CREDENTIALS_FILE names on the worker.",
            t.get("endpoint").to_owned(),
        )],
        _ => vec![
            block(
                "Create a broker user and its ACLs",
                "With only what its Limen roles need. This one may read every topic.",
                format!(
                    "kafka-acls --bootstrap-server {} --add --allow-principal User:consumer --operation Read --topic '*' --group '*'",
                    sh(t.get("endpoint"))
                ),
            ),
            credentials(
                "LIMEN_BROKER_CREDENTIALS_FILE",
                &serde_json::json!({ t.get("name"): { "consumer": "CHANGE_ME" } }),
            ),
        ],
    };
    out.push(ca_flag(
        "LIMEN_BROKER_CA_FILE",
        if t.place == Place::Cloud(Provider::Aws) {
            "the Amazon bundle"
        } else {
            "the bundle that signs the brokers' certificates"
        },
    ));
    out
}

fn kubernetes(t: &Target<'_>) -> Vec<Block> {
    let name = t.get("cluster_name");
    let parts: Vec<&str> = name.split('/').collect();
    let context = match (t.place, parts.as_slice()) {
        (Place::Cloud(Provider::Aws), _) => {
            Some(format!("aws eks update-kubeconfig --name {}", sh(name)))
        }
        (Place::Cloud(Provider::Gcp), [project, location, cluster]) => Some(format!(
            "gcloud container clusters get-credentials {} --location={} --project={}",
            sh(cluster),
            sh(location),
            sh(project)
        )),
        (Place::Cloud(Provider::Azure), [subscription, group, cluster]) => Some(format!(
            "az aks get-credentials --subscription {} --resource-group {} --name {}",
            sh(subscription),
            sh(group),
            sh(cluster)
        )),
        _ => None,
    };
    let mut out = Vec::new();
    if let Some(command) = context {
        out.push(block(
            "Point kubectl at the cluster",
            "The next command changes whichever cluster kubectl points at, so check it first.",
            command,
        ));
    }
    out.extend([
        block(
            "Apply Limen's service account and your groups",
            "From a checkout of the Limen repository: a service account that can only impersonate, and the groups your roles will name, bound to cluster roles.",
            "kubectl apply -f deploy/kubernetes/access/limen-kube-worker.yaml\nkubectl apply -f deploy/kubernetes/access/limen-groups.yaml".to_owned(),
        ),
        block(
            "Run one worker in the cluster",
            "It serves exactly this cluster. In a pod, the API server address, CA and token come from the pod.",
            format!("LIMEN_KUBE_CLUSTER={}", sh(name)),
        ),
    ]);
    out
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

fn database(t: &Target<'_>) -> Vec<Block> {
    let mut out = vec![block(
        "Put the CA file on the worker",
        "It signs the database's certificate. Limen won't connect unverified.",
        t.get("tls_ca_file").to_owned(),
    )];
    let identity = t.by_identity();
    match t.place {
        Place::Cloud(Provider::Gcp) if identity => out.extend(google_logins(t)),
        Place::Cloud(Provider::Azure) if identity => {
            out.push(block(
                "Turn on Microsoft Entra sign-in",
                "In the server's authentication settings.",
                None,
            ));
            out.extend(cloud_identities(t, |_, _| String::new()));
        }
        _ => {}
    }
    if t.custom_roles {
        out.push(block(
            "Its database roles are in the YAML",
            "This resource lists its own database roles on the Policy page. This form keeps them and can't change them.",
            None,
        ));
    } else if t.get(BOOTSTRAP).is_empty() {
        out.extend(roles_by_hand(t));
    } else {
        out.extend(create_roles(t));
    }
    if identity && t.place == Place::Cloud(Provider::Aws) {
        out.push(if t.kind == ResourceKind::Redshift {
            block(
                "Let the worker log in",
                "Allow redshift:GetClusterCredentials on the cluster's limen_* users, or redshift-serverless:GetCredentials on the workgroup, on the worker's AWS role.",
                None,
            )
        } else {
            block(
                "Let the worker log in",
                "Allow rds-db:connect on the limen_* users of this database, on the worker's AWS role.",
                json_text(&serde_json::json!({
                    "Effect": "Allow",
                    "Action": "rds-db:connect",
                    "Resource": format!("arn:aws:rds-db:{}:ACCOUNT_ID:dbuser:DB_RESOURCE_ID/limen_*", t.get("region")),
                })),
            )
        });
    }
    out
}

/// Cloud SQL and `AlloyDB`: the flag, the accounts, and their database users,
/// which only Google's own API can create.
fn google_logins(t: &Target<'_>) -> Vec<Block> {
    let mysql = t.kind == ResourceKind::Mysql;
    let mut out = vec![block(
        "Turn on IAM sign-in",
        if mysql {
            "Set this flag on the Cloud SQL instance."
        } else {
            "Set this flag on the Cloud SQL instance. On AlloyDB it is alloydb.iam_authentication."
        },
        format!(
            "cloudsql{}iam_authentication=on",
            if mysql { "_" } else { "." }
        ),
    )];
    out.extend(cloud_identities(t, |_, id| {
        project_role(id, "roles/cloudsql.instanceUser")
    }));
    out.push(block(
        "Create their database users",
        if mysql {
            "INSTANCE is the Cloud SQL instance."
        } else {
            "INSTANCE is the Cloud SQL instance. On AlloyDB, use gcloud alloydb users create with type IAM_BASED instead, and roles/alloydb.databaseUser in the step before."
        },
        t.identities()
            .iter()
            .map(|(role, id)| {
                let user = if mysql {
                    id.service_account.clone().unwrap_or_default()
                } else {
                    database_user(false, role, id)
                };
                format!(
                    "gcloud sql users create {} --instance=INSTANCE --project={} --type=cloud_iam_service_account",
                    sh(&user),
                    sh(account(id).1)
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
    ));
    out
}

/// Nothing is bootstrapped: the admin creates the roles and their rights.
fn roles_by_hand(t: &Target<'_>) -> Option<Block> {
    match (t.by_identity(), t.place) {
        (false, _) => Some(block(
            "Create the database roles",
            "One login per role your Limen roles will name. Names start with limen_. Put each password in a file named for the role, in this directory on the worker, with mode 0400.",
            t.get("password_dir").to_owned(),
        )),
        (true, Place::Cloud(Provider::Azure)) => Some(block(
            "Create the database roles",
            "As an Entra administrator, create one database user per identity, named exactly like its role, and grant it what it needs. Or go back and let Limen do it.",
            t.identities()
                .iter()
                .filter_map(|(role, id)| Some(format!("{role}: {}", id.object_id.as_ref()?)))
                .collect::<Vec<_>>()
                .join("\n"),
        )),
        (true, Place::Cloud(Provider::Gcp)) => Some(block(
            "Grant them their privileges",
            "A new database user can read nothing. Grant each one what its role needs, or go back and let Limen do it.",
            None,
        )),
        (true, _) => Some(block(
            "Create the database roles",
            "One per role your Limen roles will name. Names start with limen_. On PostgreSQL, grant each one rds_iam; on MySQL, create it with AWSAuthenticationPlugin. Or go back and let Limen do it.",
            None,
        )),
    }
    .filter(|_| t.kind != ResourceKind::Redshift || !t.by_identity())
}

/// Limen creates the roles: its admin login, and the commands that do it.
fn create_roles(t: &Target<'_>) -> Vec<Block> {
    let (admin, database) = (t.get("admin_user"), t.get(BOOTSTRAP));
    let mysql = t.kind == ResourceKind::Mysql;
    let identity = t.by_identity();
    let mut out = Vec::new();
    if identity && !t.get("admin_identity").is_empty() {
        let azure = t.place == Place::Cloud(Provider::Azure);
        out.push(block(
            "Make the admin identity an administrator",
            if azure {
                "Add the managed identity as a Microsoft Entra administrator of the server, under the name you gave as admin login, and assign it to the worker like the others. Limen signs in as it only to create limen_read and limen_write."
            } else {
                "Create its database user like the others, give the worker the same right on it, and let it grant privileges on this database. Limen signs in as it only for limen_read and limen_write."
            },
            t.get("admin_identity").to_owned(),
        ));
    } else {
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
            let rds = if identity && t.place == Place::Cloud(Provider::Aws) {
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
            t.get("admin_password_file").to_owned(),
        ));
    }
    out.push(block(
        "After saving: create the roles",
        "With the worker's usual flags, as a separate task. The first command only shows what would change.",
        "limen-worker --db-bootstrap-once --db-bootstrap-check\nlimen-worker --db-bootstrap-once".to_owned(),
    ));
    out
}

fn mongodb(t: &Target<'_>) -> Vec<Block> {
    let get = |name: &str| t.get(name);
    let mut out = vec![block(
        "Put the CA file on the worker",
        if t.place == Place::Cloud(Provider::Aws) {
            "It signs the server's certificate: the AWS global bundle."
        } else {
            "It signs the server's certificate. For Atlas, use the system bundle."
        },
        get("tls_ca_file").to_owned(),
    )];
    if t.by_identity() {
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
    use super::super::fields::tests::{every_form, sample};
    use super::*;

    fn at(kind: ResourceKind, place: Place, answers: &Answers) -> Vec<Block> {
        steps(&Target {
            kind,
            place,
            answers,
            ssh_ca: "ssh-ed25519 CA",
            custom_roles: false,
        })
    }

    #[test]
    fn every_type_has_something_to_do_everywhere_and_only_its_own_clouds_terms() {
        for (kind, place, a) in every_form() {
            let what = format!("{} on {}", kind.as_str(), place.label());
            let steps = at(kind, place, &a);
            assert!(!steps.is_empty(), "{what}");
            for s in &steps {
                assert!(
                    s.code.as_ref().is_none_or(|c| !c.is_empty()),
                    "{what}: {}",
                    s.title
                );
            }
            let text = format!("{steps:?}");
            for (cloud, terms) in [
                (Provider::Aws, &["rds-db", "elasticache:", "aws eks"][..]),
                (Provider::Gcp, &["gcloud", "Cloud SQL"][..]),
                (Provider::Azure, &["az vm", "Entra"][..]),
            ] {
                if place != Place::Cloud(cloud) {
                    for term in terms {
                        assert!(!text.contains(term), "{what} mentions {term}: {text}");
                    }
                }
            }
        }
    }

    #[test]
    fn google_accounts_get_a_command_each() {
        let place = Place::Cloud(Provider::Gcp);
        for (kind, user) in [
            (ResourceKind::Postgres, "limen-read@acme-prod.iam"),
            (
                ResourceKind::Mysql,
                "limen-read@acme-prod.iam.gserviceaccount.com",
            ),
        ] {
            let text = at(kind, place, &sample(kind, place))
                .into_iter()
                .filter_map(|b| b.code)
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                text.contains("gcloud iam service-accounts create limen-read --project=acme-prod"),
                "{text}"
            );
            assert!(
                text.contains(&format!("gcloud sql users create {user} --instance")),
                "{text}"
            );
            assert_eq!(text.matches("serviceAccountTokenCreator").count(), 2);
        }
    }

    #[test]
    fn what_was_typed_cannot_add_a_command() {
        let mut a = sample(ResourceKind::Ssh, Place::Own);
        a.insert("address".into(), "x; rm -rf ~ #:22".into());
        let all = at(ResourceKind::Ssh, Place::Own, &a);
        let code = all[1].code.as_deref().expect("a command");
        assert!(code.contains("'x; rm -rf ~ #'"), "{code}");
        let mut a = sample(ResourceKind::Postgres, Place::Own);
        a.insert(BOOTSTRAP.into(), "o\"; DROP DATABASE x; --".into());
        let sql = at(ResourceKind::Postgres, Place::Own, &a)[1]
            .code
            .clone()
            .expect("sql");
        assert!(sql.contains("\"o\"\"; DROP DATABASE x; --\""), "{sql}");
        assert_eq!(sh("it's"), r"'it'\''s'");
        let a = Answers::from([("cluster_name".to_owned(), "p/$(id)/`x`".to_owned())]);
        let code = at(ResourceKind::Kubernetes, Place::Cloud(Provider::Gcp), &a)[0]
            .code
            .clone()
            .expect("a command");
        assert!(code.contains("'$(id)'") && code.contains("'`x`'"), "{code}");
    }
}
