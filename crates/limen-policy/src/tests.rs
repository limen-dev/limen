use super::*;

const ROLES: &str = include_str!("../../../examples/policy/shared/roles.yaml");
const MAPPINGS: &str = include_str!("../../../examples/policy/shared/mappings.yaml");
const TCP_PHASE12: &str = include_str!("../../../examples/policy/stacks/tcp/phase12.yaml");
const WEB_PHASE12: &str = include_str!("../../../examples/policy/stacks/web/phase12.yaml");
const PLANNED: &str = concat!(
    include_str!("../../../examples/policy/shared/planned-access.yaml"),
    "\n---\n",
    include_str!("../../../examples/policy/stacks/kube/planned.yaml"),
    "\n---\n",
    include_str!("../../../examples/policy/placeholders/messaging.yaml"),
    "\n---\n",
    include_str!("../../../examples/policy/placeholders/web.yaml"),
    "\n---\n",
    include_str!("../../../examples/policy/placeholders/tcp.yaml"),
);
const RESOURCES: &str = concat!(
    include_str!("../../../examples/policy/stacks/ssh/resources.yaml"),
    "\n---\n",
    include_str!("../../../examples/policy/stacks/database/resources.yaml"),
    "\n---\n",
    include_str!("../../../examples/policy/stacks/redis/resources.yaml"),
    "\n---\n",
    include_str!("../../../examples/policy/stacks/mongo/resources.yaml"),
    "\n---\n",
    include_str!("../../../examples/policy/stacks/messaging/resources.yaml"),
    "\n---\n",
    include_str!("../../../examples/policy/stacks/search/resources.yaml"),
    "\n---\n",
    include_str!("../../../examples/policy/placeholders/ssh.yaml"),
    "\n---\n",
    include_str!("../../../examples/policy/placeholders/database.yaml"),
    "\n---\n",
    include_str!("../../../examples/policy/placeholders/mongo.yaml"),
    "\n---\n",
    include_str!("../../../examples/policy/placeholders/search.yaml"),
);

fn example() -> Policy {
    Policy::parse_yaml([
        ("roles.yaml", ROLES),
        ("mappings.yaml", MAPPINGS),
        ("resources.yaml", RESOURCES),
    ])
    .expect("example policy is valid")
}

#[test]
fn phase12_stack_policies_are_valid() {
    Policy::parse_yaml([
        ("roles.yaml", ROLES),
        ("mappings.yaml", MAPPINGS),
        ("planned.yaml", PLANNED),
        ("resources.yaml", RESOURCES),
        ("tcp-phase12.yaml", TCP_PHASE12),
        ("web-phase12.yaml", WEB_PHASE12),
    ])
    .expect("Phase 12 stack policies are valid");
}

fn roles(r: &[&str]) -> Vec<String> {
    r.iter().map(|s| (*s).to_owned()).collect()
}

fn ssh(login: &str) -> Principal {
    Principal::SshLogin(login.into())
}

fn db(role: &str) -> Principal {
    Principal::DbRole {
        role: role.into(),
        database: "orders".into(),
    }
}

#[test]
fn empty_policy_denies_everything() {
    let policy = Policy::default();
    let r = roles(&["sre"]);
    let d = policy.evaluate(&AccessRequest {
        roles: &r,
        resource: "anything",
        principal: ssh("root"),
    });
    assert!(!d.is_allowed());
    assert_eq!(policy.accessible(&r), []);
}

#[test]
fn allow_requires_matching_labels_kind_and_principal() {
    let p = example();
    let dev = roles(&["dev-readonly"]);
    let eval = |resource: &str, principal: Principal| {
        p.evaluate(&AccessRequest {
            roles: &dev,
            resource,
            principal,
        })
    };

    assert!(eval("orders-staging", db("limen_read")).is_allowed());
    assert_eq!(
        eval("orders-staging", db("limen_write")),
        Decision::Deny {
            reason: DenyReason::NoMatchingRole
        }
    );
    assert_eq!(
        eval("orders-prod", db("limen_read")),
        Decision::Deny {
            reason: DenyReason::NoMatchingRole
        }
    );
    assert!(eval("web-staging-1", ssh("ubuntu")).is_allowed());
    assert!(!eval("web-staging-1", ssh("root")).is_allowed());
    assert_eq!(
        eval("orders-staging", ssh("ubuntu")),
        Decision::Deny {
            reason: DenyReason::InvalidRequest
        }
    );
    assert_eq!(
        eval("nope", ssh("ubuntu")),
        Decision::Deny {
            reason: DenyReason::UnknownResource
        }
    );
}

#[test]
fn deny_rule_wins() {
    let p = example();
    let dev = roles(&["dev-readonly"]);
    let d = p.evaluate(&AccessRequest {
        roles: &dev,
        resource: "bastion-staging",
        principal: ssh("ubuntu"),
    });
    assert_eq!(
        d,
        Decision::Deny {
            reason: DenyReason::ExplicitDeny
        }
    );
    // A deny in one role also overrides an allow from another role.
    let both = roles(&["dev-readonly", "sre"]);
    let d = p.evaluate(&AccessRequest {
        roles: &both,
        resource: "bastion-staging",
        principal: ssh("ubuntu"),
    });
    assert!(!d.is_allowed());
    // Alone, the wildcard sre role reaches the bastion.
    let sre = roles(&["sre"]);
    let d = p.evaluate(&AccessRequest {
        roles: &sre,
        resource: "bastion-staging",
        principal: ssh("ubuntu"),
    });
    assert_eq!(
        d,
        Decision::Allow {
            matched_roles: vec!["sre".into()]
        }
    );
}

#[test]
fn unknown_roles_grant_nothing() {
    let p = example();
    let r = roles(&["does-not-exist", "limen:admin"]);
    assert_eq!(p.accessible(&r), []);
}

#[test]
fn accessible_lists_resources_and_principals() {
    let p = example();
    let listed = p.accessible(&roles(&["dev-readonly"]));
    let summary: Vec<(&str, Vec<&str>)> = listed
        .iter()
        .map(|r| {
            (
                r.name.as_str(),
                r.principals.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("billing-mysql-staging", vec!["limen_read"]),
            ("cache-staging", vec!["read"]),
            ("cache-valkey", vec!["read"]),
            ("catalog-staging", vec!["read"]),
            ("catalog-x509", vec!["read"]),
            ("events-kafka-scram", vec!["consumer"]),
            ("events-kafka-staging", vec!["consumer"]),
            ("events-rabbit-staging", vec!["consumer"]),
            ("orders-mysql-staging", vec!["limen_read"]),
            ("orders-staging", vec!["limen_read"]),
            ("search-opensearch", vec!["read"]),
            ("search-staging", vec!["read"]),
            ("web-staging-1", vec!["ubuntu"])
        ]
    );

    let sre = p.accessible(&roles(&["sre"]));
    let names: Vec<&str> = sre.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "bastion-staging",
            "billing-mysql-staging",
            "cache-staging",
            "cache-valkey",
            "catalog-atlas",
            "catalog-staging",
            "catalog-x509",
            "events-kafka-scram",
            "events-kafka-staging",
            "events-rabbit-staging",
            "logs-opensearch",
            "orders-mysql-staging",
            "orders-prod",
            "orders-staging",
            "reviews-docdb",
            "search-opensearch",
            "search-staging",
            "warehouse-prod",
            "web-staging-1"
        ]
    );
}

#[test]
fn group_mapping_and_bootstrap_admins() {
    let p = example();
    let got = p.roles_for_groups(["developers", "unrelated"], &[]);
    assert_eq!(got.into_iter().collect::<Vec<_>>(), ["dev-readonly"]);
    let got = p.roles_for_groups(["ops"], &["ops".to_owned()]);
    assert_eq!(got.into_iter().collect::<Vec<_>>(), ["limen:admin"]);
    assert!(
        Policy::default()
            .roles_for_groups(["developers"], &[])
            .is_empty()
    );
}

#[test]
fn cert_ttl_takes_shortest_and_caps() {
    let p = example();
    let max = Duration::from_hours(2);
    let default = DEFAULT_CERT_TTL;
    assert_eq!(
        p.cert_ttl(&roles(&["dev-readonly", "sre"]), default, max),
        Duration::from_mins(10)
    );
    assert_eq!(
        p.cert_ttl(&roles(&["sre"]), default, max),
        Duration::from_mins(30)
    );
    assert_eq!(
        p.cert_ttl(&roles(&["sre"]), default, Duration::from_mins(5)),
        Duration::from_mins(5)
    );
    // No role sets one: the deployment's default, still capped.
    assert_eq!(p.cert_ttl(&[], default, max), Duration::from_hours(1));
    assert_eq!(
        p.cert_ttl(&[], Duration::from_hours(4), max),
        Duration::from_hours(2)
    );
}

#[test]
fn digest_and_diff() {
    let a = example();
    let b = example();
    assert_eq!(a.digest(), b.digest());
    assert!(a.diff(&b).is_empty());

    let c =
        Policy::parse_yaml([("roles.yaml", ROLES), ("mappings.yaml", MAPPINGS)]).expect("valid");
    let diff = a.diff(&c);
    assert_eq!(diff.removed.len(), 19);
    assert!(diff.added.is_empty() && diff.changed.is_empty());
    assert_ne!(a.digest(), c.digest());
}

fn parse_err(yaml: &str) -> PolicyError {
    Policy::parse_yaml([("t.yaml", yaml)]).expect_err("should be rejected")
}

#[test]
fn rejects_invalid_documents() {
    // Unknown field.
    assert!(matches!(
        parse_err("kind: role\nversion: v1\nmetadata: {name: a}\nspec: {allow: [], bogus: 1}"),
        PolicyError::Parse { .. }
    ));
    // Unknown kind and version.
    assert!(matches!(
        parse_err("kind: user\nversion: v1\nmetadata: {name: a}\nspec: {}"),
        PolicyError::Parse { .. }
    ));
    assert!(matches!(
        parse_err("kind: role\nversion: v2\nmetadata: {name: a}\nspec: {}"),
        PolicyError::Parse { .. }
    ));
    // Empty role.
    assert!(matches!(
        parse_err("kind: role\nversion: v1\nmetadata: {name: a}\nspec: {}"),
        PolicyError::Invalid { .. }
    ));
    // Wildcard login.
    let wildcard = "kind: role\nversion: v1\nmetadata: {name: a}\nspec:\n  allow:\n    - resources: {kind: [ssh]}\n      ssh: {logins: ['*']}";
    assert!(matches!(parse_err(wildcard), PolicyError::Invalid { .. }));
    // Allow without a principal.
    let bare = "kind: role\nversion: v1\nmetadata: {name: a}\nspec:\n  allow:\n    - resources: {kind: [ssh]}";
    assert!(matches!(parse_err(bare), PolicyError::Invalid { .. }));
    // system: kube groups.
    let masters = "kind: role\nversion: v1\nmetadata: {name: a}\nspec:\n  allow:\n    - resources: {kind: [kubernetes]}\n      kube: {groups: ['system:masters']}";
    assert!(matches!(parse_err(masters), PolicyError::Invalid { .. }));
    // Mapping to an unknown role.
    let mapping = "kind: role_mapping\nversion: v1\nmetadata: {name: m}\nspec:\n  - {idp_group: g, roles: [ghost]}";
    assert!(matches!(parse_err(mapping), PolicyError::Invalid { .. }));
    // Resource with two protocols, and with a bad address.
    let two = "kind: resource\nversion: v1\nmetadata: {name: r}\nspec:\n  ssh: {address: 'h:22'}\n  redis: {endpoint: 'h:6379'}";
    assert!(matches!(parse_err(two), PolicyError::Invalid { .. }));
    let bad_addr =
        "kind: resource\nversion: v1\nmetadata: {name: r}\nspec:\n  ssh: {address: 'nohost'}";
    assert!(matches!(parse_err(bad_addr), PolicyError::Invalid { .. }));
    // Uppercase names and duplicates.
    let upper =
        "kind: resource\nversion: v1\nmetadata: {name: Prod}\nspec:\n  ssh: {address: 'h:22'}";
    assert!(matches!(parse_err(upper), PolicyError::Invalid { .. }));
    let dup = format!(
        "{RESOURCES}\n---\n{}",
        RESOURCES.split("---").next().expect("first doc")
    );
    assert!(matches!(parse_err(&dup), PolicyError::Duplicate { .. }));
}

#[test]
fn requires_approval_is_not_allowed() {
    assert!(
        !Decision::RequiresApproval {
            reason: "jit".into(),
            roles: vec!["r".into()],
        }
        .is_allowed()
    );
}

#[test]
fn worker_selector_matching() {
    let p = example();
    let dev: BTreeMap<String, String> = [
        ("pool".to_owned(), "dev".to_owned()),
        ("az".to_owned(), "a".to_owned()),
    ]
    .into();
    let prod: BTreeMap<String, String> = [("pool".to_owned(), "prod".to_owned())].into();
    assert!(p.worker_may_serve("web-staging-1", &dev));
    assert!(!p.worker_may_serve("web-staging-1", &prod));
    assert!(!p.worker_may_serve("web-staging-1", &BTreeMap::new()));
    assert!(p.worker_may_serve("orders-prod", &prod));
    assert!(!p.worker_may_serve("no-such-resource", &dev));
}

mod integration_examples {
    use super::*;

    fn with_examples() -> Policy {
        Policy::parse_yaml([
            ("roles.yaml", ROLES),
            ("mappings.yaml", MAPPINGS),
            ("resources.yaml", RESOURCES),
            ("planned.yaml", PLANNED),
        ])
        .expect("example policy is valid")
    }

    #[test]
    fn every_resource_kind_has_an_example_resource() {
        let policy = with_examples();
        let admin = roles(&["sre", "sre-planned"]);
        let kinds: std::collections::HashSet<_> =
            policy.accessible(&admin).iter().map(|r| r.kind).collect();
        for kind in ResourceKind::ALL {
            assert!(kinds.contains(&kind), "no example resource for {kind:?}");
        }
    }

    #[test]
    fn developers_get_staging_only_and_read_only_principals() {
        let policy = with_examples();
        let dev = roles(&["dev-readonly", "dev-planned"]);
        let seen = policy.accessible(&dev);
        let names: Vec<_> = seen.iter().map(|r| r.name.as_str()).collect();
        assert!(names.contains(&"catalog-staging") && names.contains(&"grafana"));
        assert!(!names.contains(&"catalog-atlas"), "prod stays hidden");
        assert!(
            !names.contains(&"legacy-ftp"),
            "tcp is not granted to developers"
        );
        let mongo = seen
            .iter()
            .find(|r| r.name == "catalog-staging")
            .expect("seen");
        assert_eq!(mongo.principals, ["read"]);
    }

    #[test]
    fn principals_must_fit_the_kind() {
        let policy = with_examples();
        // The brokers are served now, so their grants are in `sre`.
        let sre = roles(&["sre", "sre-planned"]);
        let eval = |resource: &str, principal: Principal| {
            policy.evaluate(&AccessRequest {
                roles: &sre,
                resource,
                principal,
            })
        };
        assert!(
            eval(
                "catalog-atlas",
                Principal::MongoRole {
                    role: "write".into(),
                    database: "shop".into()
                }
            )
            .is_allowed()
        );
        let search = policy
            .evaluate(&AccessRequest {
                roles: &roles(&["sre"]),
                resource: "logs-opensearch",
                principal: Principal::SearchRole("write".into()),
            })
            .is_allowed();
        assert!(search, "search moved out of the planned file in Phase 10");
        assert!(eval("orders-mq", Principal::MqUser("admin".into())).is_allowed());
        assert!(eval("payments-msk", Principal::KafkaUser("consumer".into())).is_allowed());
        assert!(eval("grafana", Principal::WebAccess).is_allowed());
        assert!(eval("legacy-ftp", Principal::TcpAccess).is_allowed());
        assert!(
            eval("warehouse-prod", db("limen_write")).is_allowed(),
            "redshift uses the db grant"
        );
        // The wrong kind of principal for a resource is an invalid request, not a quiet allow.
        assert_eq!(
            eval("grafana", Principal::TcpAccess),
            Decision::Deny {
                reason: DenyReason::InvalidRequest
            }
        );
        assert_eq!(
            eval("catalog-atlas", Principal::SearchRole("read".into())),
            Decision::Deny {
                reason: DenyReason::InvalidRequest
            }
        );
    }

    #[test]
    fn a_resource_has_exactly_one_kind_and_valid_addresses() {
        let two = "kind: resource\nversion: v1\nmetadata: { name: x }\nspec:\n  kafka: { endpoint: \"k:9092\" }\n  tcp: { address: \"t:1\" }\n";
        assert!(Policy::parse_yaml([("x.yaml", two)]).is_err());
        let bad = "kind: resource\nversion: v1\nmetadata: { name: x }\nspec:\n  web: { address: \"no-port\", host: \"a.example.com\" }\n";
        assert!(Policy::parse_yaml([("x.yaml", bad)]).is_err());
        let unknown = "kind: resource\nversion: v1\nmetadata: { name: x }\nspec:\n  mongodb: { endpoint: \"m:1\", flavour: atlas }\n";
        assert!(
            Policy::parse_yaml([("x.yaml", unknown)]).is_err(),
            "typos are rejected"
        );
    }

    #[test]
    fn web_grants_take_no_fields() {
        let role = "kind: role\nversion: v1\nmetadata: { name: r }\nspec:\n  allow:\n    - resources: { kind: [web], labels: { \"*\": [\"*\"] } }\n      web: { path_prefixes: [\"/admin\"], methods: [GET, POST] }\n";
        assert!(Policy::parse_yaml([("r.yaml", role)]).is_ok());
    }
}

#[test]
fn web_policy_restrictions_are_per_request_and_deny_wins() {
    let role = r#"
kind: role
version: v1
metadata: { name: reader }
spec:
  allow:
    - resources: { kind: [web], names: [app] }
      web: { methods: [GET], path_prefixes: ["/admin"] }
  deny:
    - resources: { kind: [web], names: [app] }
      web: { path_prefixes: ["/admin/secret"] }
---
kind: resource
version: v1
metadata: { name: app }
spec:
  web: { address: "app:443", host: "app.apps.example.com", tls_ca_file: "/etc/ssl/ca.pem" }
"#;
    let policy = Policy::parse_yaml([("web.yaml", role)]).expect("valid web policy");
    let roles = vec!["reader".to_owned()];
    assert!(policy.web_request_allowed(&roles, "app", "GET", "/admin"));
    assert!(policy.web_request_allowed(&roles, "app", "GET", "/admin/users"));
    assert!(!policy.web_request_allowed(&roles, "app", "POST", "/admin/users"));
    assert!(!policy.web_request_allowed(&roles, "app", "GET", "/administrator"));
    assert!(!policy.web_request_allowed(&roles, "app", "GET", "/admin/secret"));
}

/// A method the client sends in another case is still the same method to
/// frameworks that upper-case it, so a deny on `DELETE` refuses `delete`.
#[test]
fn web_method_denies_ignore_case() {
    let role = r#"
kind: role
version: v1
metadata: { name: editor }
spec:
  allow:
    - resources: { kind: [web], names: [app] }
      web: {}
  deny:
    - resources: { kind: [web], names: [app] }
      web: { methods: [DELETE, POST], path_prefixes: ["/admin"] }
---
kind: resource
version: v1
metadata: { name: app }
spec:
  web: { address: "app:443", host: "app.apps.example.com", tls_ca_file: "/etc/ssl/ca.pem" }
"#;
    let policy = Policy::parse_yaml([("web.yaml", role)]).expect("valid web policy");
    let roles = vec!["editor".to_owned()];
    assert!(policy.web_request_allowed(&roles, "app", "GET", "/admin/users"));
    for method in ["DELETE", "delete", "Delete", "post"] {
        assert!(
            !policy.web_request_allowed(&roles, "app", method, "/admin/users/7"),
            "{method} reached a denied path"
        );
    }
    assert!(policy.web_request_allowed(&roles, "app", "delete", "/public"));
}

/// A deny that narrows a principal (some paths, some databases) leaves the
/// access usable, so listings and the access diff must still show it: hiding it
/// let a role that opens a whole resource pass as a change that grants nothing.
#[test]
fn a_partial_deny_still_lists_the_access_it_leaves() {
    let base = r#"
kind: resource
version: v1
metadata: { name: app }
spec:
  web: { address: "app:443", host: "app.apps.example.com", tls_ca_file: "/etc/ssl/ca.pem" }
---
kind: resource
version: v1
metadata: { name: pg }
spec:
  postgres: { endpoint: "pg:5432" }
---
kind: role_mapping
version: v1
metadata: { name: m }
spec:
  - { idp_group: eng, roles: [reader] }
"#;
    let before_role = r"
kind: role
version: v1
metadata: { name: reader }
spec:
  allow:
    - resources: { kind: [ssh], names: [nothing] }
      ssh: { logins: [x] }
";
    let partial = r#"
kind: role
version: v1
metadata: { name: reader }
spec:
  allow:
    - resources: { kind: [web], names: [app] }
      web: {}
    - resources: { kind: [postgres], names: [pg] }
      db: { roles: [limen_rw] }
  deny:
    - resources: { kind: [web], names: [app] }
      web: { path_prefixes: ["/zzz"] }
    - resources: { kind: [postgres], names: [pg] }
      db: { roles: [limen_rw], databases: [dummy] }
"#;
    let full = r#"
kind: role
version: v1
metadata: { name: reader }
spec:
  allow:
    - resources: { kind: [web], names: [app] }
      web: {}
    - resources: { kind: [postgres], names: [pg] }
      db: { roles: [limen_rw] }
  deny:
    - resources: { kind: [web], names: [app] }
      web: {}
    - resources: { kind: [postgres], names: [pg] }
      db: { roles: [limen_rw], databases: ["*"] }
"#;
    let parse =
        |role: &str| Policy::parse_yaml([("a.yaml", base), ("b.yaml", role)]).expect("policy");
    let (before, partial, full) = (parse(before_role), parse(partial), parse(full));
    let r = roles(&["reader"]);

    // Enforcement lets the access through...
    assert!(partial.web_request_allowed(&r, "app", "GET", "/"));
    assert!(matches!(
        partial.evaluate(&AccessRequest {
            roles: &r,
            resource: "pg",
            principal: Principal::DbRole {
                role: "limen_rw".into(),
                database: "prod".into(),
            },
        }),
        Decision::Allow { .. }
    ));
    // ...so the listing shows it, and the diff counts it as a gain.
    let listed: Vec<(String, Vec<String>)> = partial
        .accessible(&r)
        .into_iter()
        .map(|a| (a.name, a.principals))
        .collect();
    assert_eq!(
        listed,
        [
            ("app".to_owned(), vec!["access".to_owned()]),
            ("pg".to_owned(), vec!["limen_rw".to_owned()]),
        ]
    );
    let gains: Vec<String> = before
        .access_diff(&partial)
        .changes
        .iter()
        .filter(|c| c.change == tooling::ChangeKind::Gain)
        .map(|c| c.resource.clone())
        .collect();
    assert!(gains.contains(&"app".to_owned()), "{gains:?}");
    assert!(gains.contains(&"pg".to_owned()), "{gains:?}");

    // A deny that covers every request still takes the principal away.
    assert!(!full.web_request_allowed(&r, "app", "GET", "/"));
    assert_eq!(full.accessible(&r), []);
}

/// A prefix written with a trailing slash names the same directory: a deny on
/// `/admin/` must cover everything below it, not only `/admin/` itself.
#[test]
fn web_path_prefixes_with_a_trailing_slash_cover_the_directory() {
    let role = r#"
kind: role
version: v1
metadata: { name: reader }
spec:
  allow:
    - resources: { kind: [web], names: [app] }
      web: { path_prefixes: ["/api/", "/admin/"] }
  deny:
    - resources: { kind: [web], names: [app] }
      web: { path_prefixes: ["/admin/"] }
---
kind: resource
version: v1
metadata: { name: app }
spec:
  web: { address: "app:443", host: "app.apps.example.com", tls_ca_file: "/etc/ssl/ca.pem" }
"#;
    let policy = Policy::parse_yaml([("web.yaml", role)]).expect("valid web policy");
    let roles = vec!["reader".to_owned()];
    for denied in ["/admin", "/admin/", "/admin/users", "/admin/secret/x"] {
        assert!(
            !policy.web_request_allowed(&roles, "app", "GET", denied),
            "{denied}"
        );
    }
    for allowed in ["/api", "/api/", "/api/x"] {
        assert!(
            policy.web_request_allowed(&roles, "app", "GET", allowed),
            "{allowed}"
        );
    }
    assert!(!policy.web_request_allowed(&roles, "app", "GET", "/apix"));
    assert!(!policy.web_request_allowed(&roles, "app", "GET", "/"));
}

#[test]
fn web_hosts_are_unique_across_resources() {
    let resources = r#"
kind: resource
version: v1
metadata: { name: first }
spec:
  web: { address: "first:8080", host: "app.example.com", insecure_dev: true }
---
kind: resource
version: v1
metadata: { name: second }
spec:
  web: { address: "second:8080", host: "app.example.com", insecure_dev: true }
"#;
    assert!(Policy::parse_yaml([("web.yaml", resources)]).is_err());
}

#[test]
fn every_example_resource_has_a_target_to_show() {
    let policy = Policy::parse_yaml([
        ("roles.yaml", ROLES),
        ("mappings.yaml", MAPPINGS),
        ("resources.yaml", RESOURCES),
        ("planned.yaml", PLANNED),
    ])
    .expect("valid");
    for (name, resource) in &policy.resources {
        assert!(
            resource.spec.target().is_some_and(|t| !t.is_empty()),
            "{name} has no target text"
        );
    }
}

mod bots {
    use super::*;
    use crate::bot::JoinMethod;

    const BOTS: &str = include_str!("../../../examples/policy/stacks/bots/policy.yaml");

    fn with_bots() -> Policy {
        Policy::parse_yaml([
            ("roles.yaml", ROLES),
            ("mappings.yaml", MAPPINGS),
            ("resources.yaml", RESOURCES),
            ("bots.yaml", BOTS),
        ])
        .expect("example policy with bots is valid")
    }

    fn bot_doc(body: &str) -> String {
        format!(
            "kind: role\nversion: v1\nmetadata: {{ name: r }}\nspec:\n  allow:\n    - resources: {{ kind: [ssh], labels: {{ \"*\": [\"*\"] }} }}\n      ssh: {{ logins: [ubuntu] }}\n---\nkind: bot\nversion: v1\nmetadata: {{ name: b }}\nspec:\n  roles: [r]\n{body}"
        )
    }

    fn rejected(body: &str) -> String {
        match Policy::parse_yaml([("b.yaml", bot_doc(body).as_str())]) {
            Ok(_) => panic!("accepted:\n{body}"),
            Err(e) => e.to_string(),
        }
    }

    fn claims(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect()
    }

    #[test]
    fn the_example_bots_are_valid_and_have_usernames() {
        let p = with_bots();
        let names: Vec<_> = p.bots().map(BotDocExt::username_for_test).collect();
        assert_eq!(
            names,
            ["bot:argo-sync", "bot:deploy-staging", "bot:nightly-report"]
        );
        assert_eq!(p.bot("deploy-staging").expect("bot").ttl().as_secs(), 900);
        assert_eq!(
            p.bot("argo-sync").expect("bot").ttl().as_secs(),
            900,
            "default is 15 minutes"
        );
    }

    trait BotDocExt {
        fn username_for_test(&self) -> String;
    }
    impl BotDocExt for crate::bot::BotDoc {
        fn username_for_test(&self) -> String {
            self.username()
        }
    }

    #[test]
    fn a_stored_gitlab_environment_rule_still_loads_but_is_not_applied_again() {
        let doc = bot_doc(
            "  join:\n    method: gitlab\n    match: { project_path: acme/infra, environment: prod }\n",
        );
        let docs = || Policy::parse_yaml_documents([("b.yaml", doc.as_str())]).expect("parses");
        // Applying it is refused ...
        assert!(
            Policy::from_documents(docs())
                .expect_err("refused")
                .to_string()
                .contains("environment_protected")
        );
        // ... but a control plane that already holds it still starts, and says so.
        let stored = Policy::from_stored_documents(docs()).expect("loads");
        assert!(
            stored
                .warnings()
                .iter()
                .any(|w| w.contains("environment_protected"))
        );
    }

    #[test]
    fn a_bot_matched_by_name_only_gets_a_warning() {
        let by_name = bot_doc(
            "  join:\n    method: github_actions\n    match: { repository: acme/infra, ref: refs/heads/main }\n",
        );
        let p = Policy::parse_yaml([("b.yaml", by_name.as_str())]).expect("valid");
        assert!(
            p.warnings()
                .iter()
                .any(|w| w.contains("bot b") && w.contains("repository_id")),
            "{:?}",
            p.warnings()
        );
        let by_id = bot_doc(
            "  join:\n    method: github_actions\n    match: { repository: acme/infra, repository_id: \"42\", ref: refs/heads/main }\n",
        );
        let p = Policy::parse_yaml([("b.yaml", by_id.as_str())]).expect("valid");
        assert!(!p.warnings().iter().any(|w| w.contains("repository_id")));
    }

    #[test]
    fn a_repository_alone_is_refused() {
        let e = rejected(
            "  join:\n    method: github_actions\n    match: { repository: acme/infra }\n",
        );
        assert!(e.contains("repository alone"), "{e}");
    }

    #[test]
    fn wildcards_pull_requests_and_builtin_roles_are_refused() {
        assert!(rejected("  join:\n    method: github_actions\n    match: { repository: \"acme/*\", ref: refs/heads/main }\n").contains("wildcard"));
        assert!(rejected("  join:\n    method: github_actions\n    match: { repository: acme/infra, ref: refs/pull/7/merge }\n").contains("pull request"));
        assert!(rejected("  join:\n    method: github_actions\n    match: { repository: acme/infra, ref: refs/heads/main, event_name: pull_request_target }\n").contains("pull request"));
        let admin = bot_doc("  join:\n    method: github_actions\n    match: { repository: acme/infra, ref: refs/heads/main }\n").replace("roles: [r]", "roles: [\"limen:admin\"]");
        assert!(
            Policy::parse_yaml([("b.yaml", admin.as_str())])
                .expect_err("rejected")
                .to_string()
                .contains("built-in role")
        );
    }

    fn accepted(body: &str) -> Policy {
        Policy::parse_yaml([("b.yaml", bot_doc(body).as_str())])
            .unwrap_or_else(|e| panic!("refused:\n{body}\n{e}"))
    }

    /// A list means "any of these", so one pull request ref or event anywhere
    /// in it lets fork code in as surely as a single value would.
    #[test]
    fn a_pull_request_ref_or_event_inside_a_list_is_refused() {
        for body in [
            "  join:\n    method: github_actions\n    match: { repository: acme/infra, ref: [refs/heads/main, refs/pull/7/merge] }\n",
            "  join:\n    method: github_actions\n    match: { repository: acme/infra, ref: refs/heads/main, event_name: pull_request }\n",
            "  join:\n    method: github_actions\n    match: { repository: acme/infra, ref: refs/heads/main, event_name: [push, pull_request] }\n",
            "  join:\n    method: github_actions\n    match: { repository: acme/infra, ref: refs/heads/main, event_name: [push, pull_request_target] }\n",
        ] {
            let e = rejected(body);
            assert!(e.contains("pull request"), "{body}\n{e}");
        }
        accepted(
            "  join:\n    method: github_actions\n    match: { repository: acme/infra, ref: [refs/heads/main, refs/heads/release], event_name: [push, workflow_dispatch] }\n",
        );
    }

    /// `ref_protected` must say `"true"` and only that: a list that also
    /// allows `"false"` would let an unprotected branch of the same name in.
    #[test]
    fn a_gitlab_ref_rule_accepts_only_ref_protected_true() {
        for protected in ["\"false\"", "[\"true\", \"false\"]", "\"True\"", "\"yes\""] {
            let e = rejected(&format!(
                "  join:\n    method: gitlab\n    match: {{ project_path: acme/x, ref: main, ref_protected: {protected} }}\n"
            ));
            assert!(e.contains("ref_protected"), "{protected}: {e}");
        }
        for protected in ["\"true\"", "[\"true\"]"] {
            accepted(&format!(
                "  join:\n    method: gitlab\n    match: {{ project_path: acme/x, ref: main, ref_protected: {protected} }}\n"
            ));
        }
    }

    #[test]
    fn claim_names_and_values_are_bounded_and_printable() {
        let rule = |extra: &str| {
            format!(
                "  join:\n    method: github_actions\n    match: {{ repository: acme/infra, ref: refs/heads/main, {extra} }}\n"
            )
        };
        // Values: 1 to 256 characters, no control characters, at least one.
        accepted(&rule(&format!("actor: \"{}\"", "a".repeat(256))));
        let e = rejected(&rule(&format!("actor: \"{}\"", "a".repeat(257))));
        assert!(e.contains("invalid value"), "{e}");
        for bad in [
            "actor: \"\"",
            "actor: \"a\\tb\"",
            "actor: \"a\\nb\"",
            "actor: [ok, \"\"]",
        ] {
            let e = rejected(&rule(bad));
            assert!(e.contains("invalid value"), "{bad}: {e}");
        }
        let e = rejected(&rule("actor: []"));
        assert!(e.contains("has no values"), "{e}");
        // Names: 1 to 64 of [A-Za-z0-9_.:-].
        accepted(&rule(&format!("{}: x", "k".repeat(64))));
        accepted(&rule("\"job_workflow_ref.v-1:x\": x"));
        for bad in [
            format!("{}: x", "k".repeat(65)),
            "\"\": x".to_owned(),
            "\"a b\": x".to_owned(),
            "\"a/b\": x".to_owned(),
            "\"a*\": x".to_owned(),
            "\"caf\u{e9}\": x".to_owned(),
        ] {
            let e = rejected(&rule(&bad));
            assert!(e.contains("invalid claim name"), "{bad}: {e}");
        }
    }

    /// An issuer is a scheme and a bare host, with an optional port and path.
    #[test]
    fn an_issuer_needs_a_scheme_and_a_bare_host() {
        let rule = |issuer: &str| {
            format!(
                "  join:\n    method: oidc\n    issuer: \"{issuer}\"\n    match: {{ sub: x }}\n"
            )
        };
        for bad in [
            "i.example.com",
            "ftp://i.example.com",
            "HTTPS://i.example.com",
        ] {
            let e = rejected(&rule(bad));
            assert!(e.contains("must start with https://"), "{bad}: {e}");
        }
        for bad in [
            "https://",
            "https:///path",
            "https://i.example.com?x=1",
            "https://i.example.com/a?x=1",
            "https://i.example.com#frag",
            "https://i.example.com/a b",
            "https://i.example.com/a\\tb",
            "https://u@i.example.com",
        ] {
            let e = rejected(&rule(bad));
            assert!(e.contains("needs a host"), "{bad}: {e}");
        }
        for ok in [
            "https://i.example.com",
            "https://i.example.com:8443/realms/ci/",
            "http://localhost:5556/dex",
        ] {
            accepted(&rule(ok));
        }
        // A GitHub rule that names its issuer is held to the same rules.
        let e = rejected(
            "  join:\n    method: github_actions\n    issuer: \"https://token.actions.githubusercontent.com?x\"\n    match: { repository: a/b, ref: refs/heads/main }\n",
        );
        assert!(e.contains("needs a host"), "{e}");
    }

    /// A list accepts a token whose claim is any one of its values, exactly.
    #[test]
    fn a_list_matches_any_one_of_its_values_exactly() {
        let p = accepted(
            "  join:\n    method: github_actions\n    match: { repository: acme/infra, ref: [refs/heads/main, refs/heads/release] }\n",
        );
        let issuer = "https://token.actions.githubusercontent.com";
        let found = |git_ref: &str| {
            p.match_bots(
                JoinMethod::GithubActions,
                issuer,
                &claims(&[("repository", "acme/infra"), ("ref", git_ref)]),
                None,
            )
            .len()
        };
        assert_eq!(found("refs/heads/main"), 1);
        assert_eq!(found("refs/heads/release"), 1);
        for wrong in [
            "refs/heads/dev",
            "refs/heads/main ",
            "refs/heads/Main",
            "refs/heads/main,refs/heads/release",
            "",
        ] {
            assert_eq!(found(wrong), 0, "{wrong:?}");
        }
    }

    #[test]
    fn method_specific_rules() {
        assert!(
            rejected(
                "  join:\n    method: gitlab\n    match: { project_path: acme/x, ref: main }\n"
            )
            .contains("ref_protected")
        );
        assert!(
            rejected(
                "  join:\n    method: gitlab\n    match: { project_path: acme/x, environment: production }\n"
            )
            .contains("environment_protected")
        );
        assert!(
            Policy::parse_yaml([(
                "b.yaml",
                bot_doc("  join:\n    method: gitlab\n    match: { project_path: acme/x, environment: production, environment_protected: \"true\" }\n").as_str()
            )])
            .is_ok()
        );
        assert!(
            rejected("  join:\n    method: gitlab\n    match: { project_path: acme/x }\n")
                .contains("`ref` or `environment`")
        );
        assert!(
            rejected("  join:\n    method: oidc\n    match: { sub: x }\n")
                .contains("needs join.issuer")
        );
        assert!(rejected("  join:\n    method: oidc\n    issuer: https://i.example.com\n    match: { aud: x }\n").contains("`sub`"));
        assert!(rejected("  join:\n    method: oidc\n    issuer: \"https://u:p@i.example.com\"\n    match: { sub: x }\n").contains("credentials"));
        assert!(
            rejected("  join:\n    method: github_actions\n    match: {}\n")
                .contains("at least one claim")
        );
    }

    #[test]
    fn lifetimes_and_unknown_roles() {
        assert!(rejected("  max_ttl: 2h\n  join:\n    method: github_actions\n    match: { repository: a/b, ref: refs/heads/main }\n").contains("at most 1h"));
        let unknown = bot_doc("  join:\n    method: github_actions\n    match: { repository: a/b, ref: refs/heads/main }\n").replace("roles: [r]", "roles: [nope]");
        assert!(
            Policy::parse_yaml([("b.yaml", unknown.as_str())])
                .expect_err("rejected")
                .to_string()
                .contains("unknown role")
        );
        let typo = bot_doc("  join:\n    metod: github_actions\n    match: {}\n");
        assert!(
            Policy::parse_yaml([("b.yaml", typo.as_str())]).is_err(),
            "typos are rejected"
        );
    }

    #[test]
    fn matching_is_exact_and_needs_every_claim() {
        let p = with_bots();
        let issuer = "https://token.actions.githubusercontent.com";
        let good = claims(&[
            ("repository", "acme/infra"),
            ("repository_id", "123456789"),
            ("ref", "refs/heads/main"),
            ("environment", "staging"),
            ("actor", "someone"),
        ]);
        let found = p.match_bots(JoinMethod::GithubActions, issuer, &good, None);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].metadata.name, "deploy-staging");
        // A trailing slash on the issuer makes no difference.
        assert_eq!(
            p.match_bots(
                JoinMethod::GithubActions,
                &format!("{issuer}/"),
                &good,
                None
            )
            .len(),
            1
        );
        for wrong in [
            claims(&[
                ("repository", "acme/infra"),
                ("repository_id", "123456789"),
                ("ref", "refs/heads/feature"),
                ("environment", "staging"),
            ]),
            claims(&[
                ("repository", "acme/infra-evil"),
                ("ref", "refs/heads/main"),
                ("environment", "staging"),
            ]),
            claims(&[
                ("repository", "acme/infra"),
                ("repository_id", "123456789"),
                ("ref", "refs/heads/main"),
            ]),
            // Same name, different repository: it was deleted and created again.
            claims(&[
                ("repository", "acme/infra"),
                ("repository_id", "999"),
                ("ref", "refs/heads/main"),
                ("environment", "staging"),
            ]),
            claims(&[]),
        ] {
            assert!(
                p.match_bots(JoinMethod::GithubActions, issuer, &wrong, None)
                    .is_empty(),
                "{wrong:?}"
            );
        }
        assert!(
            p.match_bots(
                JoinMethod::GithubActions,
                "https://evil.example.com",
                &good,
                None
            )
            .is_empty(),
            "wrong issuer"
        );
        assert!(
            p.match_bots(JoinMethod::Gitlab, issuer, &good, None)
                .is_empty(),
            "wrong method"
        );
        assert!(
            p.match_bots(JoinMethod::GithubActions, issuer, &good, Some("argo-sync"))
                .is_empty(),
            "named bot must match"
        );
    }

    #[test]
    fn a_pull_request_run_never_matches_a_github_rule_whatever_it_names() {
        // Valid: a repository and an environment. Nothing in it mentions pull
        // requests, so only the matcher can keep them out.
        let policy = Policy::parse_yaml([(
            "b.yaml",
            bot_doc("  join:\n    method: github_actions\n    match: { repository: acme/infra, environment: staging }\n")
                .as_str(),
        )])
        .expect("valid rule");
        let issuer = "https://token.actions.githubusercontent.com";
        let run = |event: &str, git_ref: &str| {
            claims(&[
                ("repository", "acme/infra"),
                ("environment", "staging"),
                ("event_name", event),
                ("ref", git_ref),
            ])
        };
        let found = |c: &BTreeMap<String, String>| {
            policy
                .match_bots(JoinMethod::GithubActions, issuer, c, None)
                .len()
        };
        assert_eq!(found(&run("push", "refs/heads/main")), 1);
        assert_eq!(found(&run("workflow_dispatch", "refs/heads/main")), 1);
        assert_eq!(
            found(&run("pull_request", "refs/pull/7/merge")),
            0,
            "pull_request"
        );
        assert_eq!(
            found(&run("pull_request_target", "refs/heads/main")),
            0,
            "pull_request_target"
        );
        assert_eq!(
            found(&run("push", "refs/pull/7/merge")),
            0,
            "a pull request ref on its own"
        );
    }

    #[test]
    fn issuers_are_listed_per_method() {
        let p = with_bots();
        assert_eq!(
            p.bot_issuers(JoinMethod::Gitlab)
                .into_iter()
                .collect::<Vec<_>>(),
            ["https://gitlab.com"]
        );
        assert_eq!(
            p.bot_issuers(JoinMethod::Oidc)
                .into_iter()
                .collect::<Vec<_>>(),
            ["https://oidc.argo.example.com"]
        );
    }

    #[test]
    fn bots_show_up_in_digests_and_diffs() {
        let without = example();
        let with = with_bots();
        assert_ne!(without.digest(), with.digest());
        let diff = without.diff(&with);
        assert!(diff.added.contains(&"bot/deploy-staging".to_owned()));
        assert!(diff.added.contains(&"role/deployer".to_owned()));
    }
}

#[test]
fn kube_groups_are_what_the_roles_grant_minus_denies() {
    let docs = "\
kind: resource
version: v1
metadata: {name: eks-dev, labels: {env: dev}}
spec:
  kubernetes: {cluster_name: dev}
---
kind: resource
version: v1
metadata: {name: web-dev, labels: {env: dev}}
spec:
  ssh: {address: 'h:22', host_key: 'ssh-ed25519 AAAA'}
---
kind: role
version: v1
metadata: {name: dev}
spec:
  allow:
    - resources: {kind: [kubernetes], labels: {env: [dev]}}
      kube: {groups: ['limen:view', 'limen:edit']}
  deny:
    - resources: {kind: [kubernetes]}
      kube: {groups: ['limen:edit']}
---
kind: role
version: v1
metadata: {name: viewer}
spec:
  allow:
    - resources: {kind: [kubernetes]}
      kube: {groups: ['limen:view']}
";
    let p = Policy::parse_yaml([("p.yaml", docs)]).expect("valid");
    assert_eq!(p.kube_groups(&roles(&["dev"]), "eks-dev"), ["limen:view"]);
    assert_eq!(
        p.kube_groups(&roles(&["dev", "viewer"]), "eks-dev"),
        ["limen:view"]
    );
    assert_eq!(
        p.kube_groups(&roles(&["nobody"]), "eks-dev"),
        Vec::<String>::new()
    );
    assert!(
        p.kube_groups(&roles(&["dev"]), "web-dev").is_empty(),
        "not a cluster"
    );
    assert_eq!(
        p.kube_groups(&roles(&["dev"]), "ghost"),
        Vec::<String>::new()
    );
}

#[test]
fn redis_grants_come_from_matching_allow_rules() {
    let docs = "kind: role\nversion: v1\nmetadata: {name: cachers}\nspec:\n  allow:\n    - resources: {kind: [redis], labels: {env: [staging]}}\n      redis: {users: [read], keys: ['session:*'], deny_commands: [KEYS]}\n    - resources: {kind: [redis], labels: {env: [prod]}}\n      redis: {users: [read]}";
    let policy =
        Policy::parse_yaml([("roles.yaml", docs), ("resources.yaml", RESOURCES)]).expect("valid");
    let r = roles(&["cachers"]);
    let grants = policy.redis_grants(&r, "cache-staging", "read");
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].keys, ["session:*"]);
    assert_eq!(grants[0].deny_commands, ["KEYS"]);
    let none = |roles: &[String], resource: &str, user: &str| {
        policy.redis_grants(roles, resource, user).len()
    };
    assert_eq!(none(&r, "cache-staging", "write"), 0);
    assert_eq!(none(&r, "nope", "read"), 0);
    assert_eq!(none(&roles(&["ghost"]), "cache-staging", "read"), 0);
}

#[test]
fn rejects_blank_redis_restrictions() {
    let bad = "kind: role\nversion: v1\nmetadata: {name: a}\nspec:\n  allow:\n    - resources: {kind: [redis]}\n      redis: {users: [u], deny_commands: ['']}";
    assert!(matches!(parse_err(bad), PolicyError::Invalid { .. }));
}

#[test]
fn rejects_redis_command_entries_that_never_match() {
    for entry in ["'CLIENT|KILL'", "'CONFIG SET maxmemory'"] {
        for field in ["deny_commands", "allow_commands"] {
            let bad = format!(
                "kind: role\nversion: v1\nmetadata: {{name: a}}\nspec:\n  allow:\n    - resources: {{kind: [redis]}}\n      redis: {{users: [u], {field}: [{entry}]}}"
            );
            assert!(
                matches!(parse_err(&bad), PolicyError::Invalid { .. }),
                "{field}: {entry}"
            );
        }
    }
    let good = "kind: role\nversion: v1\nmetadata: {name: a}\nspec:\n  allow:\n    - resources: {kind: [redis]}\n      redis: {users: [u], deny_commands: [KEYS, 'CLIENT KILL']}";
    assert!(Policy::parse_yaml([("p.yaml", good)]).is_ok());
}

#[test]
fn a_component_name_can_not_be_a_worker_selector() {
    let err = Policy::parse_yaml([(
        "p.yaml",
        r#"
kind: resource
version: v1
metadata: { name: by-name }
spec:
  ssh: { address: "10.0.0.1:22" }
  worker_selector: { limen.io/name: prod-a-worker-1 }
"#,
    )])
    .expect_err("names are display only");
    assert!(err.to_string().contains("limen.io/name"), "{err}");
}

#[test]
fn the_matcher_ignores_a_name_selector_even_if_one_gets_through() {
    // Validation refuses such a selector; this is the second lock, for a
    // policy stored before the rule existed.
    let mut p = example();
    let resource = p.resources.get_mut("web-staging-1").expect("resource");
    resource.spec.worker_selector = limen_core::labels::Labels::default();
    resource
        .spec
        .worker_selector
        .insert("limen.io/name", "prod-a-worker-1")
        .expect("a valid label");
    let named: BTreeMap<String, String> =
        [("limen.io/name".to_owned(), "prod-a-worker-1".to_owned())].into();
    assert!(!p.worker_may_serve("web-staging-1", &named));
}

const BROKERS: &str = "kind: resource\nversion: v1\nmetadata: {name: orders-mq, labels: {env: staging}}\nspec:\n  rabbitmq: {endpoint: 'mq:5672'}\n---\nkind: resource\nversion: v1\nmetadata: {name: events-kafka, labels: {env: staging}}\nspec:\n  kafka: {endpoint: 'k:9092', sasl: scram-sha-512}\n";

#[test]
fn mq_and_kafka_grants_come_from_matching_allow_rules() {
    let docs = "kind: role\nversion: v1\nmetadata: {name: brokers}\nspec:\n  allow:\n    - resources: {kind: [rabbitmq]}\n      mq: {users: [app], vhosts: ['orders-*'], classes: [read, configure], names: ['orders.*']}\n    - resources: {kind: [kafka]}\n      kafka: {users: [reader], topics: ['orders.*'], groups: ['reports-*']}\n    - resources: {kind: [kafka]}\n      kafka: {users: [writer], classes: [write, admin]}";
    let policy =
        Policy::parse_yaml([("roles.yaml", docs), ("resources.yaml", BROKERS)]).expect("valid");
    let r = roles(&["brokers"]);
    let mq = policy.mq_grants(&r, "orders-mq", "app");
    assert_eq!(mq.len(), 1);
    assert_eq!(mq[0].names, ["orders.*"]);
    assert_eq!(
        mq[0].effective_classes(),
        [MqClass::Read, MqClass::Configure]
    );
    assert_eq!(mq[0].effective_vhosts(), ["orders-*"]);
    assert_eq!(policy.mq_grants(&r, "orders-mq", "other"), []);
    assert_eq!(policy.mq_grants(&r, "events-kafka", "app"), []);
    assert_eq!(policy.mq_grants(&roles(&["ghost"]), "orders-mq", "app"), []);

    let kafka = policy.kafka_grants(&r, "events-kafka", "reader");
    assert_eq!(kafka.len(), 1);
    assert_eq!(kafka[0].effective_classes(), [KafkaClass::Read]);
    assert_eq!(kafka[0].groups, ["reports-*"]);
    let writer = policy.kafka_grants(&r, "events-kafka", "writer");
    assert_eq!(
        writer[0].effective_classes(),
        [KafkaClass::Write, KafkaClass::Admin]
    );
    assert_eq!(policy.kafka_grants(&r, "orders-mq", "reader"), []);

    // Access itself is still decided by `evaluate`.
    let allowed = |resource: &str, principal| {
        policy
            .evaluate(&AccessRequest {
                roles: &r,
                resource,
                principal,
            })
            .is_allowed()
    };
    assert!(allowed("orders-mq", Principal::MqUser("app".into())));
    assert!(!allowed("orders-mq", Principal::MqUser("other".into())));
    assert!(allowed(
        "events-kafka",
        Principal::KafkaUser("reader".into())
    ));
}

#[test]
fn a_grant_without_the_new_fields_means_the_documented_defaults() {
    let docs = "kind: role\nversion: v1\nmetadata: {name: brokers}\nspec:\n  allow:\n    - resources: {kind: [rabbitmq]}\n      mq: {users: [u]}\n    - resources: {kind: [kafka]}\n      kafka: {users: [u]}";
    let policy =
        Policy::parse_yaml([("roles.yaml", docs), ("resources.yaml", BROKERS)]).expect("valid");
    let r = roles(&["brokers"]);
    let mq = &policy.mq_grants(&r, "orders-mq", "u")[0];
    assert_eq!(mq.effective_classes(), [MqClass::Read, MqClass::Write]);
    assert_eq!(mq.effective_vhosts(), ["/"]);
    assert_eq!(mq.names, Vec::<String>::new());
    let kafka = &policy.kafka_grants(&r, "events-kafka", "u")[0];
    assert_eq!(kafka.effective_classes(), [KafkaClass::Read]);
    assert!(kafka.topics.is_empty() && kafka.groups.is_empty());
}

#[test]
fn rejects_bad_broker_grants_and_targets() {
    for bad in [
        "mq: {users: [u], names: ['']}",
        "mq: {users: [u], vhosts: ['']}",
        "mq: {users: [u], classes: [admin]}",
        "kafka: {users: [u], topics: ['a\u{7}b']}",
        "kafka: {users: [u], groups: ['']}",
        "kafka: {users: [u], classes: [configure]}",
        "kafka: {users: [u], topcis: [a]}",
        "mq: {users: []}",
    ] {
        let kind = if bad.starts_with("mq") {
            "rabbitmq"
        } else {
            "kafka"
        };
        let doc = format!(
            "kind: role\nversion: v1\nmetadata: {{name: a}}\nspec:\n  allow:\n    - resources: {{kind: [{kind}]}}\n      {bad}"
        );
        assert!(
            Policy::parse_yaml([("r.yaml", doc.as_str())]).is_err(),
            "{bad} should be rejected"
        );
    }
    let sasl_on_rabbit = "kind: resource\nversion: v1\nmetadata: {name: x}\nspec:\n  rabbitmq: {endpoint: 'm:5672', sasl: plain}\n";
    assert!(Policy::parse_yaml([("x.yaml", sasl_on_rabbit)]).is_err());
    let bad_sasl = "kind: resource\nversion: v1\nmetadata: {name: x}\nspec:\n  kafka: {endpoint: 'k:9092', sasl: kerberos}\n";
    assert!(Policy::parse_yaml([("x.yaml", bad_sasl)]).is_err());
}

#[test]
fn broker_targets_keep_old_snapshots_readable() {
    // A target that uses the defaults serialises without the Phase 11 fields,
    // so components from before them (which reject unknown fields) read it.
    let policy = Policy::parse_yaml([(
        "r.yaml",
        "kind: resource\nversion: v1\nmetadata: {name: q}\nspec:\n  rabbitmq: {endpoint: 'm:5672', aws: true}\n",
    )])
    .expect("valid");
    let json = serde_json::to_string(policy.resource("q").expect("q")).expect("json");
    assert!(!json.contains("tls") && !json.contains("sasl"), "{json}");
    let off = Policy::parse_yaml([(
        "r.yaml",
        "kind: resource\nversion: v1\nmetadata: {name: q}\nspec:\n  kafka: {endpoint: 'k:9092', tls: false, sasl: aws-msk-iam}\n",
    )])
    .expect("valid");
    let json = serde_json::to_string(off.resource("q").expect("q")).expect("json");
    assert!(
        json.contains("\"tls\":false") && json.contains("aws-msk-iam"),
        "{json}"
    );
}

mod mongodb {
    use super::*;

    fn resource(spec: &str) -> Result<Policy, PolicyError> {
        let doc = format!(
            "kind: resource\nversion: v1\nmetadata: {{ name: m }}\nspec:\n  mongodb: {{ {spec} }}\n"
        );
        Policy::parse_yaml([("m.yaml", doc.as_str())])
    }

    fn role(grant: &str) -> Result<Policy, PolicyError> {
        let doc = format!(
            "kind: role\nversion: v1\nmetadata: {{ name: r }}\nspec:\n  allow:\n    - resources: {{ kind: [mongodb], labels: {{ \"*\": [\"*\"] }} }}\n      mongo: {{ {grant} }}\n"
        );
        Policy::parse_yaml([("r.yaml", doc.as_str())])
    }

    #[test]
    fn a_scram_resource_needs_credentials_and_an_x509_one_cannot_be_documentdb() {
        assert!(
            resource("endpoint: \"m:27017\", credentials_dir: /c, tls_ca_file: /ca.pem").is_ok()
        );
        assert!(resource("endpoint: \"m:27017\", tls_ca_file: /ca.pem").is_err());
        assert!(
            resource("endpoint: \"m:27017\", flavor: documentdb, auth: x509, credentials_dir: /c")
                .is_err()
        );
        assert!(
            resource("endpoint: \"m:27017\", flavor: atlas, auth: x509, credentials_dir: /c")
                .is_ok()
        );
    }

    #[test]
    fn iam_login_is_for_atlas_and_documentdb_and_uses_the_external_source() {
        assert!(resource("endpoint: \"m:27017\", flavor: atlas, auth: aws").is_ok());
        assert!(resource("endpoint: \"m:27017\", auth: aws").is_err());
        assert!(
            resource("endpoint: \"m:27017\", flavor: documentdb, auth: aws, auth_source: admin")
                .is_err()
        );
    }

    #[test]
    fn command_pacing_defaults_to_500_a_second_and_zero_is_unlimited() {
        let policy = resource("endpoint: \"m:27017\", credentials_dir: /c").expect("policy");
        let target = policy
            .resource("m")
            .expect("resource")
            .spec
            .mongodb
            .clone()
            .expect("mongodb");
        assert_eq!(target.max_commands_per_second, 500);
        let policy =
            resource("endpoint: \"m:27017\", credentials_dir: /c, max_commands_per_second: 0")
                .expect("policy");
        let target = policy
            .resource("m")
            .expect("resource")
            .spec
            .mongodb
            .clone()
            .expect("mongodb");
        assert_eq!(target.max_commands_per_second, 0);
        assert!(
            resource("endpoint: \"m:27017\", credentials_dir: /c, max_commands_per_second: -1")
                .is_err()
        );
    }

    #[test]
    fn insecure_dev_is_only_for_standard_servers() {
        assert!(resource("endpoint: \"m:27017\", credentials_dir: /c, insecure_dev: true").is_ok());
        assert!(
            resource(
                "endpoint: \"m:27017\", flavor: atlas, credentials_dir: /c, insecure_dev: true"
            )
            .is_err()
        );
    }

    #[test]
    fn names_that_reach_the_filesystem_or_the_server_are_checked() {
        assert!(valid_mongo_role("read") && valid_mongo_role("write.1"));
        assert!(
            !valid_mongo_role("../etc") && !valid_mongo_role(".hidden") && !valid_mongo_role("")
        );
        assert!(!valid_mongo_role("a/b") && !valid_mongo_role(&"x".repeat(65)));
        assert!(valid_mongo_database("orders") && valid_mongo_database("shop-2"));
        assert!(
            !valid_mongo_database("a.b")
                && !valid_mongo_database("a b")
                && !valid_mongo_database("$x")
        );
        assert!(role("roles: [\"../x\"]").is_err());
        assert!(role("roles: [read], databases: [\"a.b\"]").is_err());
        assert!(role("roles: [read], databases: [orders, \"*\"]").is_ok());
        assert!(role("roles: [read], deny_commands: [\"drop;\"]").is_err());
        assert!(role("roles: [read], deny_commands: [drop, dropDatabase]").is_ok());
    }

    #[test]
    fn a_session_may_do_what_any_covering_grant_permits() {
        let roles_doc = r#"
kind: role
version: v1
metadata: { name: dev }
spec:
  allow:
    - resources: { kind: [mongodb], labels: { "*": ["*"] } }
      mongo: { roles: [read], databases: [orders], deny_commands: [drop] }
    - resources: { kind: [mongodb], labels: { "*": ["*"] } }
      mongo: { roles: [write], databases: ["*"] }
"#;
        let res = "kind: resource\nversion: v1\nmetadata: { name: m }\nspec:\n  mongodb: { endpoint: \"m:1\", credentials_dir: /c }\n";
        let p = Policy::parse_yaml([("r.yaml", roles_doc), ("m.yaml", res)]).expect("policy");
        let dev = roles(&["dev"]);
        let grants = p.mongo_grants(&dev, "m", "read");
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].deny_commands, ["drop"]);
        assert!(matches!(
            p.mongo_grants(&dev, "m", "limen-other").as_slice(),
            []
        ));
        assert!(matches!(
            p.mongo_grants(&dev, "nope", "read").as_slice(),
            []
        ));
        let eval = |role: &str, database: &str| {
            p.evaluate(&AccessRequest {
                roles: &dev,
                resource: "m",
                principal: Principal::MongoRole {
                    role: role.into(),
                    database: database.into(),
                },
            })
            .is_allowed()
        };
        assert!(eval("read", "orders"));
        assert!(!eval("read", "billing"), "only the granted databases");
        assert!(eval("write", "billing"));
    }
}

const SEARCH_POLICY: &str = r#"
kind: resource
version: v1
metadata: { name: logs, labels: { env: staging } }
spec:
  elasticsearch: { endpoint: "es:9200" }
---
kind: role
version: v1
metadata: { name: logs-reader }
spec:
  allow:
    - resources: { kind: [elasticsearch], labels: { env: [staging] } }
      search: { roles: [read], indices: ["logs-*"] }
---
kind: role
version: v1
metadata: { name: logs-writer }
spec:
  allow:
    - resources: { kind: [elasticsearch], labels: { env: [staging] } }
      search: { roles: [read, write], classes: [read, write] }
"#;

fn search_policy() -> Policy {
    Policy::parse_yaml([("p.yaml", SEARCH_POLICY)]).expect("valid search policy")
}

#[test]
fn search_grants_come_from_every_role_that_names_the_engine_role() {
    let p = search_policy();
    let both = roles(&["logs-reader", "logs-writer"]);
    let grants = p.search_grants(&both, "logs", "read");
    assert_eq!(grants.len(), 2);
    // The default is read only; classes widen it.
    assert_eq!(grants[0].allowed_classes(), [SearchClass::Read]);
    assert_eq!(
        grants[1].allowed_classes(),
        [SearchClass::Read, SearchClass::Write]
    );
    assert_eq!(grants[0].indices, ["logs-*"]);
    // Only the writer names write; nobody else gets it.
    assert_eq!(p.search_grants(&both, "logs", "write").len(), 1);
    let none = |g: Vec<SearchGrant>| g.is_empty().then_some(()).ok_or(g.len());
    assert_eq!(
        none(p.search_grants(&roles(&["logs-reader"]), "logs", "write")),
        Ok(())
    );
    assert_eq!(none(p.search_grants(&both, "ghost", "read")), Ok(()));
}

#[test]
fn search_access_is_decided_by_the_engine_role() {
    let p = search_policy();
    let r = roles(&["logs-reader"]);
    let eval = |role: &str| {
        p.evaluate(&AccessRequest {
            roles: &r,
            resource: "logs",
            principal: Principal::SearchRole(role.into()),
        })
        .is_allowed()
    };
    assert!(eval("read"));
    assert!(!eval("write"));
}

#[test]
fn search_grants_reject_what_the_worker_could_not_enforce() {
    for bad in [
        "Logs-*",
        "logs,other",
        "-logs",
        "remote:logs",
        "a/b",
        "",
        "logs *",
    ] {
        let yaml = format!(
            "kind: role\nversion: v1\nmetadata: {{name: a}}\nspec:\n  allow:\n    - resources: {{kind: [elasticsearch]}}\n      search: {{roles: [r], indices: ['{bad}']}}"
        );
        assert!(
            Policy::parse_yaml([("p.yaml", yaml.as_str())]).is_err(),
            "{bad:?} was accepted"
        );
    }
    let unknown_class = "kind: role\nversion: v1\nmetadata: {name: a}\nspec:\n  allow:\n    - resources: {kind: [elasticsearch]}\n      search: {roles: [r], classes: [superuser]}";
    assert!(Policy::parse_yaml([("p.yaml", unknown_class)]).is_err());
}

#[test]
fn a_search_target_with_defaults_serializes_as_before() {
    // Components from before Phase 10 reject unknown fields, so the new ones
    // stay out of the snapshot until someone sets them.
    let p = search_policy();
    let json = serde_json::to_string(&p.resource("logs").expect("resource").spec).expect("json");
    assert!(
        !json.contains("tls") && !json.contains("audit") && !json.contains("serverless"),
        "{json}"
    );
    let custom = "kind: resource\nversion: v1\nmetadata: {name: c}\nspec:\n  opensearch: {endpoint: 'h:9200', tls: false, audit: {redact_ids: true}}";
    let p = Policy::parse_yaml([("p.yaml", custom)]).expect("valid");
    let t = p
        .resource("c")
        .expect("resource")
        .spec
        .opensearch
        .clone()
        .expect("target");
    assert!(!t.tls && t.audit.redact_ids && !t.audit.log_bodies);
}

#[test]
fn sql_literals_are_normalized_unless_the_resource_opts_out() {
    use crate::model::DbTarget;
    let default: DbTarget = serde_json::from_value(serde_json::json!({"endpoint": "db:5432"}))
        .expect("a target with only an endpoint parses");
    assert!(default.normalize_literals, "normalizing is the default");
    // The snapshot always names it, so an older component can't fall back to its own default.
    assert_eq!(
        serde_json::to_value(&default).expect("serializes")["normalize_literals"],
        true
    );
    let off: DbTarget = serde_json::from_value(
        serde_json::json!({"endpoint": "db:5432", "normalize_literals": false}),
    )
    .expect("parses");
    assert!(!off.normalize_literals);
    assert_eq!(
        serde_json::to_value(&off).expect("serializes")["normalize_literals"],
        false
    );
}

/// The product is for names and logos. The usual one stays out of the snapshot, so components
/// from before the setting still read it.
#[test]
fn a_resource_can_say_which_product_it_is() {
    let doc = |spec: &str| {
        Policy::parse_yaml_documents([(
            "r.yaml",
            format!(
                "kind: resource\nversion: v1\nmetadata: {{ name: thing }}\nspec: {{ {spec} }}\n"
            )
            .as_str(),
        )])
    };
    for (spec, product, written) in [
        (
            r#"redis: { endpoint: "c:6379", iam_auth: false }"#,
            "redis",
            false,
        ),
        (
            r#"redis: { endpoint: "c:6379", iam_auth: false, engine: redis }"#,
            "redis",
            false,
        ),
        (
            r#"redis: { endpoint: "c:6379", iam_auth: false, engine: valkey }"#,
            "valkey",
            true,
        ),
        (
            r#"mysql: { endpoint: "d:3306", iam_auth: false }"#,
            "mysql",
            false,
        ),
        (
            r#"mysql: { endpoint: "d:3306", iam_auth: false, engine: mariadb }"#,
            "mariadb",
            true,
        ),
        (r#"ssh: { address: "h:22" }"#, "ssh", false),
    ] {
        let docs = doc(spec).expect(spec);
        let Document::Resource(r) = &docs[0] else {
            panic!("not a resource")
        };
        assert_eq!(r.spec.product(), product, "{spec}");
        let json = serde_json::to_string(&r.spec).expect("json");
        assert_eq!(json.contains("engine"), written, "{json}");
    }
    assert!(doc(r#"redis: { endpoint: "c:6379", engine: memcached }"#).is_err());
}

#[test]
fn only_mysql_targets_can_be_mariadb() {
    let policy = |kind: &str| {
        Policy::parse_yaml([(
            "r.yaml",
            format!("kind: resource\nversion: v1\nmetadata: {{ name: thing }}\nspec: {{ {kind}: {{ endpoint: \"d:1\", iam_auth: false, engine: mariadb }} }}\n").as_str(),
        )])
        .map(|_| ())
    };
    assert_eq!(policy("mysql"), Ok(()));
    assert!(policy("postgres").is_err_and(|e| e.to_string().contains("only for mysql")));
}
