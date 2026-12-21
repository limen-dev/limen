//! GKE and AKS discovery against a local stand-in (ADR-0057).

use limen_cloud::azure::{Azure, Federated, MANAGEMENT};
use limen_policy::Policy;
use limen_policy::discovery::DiscoveryDoc;
use limen_testkit::fake_clouds::{self, World};
use serde_json::json;

use super::scan_cloud;

const SUBSCRIPTION: &str = "0a1b2c3d-0000-1111-2222-333344445555";

fn doc(spec: &str) -> DiscoveryDoc {
    let yaml = format!(
        "kind: discovery\nversion: v1\nmetadata: {{ name: d }}\nspec:\n  interval: 5m\n{spec}"
    );
    Policy::parse_yaml([("d.yaml", yaml.as_str())])
        .expect("doc")
        .discovery()
        .next()
        .cloned()
        .expect("discovery")
}

fn gke_doc() -> DiscoveryDoc {
    doc(
        "  provider: gcp\n  accounts: [{ project: acme-prod, service_account: reader@acme-prod.iam.gserviceaccount.com }]\n  regions: [europe-west1]\n  match: [{ type: gke, tags: { limen: ['true'] }, labels_from_tags: [env] }]\n",
    )
}

#[tokio::test]
async fn gke_clusters_are_found_with_the_impersonated_account() {
    let cluster = |name: &str, limen: &str| json!({ "name": name, "location": "europe-west1", "status": "RUNNING", "resourceLabels": { "limen": limen, "env": "prod", "other": "stays" } });
    let (url, world) = fake_clouds::start(World {
        gke: json!({ "clusters": [cluster("main", "true"), cluster("not-ours", "false")] }),
        service_account: "reader@acme-prod.iam.gserviceaccount.com".into(),
        ..World::default()
    })
    .await;
    let super::Scan {
        items, complete, ..
    } = scan_cloud(Some(&url), &gke_doc()).await;
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0].provider_id, "europe-west1/main");
    assert_eq!(items[0].target, "acme-prod/europe-west1/main");
    assert!(!items[0].tags.contains_key("other"), "unused labels stay");
    assert_eq!(complete.len(), 1);
    assert_eq!(world.lock().expect("world").seen.len(), 3);
}

/// One call covers every region, and each cluster keeps its own.
#[tokio::test]
async fn all_regions_of_a_project_are_one_complete_scan() {
    let cluster = |name: &str, location: &str| json!({ "name": name, "location": location, "status": "RUNNING" });
    let (url, world) = fake_clouds::start(World {
        gke: json!({ "clusters": [cluster("a", "europe-west1"), cluster("b", "us-central1-c")] }),
        ..World::default()
    })
    .await;
    let d = doc(
        "  provider: gcp\n  accounts: [{ project: acme-prod, service_account: reader@acme-prod.iam.gserviceaccount.com }]\n  regions: [all]\n  match: [{ type: gke }]\n",
    );
    world.lock().expect("world").service_account =
        "reader@acme-prod.iam.gserviceaccount.com".into();
    let super::Scan {
        items, complete, ..
    } = scan_cloud(Some(&url), &d).await;
    let regions: Vec<&str> = items.iter().map(|i| i.region.as_str()).collect();
    assert_eq!(regions, ["europe-west1", "us-central1"]);
    assert_eq!(complete.len(), 1);
    assert_eq!(complete[0].region, "all");
    // A zone left out anywhere means the scan shows nothing is gone.
    world.lock().expect("world").gke = json!({ "missingZones": ["asia-east1-a"] });
    assert_eq!(scan_cloud(Some(&url), &d).await.complete, vec![]);
}

#[tokio::test]
async fn a_failed_or_partial_gke_scan_is_not_complete() {
    let (url, world) = fake_clouds::start(World {
        gke: json!({ "missingZones": ["europe-west1-b"] }),
        service_account: "reader@acme-prod.iam.gserviceaccount.com".into(),
        ..World::default()
    })
    .await;
    assert_eq!(scan_cloud(Some(&url), &gke_doc()).await.complete, vec![]);
    // Not allowed to impersonate: no fallback to the worker's own identity.
    world.lock().expect("world").service_account = "someone-else".into();
    let scan = scan_cloud(Some(&url), &gke_doc()).await;
    assert_eq!(scan.complete, vec![]);
    // An admin is told why, instead of seeing an empty project.
    assert_eq!(scan.errors.len(), 1);
    assert_eq!(scan.errors[0].account, "acme-prod");
    assert!(
        scan.errors[0].message.contains("may not impersonate"),
        "{:?}",
        scan.errors
    );
}

fn aks_pages() -> Vec<serde_json::Value> {
    let cluster = |group: &str| {
        json!([{
            "id": format!("/subscriptions/{SUBSCRIPTION}/resourceGroups/{group}/providers/Microsoft.ContainerService/managedClusters/main"),
            "name": "main", "location": "westeurope", "tags": { "env": "prod" },
            "properties": { "provisioningState": "Succeeded", "powerState": { "code": "Running" } },
        }])
    };
    vec![cluster("Blue"), cluster("green")]
}

#[tokio::test]
async fn aks_clusters_are_found_on_every_page() {
    let (url, _) = fake_clouds::start(World {
        aks: aks_pages(),
        ..World::default()
    })
    .await;
    let azure = Azure::new(Some(&url), None, None).expect("client");
    let token = azure.token(MANAGEMENT).await.expect("token").secret;
    let got = azure
        .clusters(&token, SUBSCRIPTION, Some("westeurope"))
        .await
        .expect("clusters");
    let groups: Vec<&str> = got.iter().map(|c| c.resource_group.as_str()).collect();
    assert_eq!(groups, ["blue", "green"], "same name, two groups");
}

#[tokio::test]
async fn aks_workload_identity_exchanges_the_pods_token_and_never_shows_it() {
    let dir = limen_testkit::temp_dir().expect("tempdir");
    let token_file = dir.path().join("token");
    std::fs::write(&token_file, "pod-jwt\n").expect("write");
    let (url, world) = fake_clouds::start(World {
        assertion: "pod-jwt".into(),
        ..World::default()
    })
    .await;
    let federated = Federated {
        token_file,
        client_id: "client".into(),
        tenant_id: "tenant".into(),
    };
    let azure = Azure::new(Some(&url), Some(federated), None).expect("client");
    assert_eq!(
        azure
            .token(MANAGEMENT)
            .await
            .expect("token")
            .secret
            .expose(),
        "azure"
    );
    world.lock().expect("world").assertion = "rotated-secret".into();
    let err = azure.token(MANAGEMENT).await.expect_err("refused");
    assert!(err.contains("invalid_client"), "{err}");
    assert!(
        !err.contains("rotated-secret") && !err.contains("pod-jwt"),
        "{err}"
    );
}

/// What a discovered database becomes, and what is missing before it can be
/// accepted.
#[tokio::test]
async fn databases_are_found_and_wait_for_their_identities() {
    let sql = |name: &str| {
        json!({
            "name": name, "region": "europe-west1", "state": "RUNNABLE", "databaseVersion": "MYSQL_8_4",
            "dnsName": "a.b.europe-west1.sql.goog.",
            "settings": {
                "userLabels": { "env": "prod" }, "databaseFlags": [{ "name": "cloudsql_iam_authentication", "value": "on" }],
                "ipConfiguration": { "serverCaMode": "GOOGLE_MANAGED_CAS_CA" },
            },
        })
    };
    let alloy = json!({ "instances": [{
        "name": "projects/p/locations/europe-west1/clusters/main/instances/primary", "state": "READY",
        "ipAddress": "10.1.2.3", "databaseFlags": { "alloydb.iam_authentication": "on" },
    }]});
    let (url, world) = fake_clouds::start(World {
        service_account: "reader@acme-prod.iam.gserviceaccount.com".into(),
        lists: [
            (
                "/instances".to_owned(),
                vec![
                    json!({ "items": [sql("one")] }),
                    json!({ "items": [sql("two")] }),
                ],
            ),
            ("/locations/-/clusters/-/instances".to_owned(), vec![alloy]),
        ]
        .into(),
        ..World::default()
    })
    .await;
    let text = |login: &str| {
        format!(
            "  provider: gcp\n  accounts: [{{ project: acme-prod, service_account: reader@acme-prod.iam.gserviceaccount.com }}]\n  regions: [all]\n  match: [{{ type: cloud_sql{login} }}, {{ type: alloydb{login} }}]\n"
        )
    };
    let bare = doc(&text(""));
    let scan = scan_cloud(Some(&url), &bare).await;
    let ids: Vec<&str> = scan.items.iter().map(|i| i.provider_id.as_str()).collect();
    assert_eq!(
        ids,
        ["one", "two", "europe-west1/main/primary"],
        "every page"
    );
    let propose = |d: &DiscoveryDoc, i: usize| proposed(d, &scan, i);
    assert_eq!(propose(&bare, 0).blockers.len(), 2, "identities and a CA");
    let ready = doc(&text(
        ", login: { tls_ca_file: /etc/limen/ca.pem, identities: { limen_ro: { service_account: limen-ro@acme-prod.iam.gserviceaccount.com } } }",
    ));
    for i in [0, 2] {
        let p = propose(&ready, i);
        assert_eq!(p.blockers, Vec::<String>::new());
        // It is a valid resource as it stands.
        limen_policy::discovery::resource_doc(
            &p.name,
            &p.labels,
            &p.spec,
            &ready.spec.worker_selector,
        )
        .expect("resource");
    }
    // A region that didn't answer: nothing may be taken as gone.
    world.lock().expect("world").lists.insert(
        "/instances".into(),
        vec![json!({ "items": [], "warnings": [{ "code": "REGION_UNREACHABLE" }] })],
    );
    let scan = scan_cloud(Some(&url), &bare).await;
    assert_eq!(scan.complete.len(), 1);
    assert_eq!(scan.errors[0].source, "cloud_sql");
}

#[tokio::test]
async fn azure_databases_of_both_engines_are_found() {
    let server = |name: &str, more: serde_json::Value| {
        json!({ "value": [{
            "id": format!("/subscriptions/{SUBSCRIPTION}/resourceGroups/Blue/providers/x/flexibleServers/{name}"),
            "name": name, "location": "West Europe", "tags": {}, "properties": more,
        }]})
    };
    let (url, _) = fake_clouds::start(World {
        lists: [
            (
                "/providers/Microsoft.DBforPostgreSQL/flexibleServers".to_owned(),
                vec![server("pg", json!({ "state": "Ready", "fullyQualifiedDomainName": "pg.postgres.database.azure.com", "authConfig": { "activeDirectoryAuth": "Enabled" } }))],
            ),
            (
                "/providers/Microsoft.DBforMySQL/flexibleServers".to_owned(),
                vec![server("my", json!({ "state": "Ready", "fullyQualifiedDomainName": "my.mysql.database.azure.com" }))],
            ),
        ]
        .into(),
        ..World::default()
    })
    .await;
    let d = doc(&format!(
        "  provider: azure\n  accounts: [{{ subscription: {SUBSCRIPTION} }}]\n  regions: [westeurope]\n  match: [{{ type: azure_database }}]\n"
    ));
    let scan = scan_cloud(Some(&url), &d).await;
    assert_eq!(scan.errors, vec![]);
    let got: Vec<(&str, &str, Option<&String>)> = scan
        .items
        .iter()
        .map(|i| {
            (
                i.provider_id.as_str(),
                i.target.as_str(),
                i.facts.get("iam_auth"),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                "postgres/blue/pg",
                "pg.postgres.database.azure.com:5432",
                Some(&"true".to_owned())
            ),
            ("mysql/blue/my", "my.mysql.database.azure.com:3306", None),
        ]
    );
}

/// A found item as the control plane would propose it.
fn proposed(d: &DiscoveryDoc, scan: &super::Scan, i: usize) -> limen_policy::discovery::Proposal {
    let item = &scan.items[i];
    let found = limen_policy::discovery::Found {
        source: limen_policy::discovery::Source::parse(&item.source).expect("source"),
        account: item.account.clone(),
        region: item.region.clone(),
        provider_id: item.provider_id.clone(),
        target: item.target.clone(),
        tags: item.tags.clone().into_iter().collect(),
        facts: item.facts.clone().into_iter().collect(),
    };
    limen_policy::discovery::propose(d, item.matcher as usize, &found).expect("proposal")
}

#[tokio::test]
async fn caches_and_brokers_are_found_on_google_cloud() {
    let valkey = |name: &str, mode: &str, kind: &str, auth: &str| {
        json!({
            "name": format!("projects/p/locations/europe-west1/instances/{name}"), "state": "ACTIVE", "mode": mode,
            "authorizationMode": auth, "transitEncryptionMode": "SERVER_AUTHENTICATION",
            "endpoints": [{ "connections": [{ "pscAutoConnection": { "ipAddress": "10.0.0.5", "port": 6379, "connectionType": kind } }] }],
        })
    };
    let old = json!({
        "name": "projects/p/locations/europe-west1/instances/old", "state": "READY",
        "host": "10.0.0.9", "port": 6378, "authEnabled": true, "transitEncryptionMode": "SERVER_AUTHENTICATION",
    });
    let (url, _) = fake_clouds::start(World {
        service_account: "reader@acme-prod.iam.gserviceaccount.com".into(),
        lists: [
            // Both services answer at this path; each reads only its own shape.
            ("/locations/-/instances".to_owned(), vec![json!({ "instances": [
                valkey("one", "CLUSTER_DISABLED", "CONNECTION_TYPE_PRIMARY", "IAM_AUTH"),
                valkey("wide", "CLUSTER", "CONNECTION_TYPE_DISCOVERY", "IAM_AUTH"),
                old,
            ]})]),
            ("/locations".to_owned(), vec![json!({ "locations": [{ "locationId": "europe-west1" }, { "locationId": "us-east1" }] })]),
            ("/locations/europe-west1/clusters".to_owned(), vec![json!({ "clusters": [
                { "name": "projects/1/locations/europe-west1/clusters/events", "state": "ACTIVE", "bootstrapAddress": "bootstrap.events.example:9092" },
                { "name": "projects/1/locations/europe-west1/clusters/silent", "state": "ACTIVE" },
            ]})]),
            ("/locations/us-east1/clusters".to_owned(), vec![json!({})]),
        ]
        .into(),
        ..World::default()
    })
    .await;
    let login = "login: { identities: { app: { service_account: events-app@acme-prod.iam.gserviceaccount.com } } }";
    let d = doc(&format!(
        "  provider: gcp\n  accounts: [{{ project: acme-prod, service_account: reader@acme-prod.iam.gserviceaccount.com }}]\n  regions: [all]\n  match: [{{ type: memorystore, {login} }}, {{ type: managed_kafka, {login} }}]\n"
    ));
    let scan = scan_cloud(Some(&url), &d).await;
    assert_eq!(scan.errors, vec![]);
    let ids: Vec<&str> = scan.items.iter().map(|i| i.provider_id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "europe-west1/one",
            "europe-west1/wide",
            "redis/europe-west1/old",
            "europe-west1/events",
            "europe-west1/silent"
        ]
    );
    for (i, blocker) in [
        (0, None),
        (1, Some("cluster mode")),
        (2, None),
        (3, None),
        (4, Some("bootstrap")),
    ] {
        let p = proposed(&d, &scan, i);
        match blocker {
            Some(b) => assert!(
                p.blockers.len() == 1 && p.blockers[0].contains(b),
                "{:?}",
                p.blockers
            ),
            None => {
                assert_eq!(p.blockers, Vec::<String>::new());
                limen_policy::discovery::resource_doc(
                    &p.name,
                    &p.labels,
                    &p.spec,
                    &d.spec.worker_selector,
                )
                .expect("a valid resource");
            }
        }
    }
    assert_eq!(proposed(&d, &scan, 2).spec["redis"]["iam_auth"], false);
    // Memorystore for Valkey, and the older Memorystore for Redis.
    assert_eq!(proposed(&d, &scan, 0).spec["redis"]["engine"], "valkey");
    assert!(proposed(&d, &scan, 2).spec["redis"]["engine"].is_null());
}

#[tokio::test]
async fn caches_and_event_hubs_are_found_on_azure() {
    let id = |kind: &str, name: &str| {
        format!("/subscriptions/{SUBSCRIPTION}/resourceGroups/Blue/providers/{kind}/{name}")
    };
    let hub = |name: &str, sku: &str| json!({ "id": id("Microsoft.EventHub/namespaces", name), "name": name, "location": "westeurope", "sku": { "name": sku }, "properties": { "status": "Active" } });
    let (url, _) = fake_clouds::start(World {
        lists: [
            ("/providers/Microsoft.Cache/redis".to_owned(), vec![json!({ "value": [{
                "id": id("Microsoft.Cache/Redis", "classic"), "name": "classic", "location": "West Europe",
                "properties": { "provisioningState": "Succeeded", "hostName": "classic.redis.cache.windows.net", "sslPort": 6380, "redisConfiguration": { "aad-enabled": "true" } },
            }]})]),
            ("/providers/Microsoft.Cache/redisEnterprise".to_owned(), vec![json!({ "value": [{
                "id": id("Microsoft.Cache/redisEnterprise", "new"), "name": "new", "location": "West Europe",
                "properties": { "provisioningState": "Succeeded", "hostName": "new.westeurope.redis.azure.net" },
            }]})]),
            ("/resourceGroups/blue/providers/Microsoft.Cache/redisEnterprise/new/databases".to_owned(), vec![json!({ "value": [
                { "name": "default", "properties": { "port": 10000, "clientProtocol": "Encrypted", "clusteringPolicy": "OSSCluster" } },
            ]})]),
            ("/providers/Microsoft.EventHub/namespaces".to_owned(), vec![json!({ "value": [hub("Events", "Standard"), hub("small", "Basic")] })]),
        ]
        .into(),
        ..World::default()
    })
    .await;
    let login = format!(
        "login: {{ identities: {{ app: {{ client_id: {SUBSCRIPTION}, object_id: {SUBSCRIPTION} }} }} }}"
    );
    let d = doc(&format!(
        "  provider: azure\n  accounts: [{{ subscription: {SUBSCRIPTION} }}]\n  regions: [westeurope]\n  match: [{{ type: azure_redis, {login} }}, {{ type: event_hubs, {login} }}]\n"
    ));
    let scan = scan_cloud(Some(&url), &d).await;
    assert_eq!(scan.errors, vec![]);
    let targets: Vec<&str> = scan.items.iter().map(|i| i.target.as_str()).collect();
    assert_eq!(
        targets,
        [
            "classic.redis.cache.windows.net:6380",
            "new.westeurope.redis.azure.net:10000",
            "events.servicebus.windows.net:9093"
        ]
    );
    assert_eq!(proposed(&d, &scan, 0).blockers, Vec::<String>::new());
    assert!(proposed(&d, &scan, 1).blockers[0].contains("cluster mode"));
    let p = proposed(&d, &scan, 2);
    limen_policy::discovery::resource_doc(&p.name, &p.labels, &p.spec, &d.spec.worker_selector)
        .expect("a valid resource");
}

const LOG: &str = "boot\n-----BEGIN SSH HOST KEY KEYS-----\nssh-rsa AAAAB3 root@a\nssh-ed25519 AAAAC3 root@a\n-----END SSH HOST KEY KEYS-----\n";

#[tokio::test]
async fn compute_engine_instances_are_found_with_their_host_key() {
    let vm = |name: &str, zone: &str, status: &str| json!({ "name": name, "status": status, "zone": format!("https://www.googleapis.com/compute/v1/projects/p/zones/{zone}"), "networkInterfaces": [{ "networkIP": "10.0.0.7" }], "labels": { "env": "prod" } });
    let items = json!({ "items": {
        "zones/europe-west1-b": { "instances": [vm("web", "europe-west1-b", "RUNNING"), vm("off", "europe-west1-b", "TERMINATED")] },
        "zones/us-east1-c": { "instances": [vm("bare", "us-east1-c", "RUNNING")] },
        "zones/us-east1-d": { "warning": { "code": "NO_RESULTS_ON_PAGE" } },
    }});
    let keys = json!({ "queryValue": { "items": [
        { "namespace": "hostkeys", "key": "ssh-rsa", "value": "AAAAB3" },
        { "namespace": "hostkeys", "key": "ssh-ed25519", "value": "AAAAC3" },
    ]}});
    let (url, world) = fake_clouds::start(World {
        service_account: "reader@acme-prod.iam.gserviceaccount.com".into(),
        lists: [
            ("/aggregated/instances".to_owned(), vec![items]),
            (
                "/zones/europe-west1-b/instances/web/getGuestAttributes".to_owned(),
                vec![keys],
            ),
        ]
        .into(),
        ..World::default()
    })
    .await;
    let d = doc(
        "  provider: gcp\n  accounts: [{ project: acme-prod, service_account: reader@acme-prod.iam.gserviceaccount.com }]\n  regions: [all]\n  match: [{ type: gce, ssh: { port: 2222 } }]\n",
    );
    let scan = scan_cloud(Some(&url), &d).await;
    assert_eq!(scan.errors, vec![]);
    let ids: Vec<&str> = scan.items.iter().map(|i| i.provider_id.as_str()).collect();
    assert_eq!(ids, ["europe-west1-b/web", "us-east1-c/bare"]);
    let p = proposed(&d, &scan, 0);
    assert_eq!(p.blockers, Vec::<String>::new());
    assert_eq!(p.spec["ssh"]["address"], "10.0.0.7:2222");
    assert_eq!(p.spec["ssh"]["host_key"], "ssh-ed25519 AAAAC3");
    let p = proposed(&d, &scan, 1);
    assert!(
        p.blockers[0].contains("guest attributes"),
        "{:?}",
        p.blockers
    );

    // A zone that is left out: nothing may be taken as gone.
    world.lock().expect("world").lists.insert(
        "/aggregated/instances".into(),
        vec![json!({ "items": { "zones/a": { "warning": { "code": "UNREACHABLE" } } } })],
    );
    assert_eq!(scan_cloud(Some(&url), &d).await.errors.len(), 1);
}

#[tokio::test]
async fn azure_machines_are_found_with_their_host_key() {
    let id = |kind: &str, name: &str| {
        format!("/subscriptions/{SUBSCRIPTION}/resourceGroups/Blue/providers/{kind}/{name}")
    };
    let vm = |name: &str, state: &str| {
        json!({ "id": id("Microsoft.Compute/virtualMachines", name), "name": name, "location": "westeurope",
                "properties": { "instanceView": { "statuses": [{ "code": state }] } } })
    };
    // Azure spells ids with either case.
    let nic = |vm: &str, address: &str, primary: bool| {
        json!({ "properties": { "primary": primary, "virtualMachine": { "id": id("Microsoft.Compute/virtualMachines", vm).to_uppercase() },
                "ipConfigurations": [{ "properties": { "primary": true, "privateIPAddress": address } }] } })
    };
    let (url, _) = fake_clouds::start(World {
        lists: [
            (
                "/providers/Microsoft.Compute/virtualMachines".to_owned(),
                vec![json!({ "value": [vm("web", "PowerState/running"), vm("bare", "PowerState/running"), vm("off", "PowerState/deallocated")] })],
            ),
            (
                "/providers/Microsoft.Network/networkInterfaces".to_owned(),
                vec![json!({ "value": [nic("web", "10.0.0.8", false), nic("web", "10.0.0.7", true), nic("bare", "10.0.0.9", true), nic("off", "10.0.0.10", true)] })],
            ),
        ]
        .into(),
        serial_logs: [("web".to_owned(), LOG.to_owned())].into(),
        ..World::default()
    })
    .await;
    let d = doc(&format!(
        "  provider: azure\n  accounts: [{{ subscription: {SUBSCRIPTION} }}]\n  regions: [westeurope]\n  match: [{{ type: azure_vm }}]\n"
    ));
    let scan = scan_cloud(Some(&url), &d).await;
    assert_eq!(scan.errors, vec![]);
    let ids: Vec<&str> = scan.items.iter().map(|i| i.provider_id.as_str()).collect();
    assert_eq!(ids, ["blue/web", "blue/bare"]);
    let p = proposed(&d, &scan, 0);
    assert_eq!(p.blockers, Vec::<String>::new());
    assert_eq!(p.spec["ssh"]["address"], "10.0.0.7:22");
    assert_eq!(p.spec["ssh"]["host_key"], "ssh-ed25519 AAAAC3");
    assert!(proposed(&d, &scan, 1).blockers[0].contains("boot diagnostics"));
}
