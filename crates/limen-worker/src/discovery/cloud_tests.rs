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
