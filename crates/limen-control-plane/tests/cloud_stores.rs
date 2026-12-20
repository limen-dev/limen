//! The audit trail and recordings in Cloud Storage and Azure Blob Storage
//! (ADR-0057), against a local stand-in that never lets an object be replaced.
//! The real services are **unverified**.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use limen_ca::{CaPurpose, CertificateAuthority, ComponentCertRequest, FileSigner};
use limen_cloud::azure::{self, Azure};
use limen_cloud::blob::Blobs;
use limen_cloud::gcp::{self, Gcp};
use limen_cloud::gcs::Gcs;
use limen_cloud::{Identity, Tokens};
use limen_control_plane::pipeline::RecordingStore;
use limen_control_plane::sinks::S3Sink;
use limen_core::identity::ComponentKind;
use limen_session::envelope::EnvelopeSigner;
use limen_testkit::fake_clouds::{self, Shared, World};
use limen_verify::bucket::{VerifyReport, verify_store};
use limen_verify::store::Store;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

struct Rig {
    store: Store,
    world: Shared,
    ca: CertificateAuthority,
    signer: Arc<RwLock<Option<Arc<EnvelopeSigner>>>>,
}

impl Rig {
    /// A control plane writing to this store, as after a (re)start.
    fn sink(&self) -> S3Sink {
        S3Sink::with_store(
            self.store.clone(),
            "limen/".into(),
            "cp-a".into(),
            Arc::clone(&self.signer),
        )
        .with_internal_ca(self.ca.cert_der().to_vec())
    }

    async fn verify(&self) -> VerifyReport {
        verify_store(&self.store, "limen/", self.ca.cert_der())
            .await
            .expect("verify")
    }

    fn lose_answer_for(&self, name: &str) {
        self.world.lock().expect("world").lose_answer_for = Some(name.into());
    }
}

/// One rig on each store.
async fn rigs() -> Vec<Rig> {
    let mut out = Vec::new();
    for google in [true, false] {
        let (url, world) = fake_clouds::start(World::default()).await;
        let store = if google {
            let tokens = Tokens::new(Identity::Gcp {
                client: Gcp::new(Some(&url)).expect("gcp"),
                scope: gcp::STORAGE,
                service_account: None,
            });
            Store::Gcs(Gcs::new(Some(&url), "trail", tokens).expect("gcs"))
        } else {
            let tokens = Tokens::new(Identity::Azure {
                client: Azure::new(Some(&url), None, None).expect("azure"),
                resource: azure::STORAGE,
            });
            Store::Azure(Blobs::new(Some(&url), "acme", "trail", tokens).expect("blobs"))
        };
        let ca = CertificateAuthority::create_self_signed(
            CaPurpose::Internal,
            Arc::new(FileSigner::generate().expect("key")),
        )
        .await
        .expect("ca");
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
        let csr = CertificateParams::default()
            .serialize_request(&key)
            .expect("csr");
        let cert = ca
            .issue_component(ComponentCertRequest {
                csr_der: csr.der().to_vec(),
                kind: ComponentKind::ControlPlane,
                id: "cp-a".into(),
                dns_names: vec![],
                labels: BTreeMap::new(),
                ttl: Duration::from_mins(10),
            })
            .await
            .expect("issue");
        let signer = EnvelopeSigner::new(&key.serialize_pem(), cert.der.to_vec()).expect("signer");
        out.push(Rig {
            store,
            world,
            ca,
            signer: Arc::new(RwLock::new(Some(Arc::new(signer)))),
        });
    }
    out
}

fn batch(seqs: std::ops::Range<u64>) -> Vec<(u64, Vec<u8>)> {
    seqs.map(|seq| {
        let producer = limen_audit::Producer {
            component: "proxy".into(),
            instance_id: "proxy-1/a".into(),
            seq,
        };
        let event = limen_audit::Event::new(
            limen_audit::EventKind::SshExec,
            producer,
            serde_json::json!({ "seq": seq }),
        );
        (seq, serde_json::to_vec(&event).expect("json"))
    })
    .collect()
}

#[tokio::test]
async fn the_chain_verifies_and_goes_on_after_a_restart() {
    for rig in rigs().await {
        let sink = rig.sink();
        for i in 0..3 {
            sink.ship(batch(i..i + 1)).await.expect("ship");
        }
        rig.sink().ship(batch(3..5)).await.expect("after a restart");
        let report = rig.verify().await;
        assert!(report.ok(), "{report:?}");
        assert_eq!((report.batches, report.events), (4, 5));

        // The check is a real one: a changed batch is found.
        {
            let mut w = rig.world.lock().expect("world");
            let (_, b) = w
                .objects
                .iter_mut()
                .find(|(k, _)| k.starts_with("limen/events/"))
                .expect("a batch");
            b.push(0);
        }
        assert!(!rig.verify().await.chain_ok());
    }
}

/// The batch landed but the answer was lost, and the retry holds more events.
/// The first object can't be replaced, and must not stop the trail.
#[tokio::test]
async fn a_batch_whose_answer_was_lost_does_not_block_the_trail() {
    for rig in rigs().await {
        rig.lose_answer_for("limen/events/");
        let sink = rig.sink();
        // A retry sends the same events, so they are made once.
        let events = batch(0..3);
        sink.ship(events[..1].to_vec())
            .await
            .expect_err("no answer");
        sink.ship(events[..2].to_vec()).await.expect("retry");
        // The same batch again, with its own name taken too.
        rig.lose_answer_for("limen/manifests/");
        sink.ship(events[2..].to_vec())
            .await
            .expect_err("no answer");
        rig.sink()
            .ship(events[2..].to_vec())
            .await
            .expect("restart");
        let report = rig.verify().await;
        assert!(report.ok(), "{report:?}");
        assert_eq!(report.events, 3);
    }
}

/// The manifest landed but the answer was lost: the writer finds it and goes
/// on after it, instead of failing on the taken name for good.
#[tokio::test]
async fn a_manifest_whose_answer_was_lost_does_not_block_the_trail() {
    for rig in rigs().await {
        let sink = rig.sink();
        sink.ship(batch(0..1)).await.expect("first");
        rig.lose_answer_for("limen/manifests/");
        let events = batch(1..2);
        sink.ship(events.clone()).await.expect_err("no answer");
        sink.ship(events.clone())
            .await
            .expect_err("the name is taken");
        sink.ship(events).await.expect("the chain was read again");
        let report = rig.verify().await;
        assert!(report.ok(), "{report:?}");
        assert_eq!(report.events, 2, "shipped twice, counted once");
    }
}

#[tokio::test]
async fn recordings_are_stored_and_played_back_from_this_store_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("rec.cast");
    let body = "[0.01, \"o\", \"line\"]\n".repeat(200_000);
    std::fs::write(&path, &body).expect("write");
    for rig in rigs().await {
        let root = rig.store.root();
        let store = RecordingStore::S3(rig.sink());
        let uri = store.put("sess-1", &path).await.expect("put");
        assert!(
            uri.starts_with(&format!("{root}/limen/recordings/dt=")),
            "{uri}"
        );
        assert_eq!(store.get(&uri).await.expect("get"), body.as_bytes());
        for bad in [
            uri.replace("trail", "other"),
            format!("{root}/limen/events/x"),
            format!("{root}/limen/recordings/../events/x"),
            uri.replacen(&root, "s3://trail", 1),
        ] {
            assert!(store.get(&bad).await.is_err(), "{bad}");
        }
    }
}
