//! CA keys in Google Cloud KMS and Azure Key Vault (ADR-0057), against a local
//! stand-in that answers as the documentation says: DER from Cloud KMS,
//! `r || s` from Key Vault. The real services are **unverified**.

use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
use limen_ca::cloud::CloudSigner;
use limen_ca::ssh::SshCa;
use limen_ca::verify::verify_user;
use limen_ca::{CaPurpose, CertificateAuthority, SignError, Signer, UserCertRequest};
use limen_cloud::keys::Key;
use limen_testkit::fake_clouds::{self, Shared, World};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

const GCP: &str =
    "projects/acme/locations/europe-west1/keyRings/limen/cryptoKeys/ca/cryptoKeyVersions/1";
const AZURE: &str = "https://acme.vault.azure.net/keys/ca/0123456789abcdef";

fn new_key() -> Vec<u8> {
    EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .expect("key")
        .as_ref()
        .to_vec()
}

/// The same key in both services.
async fn keys(signing_key: Vec<u8>) -> (Shared, [Key; 2]) {
    let (url, world) = fake_clouds::start(World {
        signing_key,
        ..World::default()
    })
    .await;
    let keys = [
        Key::gcp(GCP, Some(&url)).expect("gcp"),
        Key::azure(AZURE, Some(&url)).expect("azure"),
    ];
    (world, keys)
}

#[tokio::test]
async fn a_ca_with_its_key_in_the_cloud_issues_certificates_that_verify() {
    let (_, keys) = keys(new_key()).await;
    for key in keys {
        let signer: Arc<dyn Signer> = Arc::new(CloudSigner::new(key).await.expect("signer"));
        SshCa::new(CaPurpose::UserSsh, Arc::clone(&signer)).expect("ssh ca");
        let ca = CertificateAuthority::create_self_signed(CaPurpose::UserX509, signer)
            .await
            .expect("ca");
        let user_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
        let csr = CertificateParams::default()
            .serialize_request(&user_key)
            .expect("csr");
        // Often enough to meet signatures whose r or s is short or has its
        // top bit set, which DER encodes differently.
        for _ in 0..64 {
            let issued = ca
                .issue_user(UserCertRequest {
                    csr_der: csr.der().to_vec(),
                    username: "admin@example.com".into(),
                    roles: vec!["sre".into()],
                    login_id: uuid::Uuid::now_v7(),
                    ttl: Duration::from_mins(10),
                    ci: None,
                })
                .await
                .expect("issue");
            let user = verify_user(&issued.der, ca.cert_der()).expect("verify");
            assert_eq!(user.username, "admin@example.com");
        }
    }
}

#[tokio::test]
async fn a_failed_call_is_retried_and_a_wrong_signature_is_not_used() {
    let (world, keys) = keys(new_key()).await;
    for key in keys {
        let signer = CloudSigner::new(key).await.expect("signer");
        world.lock().expect("world").sign_failures = 2;
        signer.sign(b"m").await.expect("the third try");
        world.lock().expect("world").sign_failures = 3;
        let err = signer.sign(b"m").await.expect_err("still failing");
        assert!(matches!(err, SignError::Unavailable(_)), "{err}");

        // Another key signs than the one whose public half we hold.
        let mine = std::mem::replace(&mut world.lock().expect("world").signing_key, new_key());
        let err = signer.sign(b"m").await.expect_err("wrong key");
        assert!(matches!(err, SignError::Rejected(_)), "{err}");
        world.lock().expect("world").signing_key = mine;
    }
}

#[tokio::test]
async fn a_key_that_can_not_sign_stops_the_start() {
    let (world, keys) = keys(new_key()).await;
    for key in keys.clone() {
        world.lock().expect("world").sign_failures = 3;
        CloudSigner::new(key).await.expect_err("can't sign");
    }
    world.lock().expect("world").signing_key.clear();
    for key in keys {
        CloudSigner::new(key).await.expect_err("no such key");
    }
}
