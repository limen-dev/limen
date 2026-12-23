//! Google Cloud KMS and Azure Key Vault signers (ADR-0057).
//!
//! We hash locally and send the SHA-256 digest, as for AWS. Each signature is
//! checked against the key's public half before it is used: a certificate
//! with a bad signature would only be noticed when a connection fails.

use std::time::Duration;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use futures::future::BoxFuture;
use limen_cloud::keys::{Key, PublicKey};
use sha2::{Digest, Sha256};
use x509_parser::prelude::FromDer as _;

use crate::{CaError, SignError, Signer};

#[derive(Debug, Clone)]
pub struct CloudSigner {
    key: Key,
    public_key_raw: Vec<u8>,
}

impl CloudSigner {
    /// Look up the key's public half and sign once with it, so that a key
    /// that can't be used, or answers in a form we misread, stops the start.
    pub async fn new(key: Key) -> Result<Self, CaError> {
        let public_key_raw = match key.public_key().await.map_err(CaError::Internal)? {
            PublicKey::Point(p) => p,
            PublicKey::Pem(pem) => {
                let bad = |e: String| CaError::Internal(format!("unparseable public key: {e}"));
                let (_, pem) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
                    .map_err(|e| bad(e.to_string()))?;
                let (_, spki) = x509_parser::x509::SubjectPublicKeyInfo::from_der(&pem.contents)
                    .map_err(|e| bad(e.to_string()))?;
                spki.subject_public_key.data.to_vec()
            }
        };
        if public_key_raw.len() != 65 || public_key_raw[0] != 4 {
            return Err(CaError::InvalidRequest(
                "the CA key must be ECDSA P-256".into(),
            ));
        }
        let signer = Self {
            key,
            public_key_raw,
        };
        signer
            .sign(b"limen: checking a CA key at startup")
            .await
            .map_err(|e| CaError::Internal(format!("the CA key can't sign: {e}")))?;
        Ok(signer)
    }
}

impl Signer for CloudSigner {
    fn public_key_raw(&self) -> &[u8] {
        &self.public_key_raw
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, SignError>> {
        Box::pin(async move {
            let digest: [u8; 32] = Sha256::digest(message).into();
            // The AWS SDK retries a failed call; this is the same here.
            let mut tries = 0;
            let signature = loop {
                match self.key.sign(&digest).await {
                    Ok(s) => break s,
                    Err(e) if tries == 2 => return Err(SignError::Unavailable(e)),
                    Err(_) => tokio::time::sleep(Duration::from_millis(100 << (2 * tries))).await,
                }
                tries += 1;
            };
            let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &self.public_key_raw);
            // Key Vault is documented to follow RFC 7518 (`r || s`), and Cloud
            // KMS answers DER. Take whichever one verifies.
            [Some(signature.clone()), der(&signature)]
                .into_iter()
                .flatten()
                .find(|s| key.verify(message, s).is_ok())
                .ok_or_else(|| SignError::Rejected("the signature doesn't match the key".into()))
        })
    }
}

/// A 64-byte `r || s` signature as a DER `SEQUENCE` of two `INTEGER`s.
fn der(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() != 64 {
        return None;
    }
    let mut body = Vec::with_capacity(70);
    for half in raw.chunks(32) {
        // No leading zeros, but one if the top bit would make it negative.
        let start = half.iter().position(|b| *b != 0).unwrap_or(31);
        let n = &half[start..];
        let pad = n[0] & 0x80 != 0;
        body.push(0x02);
        body.push(u8::try_from(n.len() + usize::from(pad)).ok()?);
        if pad {
            body.push(0);
        }
        body.extend_from_slice(n);
    }
    let mut out = vec![0x30, u8::try_from(body.len()).ok()?];
    out.extend(body);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::der;

    #[test]
    fn der_integers_are_minimal_and_positive() {
        let mut raw = [0u8; 64];
        raw[31] = 0x7f; // r = 127
        raw[62] = 0x80; // s = 0x8001
        raw[63] = 0x01;
        assert_eq!(
            der(&raw).expect("64 bytes"),
            [0x30, 8, 0x02, 1, 0x7f, 0x02, 3, 0, 0x80, 0x01]
        );
        assert_eq!(der(&raw[1..]), None);
    }
}
