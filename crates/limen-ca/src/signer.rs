//! Signing backends for CA keys.

use std::path::Path;

use futures::future::BoxFuture;
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData, SigningKey};

use crate::CaError;

#[derive(Debug, thiserror::Error)]
pub enum SignError {
    #[error("signing backend unavailable: {0}")]
    Unavailable(String),
    #[error("signing backend rejected the request: {0}")]
    Rejected(String),
}

/// A CA private key that can sign but never reveals itself.
///
/// All keys are ECDSA P-256 with SHA-256 (KMS key spec `ECC_NIST_P256`).
pub trait Signer: Send + Sync + std::fmt::Debug {
    /// Raw public key bytes: the uncompressed EC point, as stored in the
    /// SubjectPublicKeyInfo BIT STRING.
    fn public_key_raw(&self) -> &[u8];

    /// Sign `message`. The signer hashes it, so callers must not pre-hash.
    /// Returns a DER-encoded ECDSA signature, which is what KMS returns.
    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, SignError>>;
}

/// A P-256 key in a PKCS#8 PEM file. For development and tests only: the
/// key is in process memory and on disk.
#[derive(Debug)]
pub struct FileSigner {
    key: KeyPair,
}

impl FileSigner {
    /// Generate a fresh in-memory key.
    pub fn generate() -> Result<Self, CaError> {
        Ok(Self {
            key: KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?,
        })
    }

    pub fn from_pem(pem: &str) -> Result<Self, CaError> {
        let key = KeyPair::from_pem(pem)?;
        if key.algorithm() != &PKCS_ECDSA_P256_SHA256 {
            return Err(CaError::InvalidRequest("CA key must be ECDSA P-256".into()));
        }
        Ok(Self { key })
    }

    /// Load the key at `path`, creating it (mode 0600) if it doesn't exist.
    pub fn load_or_create(path: &Path) -> Result<Self, CaError> {
        match std::fs::read_to_string(path) {
            Ok(pem) => Self::from_pem(&pem),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Self::create_with(path, |from, to| std::fs::hard_link(from, to))
            }
            Err(e) => Err(CaError::Internal(format!(
                "reading {}: {e}",
                path.display()
            ))),
        }
    }

    /// Create the key at `path` with `link` (a hard link in production; a
    /// seam for tests).
    fn create_with(
        path: &Path,
        mut link: impl FnMut(&Path, &Path) -> std::io::Result<()>,
    ) -> Result<Self, CaError> {
        let signer = Self::generate()?;
        let io = |e: std::io::Error| CaError::Internal(format!("writing {}: {e}", path.display()));
        // Several replicas may share the key directory and start at
        // once. Write a complete private temp file, then link it into
        // place: linking fails if another process got there first, and
        // then its key (already complete) is the one everyone uses.
        let tmp = path.with_extension(format!(
            "tmp-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        write_private(&tmp, &signer.key.serialize_pem()).map_err(io)?;
        // Never fall back to anything that can replace an existing file: a
        // second replica's key would silently win and the first would sign
        // with a key that is no longer on disk.
        let linked = link(&tmp, path);
        let _ = std::fs::remove_file(&tmp);
        match linked {
            Ok(()) => {
                if let Some(parent) = path.parent() {
                    // Make the new directory entry durable.
                    let _ = std::fs::File::open(parent).and_then(|d| d.sync_all());
                }
                tracing::info!(path = %path.display(), "generated new CA key");
                Ok(signer)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let pem = std::fs::read_to_string(path)
                    .map_err(|e| CaError::Internal(format!("reading {}: {e}", path.display())))?;
                Self::from_pem(&pem)
            }
            Err(e) => Err(CaError::Internal(format!(
                "creating {}: {e}; a CA key directory shared by replicas must support hard links \
                 (or create the keys with one replica first)",
                path.display()
            ))),
        }
    }
}

impl Signer for FileSigner {
    fn public_key_raw(&self) -> &[u8] {
        self.key.der_bytes()
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, SignError>> {
        Box::pin(async move {
            self.key
                .sign(message)
                .map_err(|e| SignError::Rejected(e.to_string()))
        })
    }
}

/// Write `contents` to `path` so that only the owner can read it.
pub fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()
}

/// Adapts an async [`Signer`] to rcgen's synchronous [`SigningKey`].
///
/// rcgen calls `sign` synchronously, so this must run on a thread where
/// blocking is allowed, such as [`tokio::task::spawn_blocking`]. The
/// authority takes care of that.
pub(crate) struct BlockingSigner<'a> {
    pub(crate) inner: &'a dyn Signer,
    pub(crate) runtime: tokio::runtime::Handle,
}

impl PublicKeyData for BlockingSigner<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.inner.public_key_raw()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

impl SigningKey for BlockingSigner<'_> {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.runtime.block_on(self.inner.sign(msg)).map_err(|e| {
            tracing::error!(error = %e, "CA signing failed");
            rcgen::Error::RemoteKeyError
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn file_signer_persists_and_reloads() {
        let dir = limen_testkit::temp_dir().expect("tempdir");
        let path = dir.path().join("ca/user.key");
        let a = FileSigner::load_or_create(&path).expect("create");
        let b = FileSigner::load_or_create(&path).expect("reload");
        assert_eq!(a.public_key_raw(), b.public_key_raw());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let sig = a.sign(b"hello").await.expect("sign");
        assert_eq!(sig[0], 0x30, "ECDSA signature must be DER (SEQUENCE)");
    }

    /// Where hard links don't work, creation fails closed: it never falls
    /// back to something that could replace a key another replica already
    /// wrote (and maybe already uses).
    #[test]
    fn creation_never_overwrites_when_links_are_unsupported() {
        let dir = limen_testkit::temp_dir().expect("tempdir");
        let path = dir.path().join("ssh-user-ca.key");
        let theirs = FileSigner::generate().expect("key").key.serialize_pem();
        let mut first = true;
        let err = FileSigner::create_with(&path, |_, final_path| {
            // Another replica writes its key between our check and our link.
            if first {
                first = false;
                std::fs::write(final_path, &theirs)?;
            }
            Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
        })
        .expect_err("fails closed");
        assert!(err.to_string().contains("hard links"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            theirs,
            "the other replica's key is untouched"
        );
        assert_eq!(
            std::fs::read_dir(dir.path()).expect("ls").count(),
            1,
            "no temp file left"
        );
    }

    /// Replicas sharing a key directory start at the same moment: exactly one
    /// key must win, and nobody may read a half-written file.
    #[test]
    fn concurrent_creators_agree_on_one_key() {
        for _ in 0..20 {
            let dir = limen_testkit::temp_dir().expect("tempdir");
            let path = dir.path().join("ca/internal-ca.key");
            let barrier = std::sync::Barrier::new(8);
            let keys: Vec<Vec<u8>> = std::thread::scope(|s| {
                let handles: Vec<_> = (0..8)
                    .map(|_| {
                        s.spawn(|| {
                            barrier.wait();
                            FileSigner::load_or_create(&path)
                                .expect("load or create")
                                .public_key_raw()
                                .to_vec()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().expect("thread"))
                    .collect()
            });
            assert!(
                keys.windows(2).all(|w| w[0] == w[1]),
                "every creator got the same key"
            );
            let on_disk = FileSigner::load_or_create(&path).expect("reload");
            assert_eq!(on_disk.public_key_raw(), &keys[0][..]);
            let leftovers = std::fs::read_dir(path.parent().expect("parent"))
                .expect("ls")
                .count();
            assert_eq!(leftovers, 1, "no temporary files left behind");
        }
    }

    /// Where the 32-byte private scalar starts in a PKCS#8 P-256 key: the
    /// OCTET STRING after `ECPrivateKey`'s version (`02 01 01 04 20`). The
    /// rest of the key (OIDs, the public point) is also in the certificate,
    /// so it is public.
    fn scalar_at(pkcs8: &[u8]) -> usize {
        pkcs8
            .windows(5)
            .position(|w| w == [0x02, 0x01, 0x01, 0x04, 0x20])
            .expect("an ECPrivateKey")
            + 5
    }

    /// Pieces of the private scalar in `out`: 6-byte runs as `Debug` prints a
    /// byte slice or as hex, and 8-character runs of the PEM body's base64
    /// that encode only scalar bytes.
    fn leaks(out: &str, pkcs8: &[u8], pem: &str) -> Vec<String> {
        let at = scalar_at(pkcs8);
        let mut needles = Vec::new();
        for window in pkcs8[at..at + 32].windows(6) {
            let list = format!("{window:?}");
            needles.push(list[1..list.len() - 1].to_owned());
            let hex = window.iter().fold(String::new(), |mut s, b| {
                use std::fmt::Write as _;
                let _ = write!(s, "{b:02x}");
                s
            });
            needles.push(hex.to_uppercase());
            needles.push(hex);
        }
        // Each 4 base64 characters encode 3 bytes; keep the groups that fall
        // wholly inside the scalar.
        let body: Vec<char> = pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .flat_map(str::chars)
            .collect();
        let inner = &body[at.div_ceil(3) * 4..(at + 32) / 3 * 4];
        needles.extend(inner.windows(8).map(|w| w.iter().collect::<String>()));
        needles.into_iter().filter(|n| out.contains(n)).collect()
    }

    /// `FileSigner` and the `CertificateAuthority` that holds it both derive
    /// `Debug`, and the key is a CA's signing key: printing either (a stray
    /// `?ca` in a log line) must never show it.
    #[tokio::test]
    async fn debug_of_a_ca_never_shows_its_signing_key() {
        let pem = FileSigner::generate().expect("key").key.serialize_pem();
        let signer = FileSigner::from_pem(&pem).expect("signer");
        let der = signer.key.serialize_der();

        // The check itself finds a key that is printed, as bytes or as PEM.
        let scalar = &der[scalar_at(&der)..scalar_at(&der) + 32];
        assert!(leaks(&format!("{scalar:?}"), &der, &pem).len() > 1);
        assert!(leaks(&pem, &der, &pem).len() > 1);

        let out = format!("{signer:?} {signer:#?}");
        assert!(out.contains("FileSigner"), "{out}");
        let found = leaks(&out, &der, &pem);
        assert!(found.is_empty(), "CA key in FileSigner Debug: {found:?}");

        let ca = crate::CertificateAuthority::create_self_signed(
            crate::CaPurpose::Internal,
            std::sync::Arc::new(signer),
        )
        .await
        .expect("ca");
        let out = format!("{ca:?} {ca:#?}");
        assert!(out.contains("CertificateAuthority"), "{out}");
        let found = leaks(&out, &der, &pem);
        assert!(
            found.is_empty(),
            "CA key in CertificateAuthority Debug: {found:?}"
        );
    }

    /// A key file that is already there but can't be used is an error, and
    /// stays as it is: generating a new key in its place would silently
    /// replace a CA that issued certificates still in use.
    #[test]
    fn a_bad_key_on_disk_is_an_error_and_is_never_replaced() {
        let p384 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)
            .expect("p384")
            .serialize_pem();
        let ed25519 = KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .expect("ed25519")
            .serialize_pem();
        let cases: [(&str, Vec<u8>); 5] = [
            ("empty", Vec::new()),
            ("garbage", b"not a key".to_vec()),
            ("not-utf8", vec![0xff, 0xfe, 0x00]),
            ("p384", p384.into_bytes()),
            ("ed25519", ed25519.into_bytes()),
        ];
        for (name, contents) in cases {
            let dir = limen_testkit::temp_dir().expect("tempdir");
            let path = dir.path().join("ca.key");
            std::fs::write(&path, &contents).expect("write");
            let err = FileSigner::load_or_create(&path).expect_err(name);
            if matches!(name, "p384" | "ed25519") {
                assert!(err.to_string().contains("P-256"), "{name}: {err}");
            }
            assert_eq!(
                std::fs::read(&path).expect("read"),
                contents,
                "{name}: the key file is untouched"
            );
            assert_eq!(
                std::fs::read_dir(dir.path()).expect("ls").count(),
                1,
                "{name}: no new key or temp file written"
            );
        }
    }
}
