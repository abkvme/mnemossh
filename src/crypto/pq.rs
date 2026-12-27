/*!
 * Post-quantum hybrid SSH keys: `ssh-mldsa44-ed25519` (EXPERIMENTAL)
 *
 * OpenSSH 10.6 and later accept a composite key made of an ML-DSA-44 key and an
 * Ed25519 key. Its private key is just two 32-byte seeds (`mldsa_seed || ed25519_seed`),
 * so MnemoSSH can derive it deterministically from the same BIP-39 phrase:
 *
 * ```text
 * okm = HKDF-SHA512(salt = "mnemossh", ikm = BIP-39 seed (64 bytes),
 *                   info = "mnemossh/v1/ssh-mldsa44-ed25519", length = 64)
 * mldsa_seed = okm[0..32], ed25519_seed = okm[32..64]
 * ```
 *
 * The classic `ssh-ed25519` key from the same phrase is unchanged; the Ed25519 half of
 * the hybrid key is a different key. The key type is still an IETF draft, so this
 * module is marked experimental until there is an RFC.
 */

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use hkdf::Hkdf;
use ml_dsa::{Keypair, MlDsa44, SigningKey as MlDsaSigningKey};
use sha2::{Digest, Sha256, Sha512};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use crate::crypto::keys::{format_openssh_private_key_raw, put_string};
use crate::crypto::mnemonic::Mnemonic;
use crate::{Error, Result};

/// OpenSSH key type name of the hybrid key.
pub const PQ_KEY_TYPE: &str = "ssh-mldsa44-ed25519";

/// HKDF salt of derivation v1.
const HKDF_SALT: &[u8] = b"mnemossh";

/// HKDF info of derivation v1. Changing it changes every user's key: never do that
/// after a release; add a new version instead.
const HKDF_INFO: &[u8] = b"mnemossh/v1/ssh-mldsa44-ed25519";

/// Length of the encoded ML-DSA-44 public key in bytes.
const MLDSA44_PUBLIC_LEN: usize = 1312;

/// Derive the 64-byte hybrid private key (`mldsa_seed || ed25519_seed`) from a BIP-39 seed.
pub fn derive_pq_seed(bip39_seed: &[u8]) -> Result<Zeroizing<[u8; 64]>> {
    if bip39_seed.len() != 64 {
        return Err(Error::KeyGenerationFailed(format!(
            "BIP-39 seed must be 64 bytes, got {}",
            bip39_seed.len()
        )));
    }
    let hk = Hkdf::<Sha512>::new(Some(HKDF_SALT), bip39_seed);
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(HKDF_INFO, okm.as_mut())
        .map_err(|e| Error::KeyGenerationFailed(format!("HKDF failed: {e}")))?;
    Ok(okm)
}

/// An `ssh-mldsa44-ed25519` key pair. Only the 64-byte seed is secret; it is wiped on drop.
pub struct PqKeyPair {
    seed: Zeroizing<[u8; 64]>,
    public_key: Vec<u8>,
    private_key_openssh: Zeroizing<String>,
    public_key_openssh: String,
}

impl PqKeyPair {
    /// Build the key pair from the 64-byte hybrid seed (`mldsa_seed || ed25519_seed`).
    pub fn from_pq_seed(
        seed: Zeroizing<[u8; 64]>,
        comment: Option<&str>,
        passphrase: Option<&str>,
    ) -> Result<Self> {
        let mut ml_seed = Zeroizing::new([0u8; 32]);
        ml_seed.copy_from_slice(&seed[..32]);
        let ml = MlDsaSigningKey::<MlDsa44>::from_seed(&(*ml_seed).into());
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        ed_seed.copy_from_slice(&seed[32..]);
        let ed = ed25519_dalek::SigningKey::from_bytes(&ed_seed);

        let mut public_key = ml.verifying_key().encode().to_vec();
        debug_assert_eq!(public_key.len(), MLDSA44_PUBLIC_LEN);
        public_key.extend_from_slice(ed.verifying_key().as_bytes());

        let mut blob = Vec::new();
        put_string(&mut blob, PQ_KEY_TYPE.as_bytes());
        put_string(&mut blob, &public_key);
        let mut public_key_openssh = format!("{} {}", PQ_KEY_TYPE, BASE64.encode(&blob));
        if let Some(c) = comment {
            public_key_openssh.push(' ');
            public_key_openssh.push_str(c);
        }

        let private_key_openssh = Zeroizing::new(format_openssh_private_key_raw(
            PQ_KEY_TYPE,
            &public_key,
            seed.as_ref(),
            comment,
            passphrase,
        )?);

        Ok(Self {
            seed,
            public_key,
            private_key_openssh,
            public_key_openssh,
        })
    }

    /// Derive the key pair from a BIP-39 seed (as returned by [`Mnemonic::to_seed`]).
    pub fn from_bip39_seed(
        bip39_seed: &[u8],
        comment: Option<&str>,
        passphrase: Option<&str>,
    ) -> Result<Self> {
        Self::from_pq_seed(derive_pq_seed(bip39_seed)?, comment, passphrase)
    }

    /// Derive the key pair from a mnemonic phrase.
    pub fn from_mnemonic(
        mnemonic: &Mnemonic,
        comment: Option<&str>,
        passphrase: Option<&str>,
    ) -> Result<Self> {
        let seed = Zeroizing::new(mnemonic.to_seed());
        Self::from_bip39_seed(&seed, comment, passphrase)
    }

    /// Raw composite public key: ML-DSA-44 public key (1312 bytes) followed by Ed25519 (32 bytes).
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }

    /// The 64-byte private key OpenSSH stores (`mldsa_seed || ed25519_seed`).
    pub fn private_seed(&self) -> &[u8; 64] {
        &self.seed
    }

    /// OpenSSH formatted private key (`openssh-key-v1`, encrypted if a passphrase was given).
    pub fn private_key_openssh(&self) -> &str {
        &self.private_key_openssh
    }

    /// OpenSSH formatted public key line.
    pub fn public_key_openssh(&self) -> &str {
        &self.public_key_openssh
    }

    /// SHA256 fingerprint in OpenSSH format (`SHA256:<base64 without padding>`).
    pub fn sha256_fingerprint(&self) -> String {
        let mut blob = Vec::new();
        put_string(&mut blob, PQ_KEY_TYPE.as_bytes());
        put_string(&mut blob, &self.public_key);
        let b64 = BASE64.encode(Sha256::digest(&blob));
        format!("SHA256:{}", b64.trim_end_matches('='))
    }

    /// Save the private key (mode 0600) and `<path>.pub`.
    pub fn save_to_files(&self, path: impl AsRef<Path>) -> Result<(PathBuf, PathBuf)> {
        let path = path.as_ref();
        let private_key_path = path.to_path_buf();
        let public_key_path = path.with_extension("pub");
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            fs::create_dir_all(parent)?;
        }
        crate::utils::write_secret_file(&private_key_path, self.private_key_openssh.as_bytes())?;
        fs::write(&public_key_path, format!("{}\n", self.public_key_openssh))?;
        Ok((private_key_path, public_key_path))
    }
}

impl fmt::Debug for PqKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PqKeyPair {{ type: {PQ_KEY_TYPE}, private_key: [REDACTED], fingerprint: {} }}",
            self.sha256_fingerprint()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tempfile::tempdir;

    /// The standard BIP-39 test phrase ("abandon" x 23 + "art").
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
        abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
        abandon abandon abandon abandon abandon art";

    fn keypair(passphrase: Option<&str>) -> PqKeyPair {
        let m = Mnemonic::from_phrase(PHRASE).unwrap();
        PqKeyPair::from_mnemonic(&m, Some("pq@test"), passphrase).unwrap()
    }

    /// True when the local ssh-keygen knows the hybrid type (OpenSSH 10.6+).
    fn ssh_keygen_supports_pq() -> bool {
        Command::new("ssh")
            .args(["-Q", "key"])
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .any(|l| l == PQ_KEY_TYPE)
            })
            .unwrap_or(false)
    }

    #[test]
    fn derivation_is_deterministic_and_sized() {
        let a = keypair(None);
        let b = keypair(None);
        assert_eq!(a.public_key_bytes(), b.public_key_bytes());
        assert_eq!(a.public_key_bytes().len(), MLDSA44_PUBLIC_LEN + 32);
        assert_eq!(a.private_seed(), b.private_seed());
    }

    // Cross-checked with an independent Python HKDF (hashlib/hmac) on 2026-12-28.
    const KAT_SEED_PREFIX: &str = "1f8acee38fccb2cd";
    // Cross-checked with OpenSSH 10.6p1 `ssh-keygen -l` (see interop test).
    const KAT_FINGERPRINT: &str = "SHA256:FfV1KB6MMKrWTYbC2w3NW92D5k5BuJfWSpi9EyprFIs";

    #[test]
    fn known_answer_for_the_bip39_test_vector() {
        // Pinned derivation v1 output: a change here breaks every user's key.
        let k = keypair(None);
        assert_eq!(hex::encode(&k.private_seed()[..8]), KAT_SEED_PREFIX);
        assert_eq!(k.sha256_fingerprint(), KAT_FINGERPRINT);
    }

    #[test]
    fn hybrid_ed25519_half_differs_from_the_classic_key() {
        let m = Mnemonic::from_phrase(PHRASE).unwrap();
        let classic = crate::generate_keypair_from_mnemonic(&m, None, None).unwrap();
        let pq = keypair(None);
        assert_ne!(
            &pq.public_key_bytes()[MLDSA44_PUBLIC_LEN..],
            classic.verifying_key().as_bytes()
        );
    }

    #[test]
    fn rejects_a_wrong_seed_length() {
        assert!(derive_pq_seed(&[0u8; 32]).is_err());
    }

    #[test]
    fn passphrase_does_not_change_the_key() {
        assert_eq!(
            keypair(None).public_key_bytes(),
            keypair(Some("secret")).public_key_bytes()
        );
        assert!(
            keypair(Some("secret"))
                .private_key_openssh()
                .contains("OPENSSH PRIVATE KEY")
        );
    }

    #[test]
    fn debug_redacts_the_private_key() {
        let k = keypair(None);
        let d = format!("{k:?}");
        assert!(d.contains("REDACTED") && !d.contains(&k.private_key_openssh()[40..80]));
    }

    /// ssh-keygen -y must rebuild exactly our public key from our private key file,
    /// plain and encrypted, and report our fingerprint.
    #[test]
    fn interop_with_local_openssh() {
        if !ssh_keygen_supports_pq() {
            eprintln!("skipped: ssh-keygen without {PQ_KEY_TYPE} (needs OpenSSH 10.6+)");
            return;
        }
        let dir = tempdir().unwrap();
        for pass in [None, Some("pw-123")] {
            let k = keypair(pass);
            let path = dir.path().join(format!("id_pq_{}", pass.is_some()));
            k.save_to_files(&path).unwrap();
            let out = Command::new("ssh-keygen")
                .args(["-y", "-P", pass.unwrap_or(""), "-f"])
                .arg(&path)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "ssh-keygen -y: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let got = String::from_utf8_lossy(&out.stdout);
            let want: Vec<&str> = k.public_key_openssh().split(' ').take(2).collect();
            let got: Vec<&str> = got.split(' ').take(2).collect();
            assert_eq!(got, want);

            let fp = Command::new("ssh-keygen")
                .args(["-l", "-E", "sha256", "-f"])
                .arg(path.with_extension("pub"))
                .output()
                .unwrap();
            assert!(String::from_utf8_lossy(&fp.stdout).contains(&k.sha256_fingerprint()));
        }
    }

    /// A signature made by ssh-keygen with our key verifies with our public key.
    #[test]
    fn openssh_signs_with_our_key() {
        if !ssh_keygen_supports_pq() {
            return;
        }
        let dir = tempdir().unwrap();
        let k = keypair(None);
        let path = dir.path().join("id_pq");
        k.save_to_files(&path).unwrap();
        let msg = dir.path().join("msg.txt");
        fs::write(&msg, b"hello mnemossh").unwrap();
        let sign = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-n", "file", "-f"])
            .arg(&path)
            .arg(&msg)
            .output()
            .unwrap();
        assert!(
            sign.status.success(),
            "{}",
            String::from_utf8_lossy(&sign.stderr)
        );
        let signers = dir.path().join("allowed");
        fs::write(
            &signers,
            format!("test@mnemossh {}\n", k.public_key_openssh()),
        )
        .unwrap();
        let verify = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "ssh-keygen -Y verify -f {} -I test@mnemossh -n file -s {}.sig < {}",
                signers.display(),
                msg.display(),
                msg.display()
            ))
            .output()
            .unwrap();
        assert!(
            verify.status.success(),
            "{}",
            String::from_utf8_lossy(&verify.stderr)
        );
    }
}
