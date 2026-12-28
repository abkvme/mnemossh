/*!
 * Key types offered by the CLI: post-quantum `ssh-mldsa44-ed25519` (the default since 0.2.0),
 * classic `ssh-ed25519` (the only type before 0.2.0), or both from the same phrase.
 */

use console::{Term, style};
use std::path::{Path, PathBuf};

use crate::crypto::keys::{KeyPair, generate_keypair_from_mnemonic};
use crate::crypto::mnemonic::Mnemonic;
use crate::crypto::pq::{PQ_KEY_TYPE, PqKeyPair};
use crate::{Error, Result};

/// Default private key file name for classic Ed25519 keys.
pub const ED25519_FILE: &str = "id_ed25519";
/// Default private key file name for post-quantum keys (the name OpenSSH 10.6 looks for).
pub const PQ_FILE: &str = "id_mldsa44_ed25519";

/// Value of the `-t/--type` option.
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyTypeArg {
    /// Post-quantum hybrid ML-DSA-44 + Ed25519 (OpenSSH 10.6+), the default
    #[value(name = "mldsa44-ed25519")]
    MlDsa44Ed25519,
    /// Classic Ed25519, the key MnemoSSH 0.1.x made from the same phrase
    #[value(name = "ed25519")]
    Ed25519,
    /// Both keys from the same phrase
    #[value(name = "all")]
    All,
}

impl KeyTypeArg {
    /// The single key kinds this choice produces, post-quantum first.
    pub fn kinds(self) -> Vec<KeyKind> {
        match self {
            KeyTypeArg::MlDsa44Ed25519 => vec![KeyKind::Pq],
            KeyTypeArg::Ed25519 => vec![KeyKind::Ed25519],
            KeyTypeArg::All => vec![KeyKind::Pq, KeyKind::Ed25519],
        }
    }

    pub fn includes_pq(self) -> bool {
        self != KeyTypeArg::Ed25519
    }
}

/// One concrete key kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    Pq,
    Ed25519,
}

impl KeyKind {
    pub fn default_file(self) -> &'static str {
        match self {
            KeyKind::Pq => PQ_FILE,
            KeyKind::Ed25519 => ED25519_FILE,
        }
    }

    /// Recognise the kind from the first field of an OpenSSH public key line.
    pub fn from_openssh_type(key_type: &str) -> Result<Self> {
        match key_type {
            "ssh-ed25519" => Ok(KeyKind::Ed25519),
            t if t == PQ_KEY_TYPE => Ok(KeyKind::Pq),
            other => Err(Error::InvalidKeyFormat(format!(
                "unsupported key type {other}: MnemoSSH makes ssh-ed25519 and {PQ_KEY_TYPE} keys"
            ))),
        }
    }
}

/// A key pair of either kind.
pub enum AnyKey {
    Ed25519(Box<KeyPair>),
    Pq(PqKeyPair),
}

impl AnyKey {
    pub fn derive(
        kind: KeyKind,
        mnemonic: &Mnemonic,
        comment: Option<&str>,
        passphrase: Option<&str>,
    ) -> Result<Self> {
        Ok(match kind {
            KeyKind::Ed25519 => AnyKey::Ed25519(Box::new(generate_keypair_from_mnemonic(
                mnemonic, comment, passphrase,
            )?)),
            KeyKind::Pq => AnyKey::Pq(PqKeyPair::from_mnemonic(mnemonic, comment, passphrase)?),
        })
    }

    pub fn save_to_files(&self, path: &Path) -> Result<(PathBuf, PathBuf)> {
        match self {
            AnyKey::Ed25519(k) => k.save_to_files(path),
            AnyKey::Pq(k) => k.save_to_files(path),
        }
    }

    pub fn public_key_openssh(&self) -> &str {
        match self {
            AnyKey::Ed25519(k) => k.public_key_openssh(),
            AnyKey::Pq(k) => k.public_key_openssh(),
        }
    }

    pub fn sha256_fingerprint(&self) -> String {
        match self {
            AnyKey::Ed25519(k) => k.sha256_fingerprint(),
            AnyKey::Pq(k) => k.sha256_fingerprint(),
        }
    }

    /// MD5 is printed only for classic keys, as before 0.2.0.
    pub fn md5_fingerprint(&self) -> Option<String> {
        match self {
            AnyKey::Ed25519(k) => Some(k.md5_fingerprint()),
            AnyKey::Pq(_) => None,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            AnyKey::Ed25519(_) => "Ed25519",
            AnyKey::Pq(_) => "ML-DSA-44 + Ed25519, post-quantum",
        }
    }

    /// Print the key's fingerprints in the same layout the CLI always used.
    pub fn print_fingerprints(&self, term: &Term) -> Result<()> {
        term.write_line(&format!(
            "\n{} Key fingerprints ({}):",
            style("🔑").cyan().bold(),
            self.label()
        ))?;
        if let Some(md5) = self.md5_fingerprint() {
            term.write_line(&format!("  {}", style(md5).dim()))?;
        }
        term.write_line(&format!("  {}\n", style(self.sha256_fingerprint()).dim()))?;
        Ok(())
    }
}

/// `~/.ssh`, created if missing.
pub fn ssh_dir() -> Result<PathBuf> {
    let p = crate::default_ssh_key_path()?;
    Ok(p.parent().map(Path::to_path_buf).unwrap_or_default())
}

/// Default key path when the user names none: `~/.ssh/id_mldsa44_ed25519` if it exists,
/// otherwise `~/.ssh/id_ed25519` (used by `verify` and `info`).
pub fn default_existing_key_path() -> PathBuf {
    match ssh_dir() {
        Ok(dir) => {
            let pq = dir.join(PQ_FILE);
            if pq.with_extension("pub").exists() || pq.exists() {
                pq
            } else {
                dir.join(ED25519_FILE)
            }
        }
        Err(_) => PathBuf::from(ED25519_FILE),
    }
}

/// Where each key goes. With one kind `output` is the private key file; with `all` it is a
/// directory that receives `id_mldsa44_ed25519` and `id_ed25519`.
pub fn targets(key_type: KeyTypeArg, output: &Path) -> Vec<(KeyKind, PathBuf)> {
    match key_type {
        KeyTypeArg::All => key_type
            .kinds()
            .into_iter()
            .map(|k| (k, output.join(k.default_file())))
            .collect(),
        _ => vec![(key_type.kinds()[0], output.to_path_buf())],
    }
}

/// Warn when a post-quantum key comes from fewer than 24 words.
pub fn warn_short_phrase_for_pq(term: &Term, words: usize) -> Result<()> {
    if words < 24 {
        term.write_line(&format!(
            "\n{} {}",
            style("⚠").yellow().bold(),
            style(format!(
                "A {words}-word phrase carries {} bits of entropy. For post-quantum keys 24 words (256 bits) are recommended.",
                words / 3 * 32
            ))
            .yellow()
        ))?;
    }
    Ok(())
}
