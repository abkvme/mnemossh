/*!
 * Key types since 0.2.0: post-quantum `ssh-mldsa44-ed25519` is the default of the binary,
 * classic Ed25519 stays bit-identical to MnemoSSH 0.1.x.
 *
 * The Ed25519 golden values below were produced by the released v0.1.14 binary
 * (GitHub release asset mnemossh-linux-amd64), not by this code, so any change to the
 * classic derivation fails here.
 */

use std::fs;

use mnemossh::cli::{
    ED25519_FILE, KeyTypeArg, PQ_FILE, generate_command_with_type, restore_command,
    restore_command_with_type, verify_command,
};
use mnemossh::crypto::mnemonic::MnemonicLength;
use tempfile::tempdir;

const GOLDEN_ED25519: [(&str, &str); 3] = [
    (
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMbyrFWYlwx5YzcU0+tcNNe/w+ktpYxzVLN5ltmkrzqy",
    ),
    (
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter always",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGdqFJUYgztM8YIago1UUZUntko2yTu2JMDs3vsW6feF",
    ),
    (
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOocfUGm1wKTGU9FIGq03KJX2cJS/ixTd5/e8qK9Bc1H",
    ),
];

const PQ_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon art";

fn key_part(line: &str) -> String {
    line.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn classic_keys_match_mnemossh_0_1_14_for_every_phrase_length() {
    for (phrase, expected) in GOLDEN_ED25519 {
        for key_type in [Some(KeyTypeArg::Ed25519), None] {
            let dir = tempdir().unwrap();
            let path = dir.path().join("k");
            match key_type {
                Some(t) => restore_command_with_type(
                    Some(phrase),
                    Some(path.clone()),
                    Some(""),
                    Some(""),
                    Some(t),
                ),
                // The library's 0.1.x entry point keeps making Ed25519 keys.
                None => restore_command(Some(phrase), Some(path.clone()), Some(""), Some("")),
            }
            .unwrap();
            let got = fs::read_to_string(path.with_extension("pub")).unwrap();
            assert_eq!(
                key_part(&got),
                expected,
                "phrase of {} words",
                phrase.split(' ').count()
            );
        }
    }
}

#[test]
fn default_restore_gives_the_post_quantum_key() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("k");
    restore_command_with_type(
        Some(PQ_PHRASE),
        Some(path.clone()),
        Some(""),
        Some(""),
        None,
    )
    .unwrap();
    let got = fs::read_to_string(path.with_extension("pub")).unwrap();
    assert!(got.starts_with("ssh-mldsa44-ed25519 "), "got {got}");
}

#[test]
fn restore_all_writes_both_keys_into_a_directory() {
    let dir = tempdir().unwrap();
    let out = dir.path().join("keys");
    restore_command_with_type(
        Some(GOLDEN_ED25519[2].0),
        Some(out.clone()),
        Some(""),
        Some(""),
        Some(KeyTypeArg::All),
    )
    .unwrap();
    let ed = fs::read_to_string(out.join(format!("{ED25519_FILE}.pub"))).unwrap();
    let pq = fs::read_to_string(out.join(format!("{PQ_FILE}.pub"))).unwrap();
    assert_eq!(key_part(&ed), GOLDEN_ED25519[2].1);
    assert!(pq.starts_with("ssh-mldsa44-ed25519 "));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in [ED25519_FILE, PQ_FILE] {
            let mode = fs::metadata(out.join(f)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{f}");
        }
    }
}

#[test]
fn generate_post_quantum_key_then_verify_it() {
    for length in [MnemonicLength::Words24, MnemonicLength::Words12] {
        let dir = tempdir().unwrap();
        let path = dir.path().join(PQ_FILE);
        let phrase_file = dir.path().join("phrase.txt");
        generate_command_with_type(
            Some(path.clone()),
            Some("pq@test"),
            Some(""),
            Some(length),
            Some(phrase_file.clone()),
            KeyTypeArg::MlDsa44Ed25519,
        )
        .unwrap();
        let pubkey = fs::read_to_string(path.with_extension("pub")).unwrap();
        assert!(pubkey.starts_with("ssh-mldsa44-ed25519 "));
        let phrase = fs::read_to_string(&phrase_file).unwrap();
        assert_eq!(phrase.split_whitespace().count(), length.word_count());
        // verify reads the key type from the file
        verify_command(Some(phrase.trim()), Some(path.clone())).unwrap();
        assert!(verify_command(Some(GOLDEN_ED25519[0].0), Some(path)).is_err());
    }
}

#[test]
fn verify_still_accepts_classic_keys() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("k");
    restore_command(
        Some(GOLDEN_ED25519[0].0),
        Some(path.clone()),
        Some(""),
        Some(""),
    )
    .unwrap();
    verify_command(Some(GOLDEN_ED25519[0].0), Some(path.clone())).unwrap();
    assert!(verify_command(Some(PQ_PHRASE), Some(path)).is_err());
}
