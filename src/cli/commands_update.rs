use base64::Engine;
use console::{Term, style};
use dialoguer::Password;
use std::fs;
use std::path::PathBuf;

use super::commands::{choose_output, confirm_overwrite};
use super::keytype::{
    AnyKey, KeyKind, KeyTypeArg, default_existing_key_path, targets, warn_short_phrase_for_pq,
};
use crate::crypto::mnemonic::Mnemonic;
use crate::utils::ensure_dir_exists;
use crate::{Error, Result};

/// Restore a classic Ed25519 key from a mnemonic phrase.
///
/// Kept with its 0.1.x signature and behaviour for library users; the `mnemossh` binary calls
/// [`restore_command_with_type`], whose default is the post-quantum key.
pub fn restore_command(
    mnemonic_str: Option<&str>,
    output: Option<PathBuf>,
    comment: Option<&str>,
    passphrase: Option<&str>,
) -> Result<()> {
    restore_command_with_type(
        mnemonic_str,
        output,
        comment,
        passphrase,
        Some(KeyTypeArg::Ed25519),
    )
}

/// Restore SSH key pair(s) from a mnemonic phrase. `key_type: None` means the default
/// (post-quantum) and prints how to get back a key made by MnemoSSH 0.1.x.
pub fn restore_command_with_type(
    mnemonic_str: Option<&str>,
    output: Option<PathBuf>,
    comment: Option<&str>,
    passphrase: Option<&str>,
    key_type: Option<KeyTypeArg>,
) -> Result<()> {
    let term = Term::stdout();
    let defaulted = key_type.is_none();
    let key_type = key_type.unwrap_or(KeyTypeArg::MlDsa44Ed25519);

    // Get the output path from command line or interactively
    let output_path = match output {
        Some(path) => path,
        None => choose_output(&term, key_type, "restore")?,
    };
    let targets = targets(key_type, &output_path);

    confirm_overwrite(&term, &targets, "Key restoration was cancelled by the user")?;

    // If output directories don't exist, create them
    for (_, path) in &targets {
        if let Some(parent) = path.parent() {
            ensure_dir_exists(parent)?;
        }
    }

    // Get passphrase interactively if not provided
    let passphrase = match passphrase {
        // An explicitly empty passphrase means "no encryption". Without this the
        // command has no way to say so without a terminal to prompt on.
        Some("") => None,
        Some(pass) => Some(pass.to_string()),
        None => {
            // Ask if the user wants to encrypt the private key
            let encrypt_input = dialoguer::Confirm::new()
                .with_prompt("Do you want to encrypt the private key with a passphrase?")
                .default(false)
                .interact()?;

            if encrypt_input {
                let pass = Password::new()
                    .with_prompt("Enter passphrase (empty for no passphrase)")
                    .with_confirmation("Confirm passphrase", "Passphrases do not match")
                    .allow_empty_password(true)
                    .interact()?;

                if pass.is_empty() { None } else { Some(pass) }
            } else {
                None
            }
        }
    };

    // Get mnemonic phrase from command line or interactively
    let mnemonic_phrase = match mnemonic_str {
        Some(phrase) => phrase.to_string(),
        None => {
            term.write_line("\nPlease enter your mnemonic phrase to restore your SSH key:")?;
            term.write_line("(Enter all words separated by spaces)")?;

            dialoguer::Input::<String>::new()
                .with_prompt("Mnemonic phrase")
                .interact_text()?
        }
    };

    // Parse the mnemonic phrase
    let mnemonic = Mnemonic::from_phrase(&mnemonic_phrase)?;

    // Get comment interactively if not provided
    let comment = match comment {
        // Likewise, an explicitly empty comment means "no comment".
        Some("") => None,
        Some(c) => Some(c.to_string()),
        None => {
            term.write_line("\nEnter a comment for your SSH key (typically your email address):")?;
            term.write_line("This will be added to the end of your public key.")?;

            let input = dialoguer::Input::<String>::new()
                .with_prompt("Comment (email)")
                .allow_empty(true)
                .interact_text()?;

            if input.is_empty() { None } else { Some(input) }
        }
    };

    if key_type.includes_pq() {
        warn_short_phrase_for_pq(&term, mnemonic.phrase().split_whitespace().count())?;
    }

    // Derive and save every requested key pair
    for (kind, path) in &targets {
        let keypair = AnyKey::derive(*kind, &mnemonic, comment.as_deref(), passphrase.as_deref())?;
        let (private_path, public_path) = keypair.save_to_files(path)?;

        term.write_line(&format!(
            "\n{} Private key restored to: {}",
            style("✓").green().bold(),
            style(private_path.display()).cyan()
        ))?;

        term.write_line(&format!(
            "{} Public key restored to: {}",
            style("✓").green().bold(),
            style(public_path.display()).cyan()
        ))?;

        keypair.print_fingerprints(&term)?;
    }

    if defaulted {
        term.write_line(&format!(
            "{} {}\n",
            style("ℹ").blue().bold(),
            style(
                "Key made with MnemoSSH 0.1.x? Use `mnemossh restore -t ed25519` to get it back."
            )
            .bold()
        ))?;
    }

    Ok(())
}

/// Verify that a key matches a mnemonic phrase
pub fn verify_command(mnemonic_str: Option<&str>, key_path: Option<PathBuf>) -> Result<()> {
    let term = Term::stdout();
    let key_path = key_path.unwrap_or_else(default_existing_key_path);

    // Get mnemonic phrase from command line or interactively
    let mnemonic_phrase = match mnemonic_str {
        Some(phrase) => phrase.to_string(),
        None => {
            term.write_line("\nPlease enter your mnemonic phrase to verify against the SSH key:")?;
            term.write_line("(Enter all words separated by spaces)")?;

            dialoguer::Input::<String>::new()
                .with_prompt("Mnemonic phrase")
                .interact_text()?
        }
    };

    // Parse the mnemonic phrase
    let mnemonic = Mnemonic::from_phrase(&mnemonic_phrase)?;

    // Check if the key file exists
    if !key_path.exists() {
        return Err(Error::IoError(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("Key file not found: {}", key_path.display()),
        )));
    }

    // Read the public key from file
    let key_content = fs::read_to_string(key_path.with_extension("pub"))?;

    // Derive the same kind of key the file holds
    let kind = KeyKind::from_openssh_type(key_content.split_whitespace().next().unwrap_or(""))?;
    let expected_keypair = AnyKey::derive(kind, &mnemonic, None, None)?;

    // Extract just the key portion (without comment) for comparison
    fn extract_key_without_comment(openssh_key: &str) -> &str {
        // Format is: "ssh-ed25519 BASE64_DATA [comment]"
        // We want just the "ssh-ed25519 BASE64_DATA" part
        let parts: Vec<&str> = openssh_key.trim().splitn(3, ' ').collect();
        if parts.len() >= 2 {
            // Return the key type and base64 data without the comment
            &openssh_key[0..parts[0].len() + 1 + parts[1].len()]
        } else {
            // If there are fewer than 2 parts, just return the trimmed string
            openssh_key.trim()
        }
    }

    // Extract key parts without comments
    let existing_key_part = extract_key_without_comment(&key_content);
    let expected_key_part = extract_key_without_comment(expected_keypair.public_key_openssh());

    // Compare only the key portions, ignoring any comments
    if existing_key_part == expected_key_part {
        term.write_line(&format!(
            "\n{} The key at {} matches the provided mnemonic phrase.",
            style("✓").green().bold(),
            style(key_path.display()).cyan()
        ))?;

        expected_keypair.print_fingerprints(&term)?;
    } else {
        term.write_line(&format!(
            "\n{} The key at {} does NOT match the provided mnemonic phrase.",
            style("✗").red().bold(),
            style(key_path.display()).cyan()
        ))?;

        return Err(Error::VerificationFailed(
            "Key does not match mnemonic phrase".to_string(),
        ));
    }

    Ok(())
}

/// Display information about an existing SSH key
pub fn info_command(key_path: Option<PathBuf>) -> Result<()> {
    let term = Term::stdout();
    let key_path = key_path.unwrap_or_else(default_existing_key_path);

    // Check if the public key file exists
    let public_key_path = key_path.with_extension("pub");
    if !public_key_path.exists() {
        return Err(Error::IoError(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("Public key file not found: {}", public_key_path.display()),
        )));
    }

    // Read the public key
    let key_content = fs::read_to_string(&public_key_path)?;
    let key_content = key_content.trim();

    // Parse the key components
    let parts: Vec<&str> = key_content.split_whitespace().collect();
    if parts.is_empty() {
        return Err(Error::InvalidKeyFormat("Empty key file".to_string()));
    }

    let key_type = parts.first().unwrap_or(&"unknown");
    let comment = if parts.len() >= 3 {
        parts[2..].join(" ")
    } else {
        String::from("(no comment)")
    };

    // Calculate fingerprints
    // Parse the base64 key data
    if parts.len() < 2 {
        return Err(Error::InvalidKeyFormat(
            "Invalid key format: missing key data".to_string(),
        ));
    }

    let key_data = match base64::engine::general_purpose::STANDARD.decode(parts[1]) {
        Ok(data) => data,
        Err(_) => {
            return Err(Error::InvalidKeyFormat(
                "Failed to decode key data".to_string(),
            ));
        }
    };

    // Calculate fingerprints directly from the key data
    let md5_fp = {
        let result = md5::compute(&key_data);
        let hex_pairs: Vec<String> = result.iter().map(|byte| format!("{:02x}", byte)).collect();
        format!("MD5:{}", hex_pairs.join(":"))
    };

    let sha256_fp = {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(&key_data);
        let result = hasher.finalize();
        let b64 = base64::engine::general_purpose::STANDARD.encode(result);
        let b64_no_padding = b64.trim_end_matches('=');
        format!("SHA256:{}", b64_no_padding)
    };

    // Display key information
    term.write_line(&format!(
        "\n{} SSH Key Information",
        style("🔑").cyan().bold()
    ))?;

    term.write_line(&format!(
        "\n{} {}",
        style("Key type:").bold(),
        style(key_type).cyan()
    ))?;

    term.write_line(&format!(
        "{} {}",
        style("Comment:").bold(),
        style(&comment).dim()
    ))?;

    term.write_line(&format!(
        "{} {}",
        style("Public key:").bold(),
        style(public_key_path.display()).cyan()
    ))?;

    if key_path.exists() {
        term.write_line(&format!(
            "{} {}",
            style("Private key:").bold(),
            style(key_path.display()).cyan()
        ))?;
    } else {
        term.write_line(&format!(
            "{} {}",
            style("Private key:").bold(),
            style("(not found)").yellow()
        ))?;
    }

    term.write_line(&format!("\n{} Fingerprints:", style("🔐").cyan().bold()))?;
    term.write_line(&format!("  {}", style(md5_fp).dim()))?;
    term.write_line(&format!("  {}\n", style(sha256_fp).dim()))?;

    Ok(())
}
