/*!
 * Command implementations for the mnemossh CLI
 */

use console::{Term, style};
use dialoguer::Password;
use std::path::PathBuf;
use time::OffsetDateTime;

use super::keytype::{AnyKey, KeyKind, KeyTypeArg, ssh_dir, targets, warn_short_phrase_for_pq};
use crate::crypto::mnemonic::{Mnemonic, MnemonicLength};
use crate::utils::ensure_dir_exists;
use crate::{Error, Result};

/// Generate a new mnemonic phrase and a classic Ed25519 key pair.
///
/// Kept with its 0.1.x signature and behaviour for library users; the `mnemossh` binary calls
/// [`generate_command_with_type`], whose default is the post-quantum key.
pub fn generate_command(
    output: Option<PathBuf>,
    comment: Option<&str>,
    passphrase: Option<&str>,
    mnemonic_length: Option<MnemonicLength>,
    mnemonic_file: Option<PathBuf>,
) -> Result<()> {
    generate_command_with_type(
        output,
        comment,
        passphrase,
        mnemonic_length,
        mnemonic_file,
        KeyTypeArg::Ed25519,
    )
}

/// Ask where to save: a file for one key type, a directory for `all`.
pub(crate) fn choose_output(term: &Term, key_type: KeyTypeArg, verb: &str) -> Result<PathBuf> {
    let current_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let ssh = ssh_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (default_path, current_path, what) = match key_type {
        KeyTypeArg::All => (ssh, current_dir, "directory for the SSH keys"),
        _ => {
            let name = key_type.kinds()[0].default_file();
            (
                ssh.join(name),
                current_dir.join(name),
                "path for the SSH key",
            )
        }
    };

    term.write_line(&format!(
        "\nNo output path specified. Please select where to {verb} the SSH key:"
    ))?;
    term.write_line(&format!(
        "  [0] Default SSH location: {}",
        style(&default_path.display()).cyan()
    ))?;
    term.write_line(&format!(
        "  [1] Current directory: {}",
        style(&current_path.display()).cyan()
    ))?;
    term.write_line("  [2] Custom location")?;

    let selection = dialoguer::Select::new()
        .with_prompt("Select path option")
        .default(0)
        .items([
            "Default SSH location",
            "Current directory",
            "Custom location",
        ])
        .interact()?;

    Ok(match selection {
        0 => default_path,
        1 => current_path,
        2 => {
            let input = dialoguer::Input::<String>::new()
                .with_prompt(format!("Enter custom {what}"))
                .interact_text()?;
            PathBuf::from(input)
        }
        _ => unreachable!(),
    })
}

/// Stop unless the user agrees to overwrite key files that already exist.
pub(crate) fn confirm_overwrite(
    term: &Term,
    targets: &[(KeyKind, PathBuf)],
    cancelled: &str,
) -> Result<()> {
    for (_, path) in targets {
        let private_exists = path.exists();
        let public_exists = path.with_extension("pub").exists();
        if !(private_exists || public_exists) {
            continue;
        }
        let files_str = match (private_exists, public_exists) {
            (true, true) => "Private and public key files",
            (true, false) => "Private key file",
            (false, true) => "Public key file",
            _ => unreachable!(),
        };

        term.write_line(&format!(
            "\n{} {} already exist at {}.",
            style("Warning:").yellow().bold(),
            files_str,
            style(path.display()).cyan()
        ))?;

        let confirm = dialoguer::Confirm::new()
            .with_prompt("Do you want to overwrite the existing files?")
            .default(false)
            .interact()?;

        if !confirm {
            return Err(Error::UserCancelled(cancelled.to_string()));
        }
    }
    Ok(())
}

/// Generate a new mnemonic phrase and SSH key pair(s) of the given type.
pub fn generate_command_with_type(
    output: Option<PathBuf>,
    comment: Option<&str>,
    passphrase: Option<&str>,
    mnemonic_length: Option<MnemonicLength>,
    mnemonic_file: Option<PathBuf>,
    key_type: KeyTypeArg,
) -> Result<()> {
    let term = Term::stdout();

    // Get the output path from command line or interactively
    let output_path = match output {
        Some(path) => path,
        None => choose_output(&term, key_type, "save")?,
    };
    let targets = targets(key_type, &output_path);

    confirm_overwrite(&term, &targets, "Key generation was cancelled by the user")?;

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
            term.write_line("Generating a new SSH key pair from a BIP-39 mnemonic phrase.")?;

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

    // Get mnemonic length interactively if not provided via command line
    let mnemonic_length = match mnemonic_length {
        Some(length) => length,
        None => {
            term.write_line("\nPlease select the mnemonic phrase length:")?;
            if key_type.includes_pq() {
                term.write_line(
                    "  [0] 24 words (highest security, 256 bits of entropy, recommended for post-quantum keys)",
                )?;
            } else {
                term.write_line("  [0] 24 words (highest security, 256 bits of entropy)")?;
            }
            term.write_line("  [1] 18 words (high security, 192 bits of entropy)")?;
            term.write_line("  [2] 12 words (standard security, 128 bits of entropy)")?;

            let selection = dialoguer::Select::new()
                .with_prompt("Select mnemonic length")
                .default(0) // Default to 24 words
                .items(["24 words", "18 words", "12 words"])
                .interact()?;

            match selection {
                0 => MnemonicLength::Words24,
                1 => MnemonicLength::Words18,
                2 => MnemonicLength::Words12,
                _ => unreachable!(),
            }
        }
    };

    if key_type.includes_pq() {
        warn_short_phrase_for_pq(&term, mnemonic_length.word_count())?;
    }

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

    // Generate the mnemonic, then every requested key pair from it
    let mnemonic = Mnemonic::new(mnemonic_length)?;

    for (kind, path) in &targets {
        let keypair = AnyKey::derive(*kind, &mnemonic, comment.as_deref(), passphrase.as_deref())?;
        let (private_path, public_path) = keypair.save_to_files(path)?;

        term.write_line(&format!(
            "\n{} Private key saved to: {}",
            style("✓").green().bold(),
            style(private_path.display()).cyan()
        ))?;

        term.write_line(&format!(
            "{} Public key saved to: {}",
            style("✓").green().bold(),
            style(public_path.display()).cyan()
        ))?;

        keypair.print_fingerprints(&term)?;
    }

    // Save or display the mnemonic phrase
    if let Some(mnemonic_path) = mnemonic_file {
        if let Some(parent) = mnemonic_path.parent() {
            ensure_dir_exists(parent)?;
        }

        mnemonic.save_to_file(&mnemonic_path)?;

        term.write_line(&format!(
            "{} Mnemonic phrase saved to: {}",
            style("✓").green().bold(),
            style(mnemonic_path.display()).cyan()
        ))?;

        // Warning about securing the mnemonic phrase
        term.write_line(&format!(
            "\n{} {}\n",
            style("⚠").yellow().bold(),
            style("IMPORTANT: Keep your mnemonic phrase in a safe place. Anyone with access to it can generate your SSH key.").yellow()
        ))?;
    } else {
        term.write_line(&format!(
            "{} Your mnemonic phrase ({} words):",
            style("✓").green().bold(),
            mnemonic_length.word_count()
        ))?;

        term.write_line(&format!(
            "\n    {}\n",
            style(mnemonic.phrase()).yellow().bold()
        ))?;

        term.write_line(&format!(
            "{} {}\n",
            style("⚠").yellow().bold(),
            style("IMPORTANT: Write down your mnemonic phrase and keep it in a safe place. It will not be shown again.").yellow()
        ))?;
    }

    Ok(())
}

/// Display version information
pub fn version_command() -> Result<()> {
    let term = Term::stdout();

    term.write_line(&format!(
        "{} version {}",
        style("mnemossh").cyan().bold(),
        style(env!("CARGO_PKG_VERSION")).yellow().bold()
    ))?;

    term.write_line(&format!(
        "Copyright (c) {} {}",
        env!("CARGO_PKG_AUTHORS"),
        OffsetDateTime::now_utc().year()
    ))?;

    Ok(())
}
