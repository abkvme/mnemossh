/*!
 * Command-line interface for the mnemossh utility
 */

//! Command-line interface for MnemoSSH.
//!
//! This module provides the command-line interface for generating, restoring, and verifying
//! SSH keys using mnemonic phrases. It defines the command structure and argument parsing
//! using the clap library.

use clap::{Parser, Subcommand};
use std::path::PathBuf;

use crate::Result;
use crate::crypto::mnemonic::MnemonicLength;

mod commands;
mod commands_update;
mod keytype;

pub use commands::generate_command;
pub use commands::generate_command_with_type;
pub use commands::version_command;
pub use commands_update::info_command;
pub use commands_update::restore_command;
pub use commands_update::restore_command_with_type;
pub use commands_update::verify_command;
pub use keytype::{ED25519_FILE, KeyTypeArg, PQ_FILE};

/// CLI command structure
#[derive(Parser, Debug)]
#[clap(
    name = "mnemossh",
    about = "Generate and manage post-quantum and Ed25519 SSH keys using BIP-39 mnemonic phrases",
    long_about = "A utility for generating and managing SSH keys using BIP-39 mnemonic phrases: post-quantum ssh-mldsa44-ed25519 keys (the default, OpenSSH 10.6+) and classic Ed25519 keys. This allows you to backup and restore your SSH keys using a human-readable phrase, avoiding the need to securely store the private key file itself.",
    author = "Ales Bykau <abkvme>",
    after_help = "For more information, visit: https://github.com/abkvme/mnemossh"
)]
pub struct Cli {
    #[clap(subcommand)]
    pub command: Commands,
}

/// Available CLI commands
#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Generate a new mnemonic phrase and SSH key pair
    #[clap(
        name = "generate",
        alias = "gen",
        about = "Generate a new mnemonic phrase and SSH key pair",
        long_about = "Generate a new cryptographically secure mnemonic phrase and use it to derive an SSH key pair (post-quantum ssh-mldsa44-ed25519 by default, Ed25519 with -t ed25519). The mnemonic phrase can be used to recover the SSH key if lost."
    )]
    Generate {
        /// Output file for the private key (public key will be saved as <file>.pub)
        #[clap(short, long, value_name = "FILE")]
        output: Option<PathBuf>,

        /// Comment to add to the public key (typically an email address)
        #[clap(short, long, value_name = "COMMENT")]
        comment: Option<String>,

        /// Passphrase for encrypting the private key
        #[clap(short, long, value_name = "PASSPHRASE")]
        passphrase: Option<String>,

        /// Length of the mnemonic phrase (12, 18, or 24 words)
        #[clap(
            short,
            long,
            value_name = "LENGTH",
            help = "Length of the mnemonic phrase (12, 18, or 24 words)",
            long_help = "Specify the length of the generated mnemonic phrase in words. Longer phrases provide more security. Options are 12, 18, or 24 words. If not specified, you'll be prompted to choose interactively."
        )]
        length: Option<String>,

        /// Save the mnemonic phrase to a file instead of displaying it
        #[clap(
            short,
            long,
            value_name = "FILE",
            help = "Save the mnemonic phrase to a file instead of displaying it",
            long_help = "Save the generated mnemonic phrase to a file rather than printing it to the console. This is useful for storing the phrase securely, but take care to protect this file as anyone with access to it can recreate your SSH key."
        )]
        mnemonic_file: Option<PathBuf>,

        /// Key type to create
        #[clap(
            short = 't',
            long = "type",
            value_enum,
            value_name = "TYPE",
            help = "Key type: mldsa44-ed25519 (post-quantum, default), ed25519 (classic), or all",
            long_help = "Key type to create. mldsa44-ed25519 (the default) is the post-quantum hybrid of ML-DSA-44 and Ed25519 that OpenSSH 10.6 and newer accept (experimental in MnemoSSH until it has an RFC). ed25519 is the classic key, the one MnemoSSH 0.1.x made from the same phrase. all makes both; then --output names a directory that receives id_mldsa44_ed25519 and id_ed25519."
        )]
        key_type: Option<KeyTypeArg>,
    },

    /// Restore an SSH key from a mnemonic phrase
    #[clap(
        name = "restore",
        alias = "res",
        about = "Restore an SSH key from a mnemonic phrase",
        long_about = "Recreate an SSH key pair from a previously generated BIP-39 mnemonic phrase (post-quantum by default; keys made by MnemoSSH 0.1.x need -t ed25519). This allows you to recover your SSH key if you have the mnemonic phrase but lost the key file."
    )]
    Restore {
        /// The BIP-39 mnemonic phrase to restore from
        #[clap(
            value_name = "MNEMONIC",
            help = "The BIP-39 mnemonic phrase to restore from",
            long_help = "Provide the full BIP-39 mnemonic phrase (12, 18, or 24 words) that was previously generated. This is used to deterministically recreate the exact same SSH key pair. If not provided, you'll be prompted to enter it interactively.",
            required = false
        )]
        mnemonic: Option<String>,

        /// Output file for the private key (public key will be saved as <file>.pub)
        #[clap(short, long, value_name = "FILE")]
        output: Option<PathBuf>,

        /// Comment to add to the public key (typically an email address)
        #[clap(short, long, value_name = "COMMENT")]
        comment: Option<String>,

        /// Passphrase for encrypting the private key
        #[clap(short, long, value_name = "PASSPHRASE")]
        passphrase: Option<String>,

        /// Key type to restore
        #[clap(
            short = 't',
            long = "type",
            value_enum,
            value_name = "TYPE",
            help = "Key type (keys from MnemoSSH 0.1.x: ed25519): mldsa44-ed25519 (post-quantum, default), ed25519 (classic), or all",
            long_help = "Key type to restore. mldsa44-ed25519 (the default) is the post-quantum hybrid of ML-DSA-44 and Ed25519 that OpenSSH 10.6 and newer accept (experimental in MnemoSSH until it has an RFC). ed25519 is the classic key, the one MnemoSSH 0.1.x made from the same phrase. all makes both; then --output names a directory that receives id_mldsa44_ed25519 and id_ed25519."
        )]
        key_type: Option<KeyTypeArg>,
    },

    /// Verify that a key matches a mnemonic phrase
    #[clap(
        name = "verify",
        alias = "ver",
        about = "Verify that a key matches a mnemonic phrase",
        long_about = "Check that an existing SSH key was generated from the provided mnemonic phrase. This is useful to confirm that your backup mnemonic phrase will correctly restore your SSH key."
    )]
    Verify {
        /// The BIP-39 mnemonic phrase to verify
        #[clap(
            value_name = "MNEMONIC",
            help = "The BIP-39 mnemonic phrase to verify",
            long_help = "Provide the full BIP-39 mnemonic phrase (12, 18, or 24 words) that you want to verify. The utility will generate a key from this phrase and compare it to the specified key file. If not provided, you'll be prompted to enter it interactively.",
            required = false
        )]
        mnemonic: Option<String>,

        /// The SSH key file to verify against
        #[clap(
            short,
            long,
            value_name = "FILE",
            help = "The SSH key file to verify against (defaults to ~/.ssh/id_mldsa44_ed25519, else ~/.ssh/id_ed25519)",
            long_help = "Specify the path to the SSH key file to verify against the mnemonic phrase. The key type is read from the file. If not specified, defaults to ~/.ssh/id_mldsa44_ed25519 if it exists, else ~/.ssh/id_ed25519."
        )]
        key: Option<PathBuf>,
    },

    /// Display information about an existing SSH key
    #[clap(
        name = "info",
        alias = "i",
        about = "Display information about an existing SSH key",
        long_about = "Show detailed information about an existing SSH key, including key type, comment, fingerprints (MD5 and SHA256), and file paths."
    )]
    Info {
        /// The SSH key file to display information about (defaults to ~/.ssh/id_ed25519)
        #[clap(
            short,
            long,
            value_name = "FILE",
            help = "The SSH key file to display information about",
            long_help = "Specify the path to the SSH key file. If not specified, defaults to ~/.ssh/id_mldsa44_ed25519 if it exists, else ~/.ssh/id_ed25519."
        )]
        key: Option<PathBuf>,
    },

    /// Display version information
    #[clap(
        name = "version",
        alias = "v",
        about = "Display version information",
        long_about = "Show detailed version information about the MnemoSSH utility, including version number and copyright."
    )]
    Version,
}

/// Parse CLI arguments and run the appropriate command
pub fn run() -> Result<()> {
    let cli = Cli::parse();

    match &cli.command {
        Commands::Generate {
            output,
            comment,
            passphrase,
            length,
            mnemonic_file,
            key_type,
        } => {
            // Convert length string to MnemonicLength if provided
            let mnemonic_length = if let Some(length_str) = length {
                Some(MnemonicLength::from_word_count(length_str)?)
            } else {
                None
            };

            commands::generate_command_with_type(
                output.clone(),
                comment.as_deref(),
                passphrase.as_deref(),
                mnemonic_length,
                mnemonic_file.clone(),
                key_type.unwrap_or(KeyTypeArg::MlDsa44Ed25519),
            )
        }

        Commands::Restore {
            mnemonic,
            output,
            comment,
            passphrase,
            key_type,
        } => commands_update::restore_command_with_type(
            mnemonic.as_deref(),
            output.clone(),
            comment.as_deref(),
            passphrase.as_deref(),
            *key_type,
        ),

        Commands::Verify { mnemonic, key } => {
            commands_update::verify_command(mnemonic.as_deref(), key.clone())
        }

        Commands::Info { key } => commands_update::info_command(key.clone()),

        Commands::Version => commands::version_command(),
    }
}
