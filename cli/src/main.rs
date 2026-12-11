use std::io::{Read, Write};
use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "mlsgit", about = "End-to-end encrypted Git using OpenMLS and SGitChar")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize mlsgit in a git repository
    Init {
        /// Display name for your member credential
        #[arg(long)]
        name: String,
        /// Require Touch ID / biometric `mlsgit unlock` before key access
        #[arg(long)]
        touchid: bool,
    },
    /// Request to join (with --name) or complete join after welcome
    Join {
        /// Display name for your join request (omit when completing a welcomed join)
        #[arg(long)]
        name: Option<String>,
        /// Expected signing-key fingerprint of an existing member (blocks rogue-Welcome injection)
        #[arg(long)]
        expect_member_fp: Option<String>,
        /// Require Touch ID / biometric `mlsgit unlock` before key access
        #[arg(long)]
        touchid: bool,
    },
    /// Re-attach a fresh clone on this machine to your existing local MLS state (~/.mlsgit/)
    Attach,
    /// Show local mlsgit status (membership, epoch, keychain/lock state, and next steps)
    Status,
    /// Create a durable encrypted recovery backup (default: `.mlsgit/recovery/<id>.enc` + 32-byte Keychain key; or `--out <file>` with passphrase)
    Backup {
        /// Optional external output file (uses Argon2id + passphrase instead of in-repo `.mlsgit/recovery/` + OS Keychain)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Passphrase for `--out` offline backup (or set MLSGIT_BACKUP_PASSPHRASE)
        #[arg(long)]
        passphrase: Option<String>,
        /// Print the 32-byte hex recovery key (for 1Password / Apple Passwords)
        #[arg(long)]
        show_key: bool,
    },
    /// Restore local MLS state into a fresh clone (default: from `.mlsgit/recovery/` using OS Keychain or `--recovery-key`)
    Restore {
        /// Optional path to an offline `--out` backup file (omit to restore from `.mlsgit/recovery/`)
        backup_file: Option<PathBuf>,
        /// Passphrase for an offline backup file (or set MLSGIT_BACKUP_PASSPHRASE)
        #[arg(long)]
        passphrase: Option<String>,
        /// 32-byte hex recovery key for `.mlsgit/recovery/` (or set MLSGIT_RECOVERY_KEY; defaults to OS Keychain)
        #[arg(long)]
        recovery_key: Option<String>,
        /// Require Touch ID / biometric `mlsgit unlock` on this machine
        #[arg(long)]
        touchid: bool,
    },
    /// Unlock repository keys via Touch ID / biometric into a RAM-only session agent
    Unlock {
        /// Session duration in seconds before keys auto-zeroize (default: 28800 = 8h)
        #[arg(long, default_value_t = mlsgit_core::keychain::DEFAULT_UNLOCK_TTL_SECS)]
        ttl: u64,
    },
    /// Immediately zeroize cached RAM keys and require `mlsgit unlock` on next access
    Lock,
    /// List pending and welcomed (awaiting join) requests with KeyPackage fingerprints
    Review,
    /// Approve a pending member into the MLS group
    Welcome {
        /// Member ID from `mlsgit review`
        member_id: String,
    },
    /// Remove a member from the MLS group
    Remove {
        /// Member ID from `mlsgit ls`
        member_id: String,
        /// Immediately compact and re-encrypt all tracked files under the new epoch
        #[arg(long)]
        reencrypt: bool,
    },
    /// Rotate your own MLS leaf keypair (post-compromise security)
    Update,
    /// List active members from the authenticated MLS roster
    Ls,
    /// Verify a commit's embedded Merkle seal and MLS roster signature (defaults to HEAD)
    Verify {
        /// Git revision to verify
        #[arg(default_value = "HEAD")]
        rev: String,
    },
    /// Stateless audit of commits for CI / servers (no decryption keys needed; rejects plaintext/symlinks/missing seals)
    Audit {
        /// Git revision or range to audit (e.g. HEAD or origin/main..HEAD)
        #[arg(default_value = "HEAD")]
        rev_range: String,
        /// Scan full reachable commit ancestry (catches pre-init plaintext commits)
        #[arg(long)]
        history: bool,
    },
    /// Fetch remote, process new MLS commits, pull, verify, and decrypt
    Sync,
    /// Internal git filter, diff, merge, signing, and hook subcommands
    #[command(hide = true)]
    Filter {
        #[command(subcommand)]
        command: FilterCommands,
    },
}

#[derive(Subcommand)]
enum FilterCommands {
    Clean { file_path: String },
    Smudge { file_path: String },
    /// Long-running Git filter process protocol v2 (single persistent process per Git command)
    Process,
    Textconv { file_path: PathBuf },
    Merge {
        base: PathBuf,
        ours: PathBuf,
        theirs: PathBuf,
        file_path: String,
    },
    /// Invoked by Git as `gpg.program` to enforce ciphertext-only commits and embed the Merkle seal
    Gpg {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Invoked by Git `pre-commit` hook to transparently re-encrypt `git mv` renamed files
    PreCommit,
    /// Invoked by Git `pre-push` hook as final airlock against plaintext or unsealed commits
    PrePush {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        _args: Vec<String>,
    },
    /// Internal RAM-only unlock agent (reads hex storage key from stdin)
    Agent {
        #[arg(long, default_value_t = mlsgit_core::keychain::DEFAULT_UNLOCK_TTL_SECS)]
        ttl: u64,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let root = mlsgit_core::git::find_git_root(None)?;

    match cli.command {
        Commands::Init { name, touchid } => mlsgit_core::ops::group::init(&root, &name, touchid),
        Commands::Join {
            name,
            expect_member_fp,
            touchid,
        } => mlsgit_core::ops::group::join(
            &root,
            name.as_deref(),
            expect_member_fp.as_deref(),
            touchid,
        ),
        Commands::Attach => mlsgit_core::ops::session::attach(&root),
        Commands::Status => mlsgit_core::ops::session::status(&root),
        Commands::Backup {
            out,
            passphrase,
            show_key,
        } => mlsgit_core::ops::session::backup(&root, out.as_deref(), passphrase.as_deref(), show_key),
        Commands::Restore {
            backup_file,
            passphrase,
            recovery_key,
            touchid,
        } => mlsgit_core::ops::session::restore(
            &root,
            backup_file.as_deref(),
            passphrase.as_deref(),
            recovery_key.as_deref(),
            touchid,
        ),
        Commands::Unlock { ttl } => mlsgit_core::ops::session::unlock(&root, ttl),
        Commands::Lock => mlsgit_core::ops::session::lock(&root),
        Commands::Review => mlsgit_core::ops::group::review(&root),
        Commands::Welcome { member_id } => mlsgit_core::ops::group::welcome(&root, &member_id),
        Commands::Remove {
            member_id,
            reencrypt,
        } => mlsgit_core::ops::group::remove(&root, &member_id, reencrypt),
        Commands::Update => mlsgit_core::ops::group::update(&root),
        Commands::Ls => mlsgit_core::ops::group::ls(&root),
        Commands::Verify { rev } => mlsgit_core::ops::integrity::verify_revision(&root, &rev, true),
        Commands::Audit { rev_range, history } => {
            mlsgit_core::ops::integrity::audit(&root, &rev_range, history).map(|_| ())
        }
        Commands::Sync => mlsgit_core::ops::session::sync(&root),
        Commands::Filter { command } => {
            let paths = mlsgit_core::paths::MlsGitPaths::new(&root);
            match command {
                FilterCommands::Clean { file_path } => {
                    let mut buf = Vec::new();
                    std::io::stdin().read_to_end(&mut buf)?;
                    let out = mlsgit_core::filter::clean(&file_path, &buf, &paths)?;
                    std::io::stdout().write_all(&out)?;
                    Ok(())
                }
                FilterCommands::Smudge { file_path } => {
                    let mut buf = Vec::new();
                    std::io::stdin().read_to_end(&mut buf)?;
                    let out = mlsgit_core::filter::smudge(&file_path, &buf, &paths)?;
                    std::io::stdout().write_all(&out)?;
                    Ok(())
                }
                FilterCommands::Process => {
                    let stdin = std::io::stdin();
                    let stdout = std::io::stdout();
                    let mut r = std::io::BufReader::new(stdin.lock());
                    let mut w = std::io::BufWriter::new(stdout.lock());
                    mlsgit_core::filter::run_process(&paths, &mut r, &mut w)
                }
                FilterCommands::Textconv { file_path } => {
                    let out = mlsgit_core::filter::textconv(&file_path, &paths)?;
                    std::io::stdout().write_all(&out)?;
                    Ok(())
                }
                FilterCommands::Merge {
                    base,
                    ours,
                    theirs,
                    file_path,
                } => {
                    let clean = mlsgit_core::filter::merge_driver(
                        &base,
                        &ours,
                        &theirs,
                        &file_path,
                        &paths,
                    )?;
                    if !clean {
                        std::process::exit(1);
                    }
                    Ok(())
                }
                FilterCommands::Gpg { args } => {
                    if args.iter().any(|a| a == "--verify") {
                        anyhow::bail!("use `mlsgit verify` to verify mlsgit commit signatures");
                    }
                    let mut payload = Vec::new();
                    std::io::stdin().read_to_end(&mut payload)?;
                    let armor = mlsgit_core::ops::integrity::sign_commit(&root, &payload)?;
                    eprintln!("[GNUPG:] SIG_CREATED D 1 8 00 0 0000000000000000");
                    std::io::stdout().write_all(armor.as_bytes())?;
                    Ok(())
                }
                FilterCommands::PreCommit => mlsgit_core::ops::hooks::pre_commit(&root),
                FilterCommands::PrePush { .. } => {
                    let mut stdin = String::new();
                    std::io::stdin().read_to_string(&mut stdin)?;
                    mlsgit_core::ops::hooks::pre_push(&root, &stdin)
                }
                FilterCommands::Agent { ttl } => {
                    let mut hex_line = String::new();
                    std::io::stdin().read_to_string(&mut hex_line)?;
                    let key = mlsgit_core::keychain::parse_key_hex(hex_line.trim())?;
                    mlsgit_core::keychain::agent_serve(&paths, key, ttl)
                }
            }
        }
    }
}
