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
    /// Initialize mlsgit in the current Git repository
    Init {
        /// Your display name
        #[arg(long)]
        name: String,
    },
    /// Request to join (Phase 1) or complete join after welcome (Phase 2)
    Join {
        /// Your display name (required for Phase 1)
        #[arg(long)]
        name: Option<String>,
        /// Expected short fingerprint of an existing member's signing key (Phase 2 anti-rogue-Welcome check)
        #[arg(long)]
        expect_member_fp: Option<String>,
    },
    /// Re-attach a fresh clone on this machine to your existing local MLS state (~/.mlsgit/)
    Attach,
    /// Show local mlsgit status (membership, epoch, keychain state, and next steps)
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Commit an encrypted Cold Recovery blob to `.mlsgit/recovery/<id>.enc` and save its 32-byte key in OS Keychain
    Backup {
        /// Print the 32-byte hex recovery key (for 1Password / Apple Passwords)
        #[arg(long)]
        show_key: bool,
    },
    /// Restore local MLS state into a fresh clone from `.mlsgit/recovery/` using OS Keychain or `--recovery-key`
    Restore {
        /// 32-byte hex recovery key (or set MLSGIT_RECOVERY_KEY; defaults to OS Keychain)
        #[arg(long)]
        recovery_key: Option<String>,
    },
    /// Encrypt and sign arbitrary stdin bytes into a self-contained authenticated envelope
    Box {
        /// Domain separation context (e.g. `pr-comment-v1`)
        #[arg(long, default_value = "default")]
        context: String,
        /// Optional previous envelope hash for ordered stream chaining
        #[arg(long)]
        prev: Option<String>,
    },
    /// Verify sender signature against the MLS roster and decrypt a `box` envelope from stdin
    Unbox {
        /// Require the envelope's context to match this exact domain
        #[arg(long)]
        context: Option<String>,
        /// Accept historical pre-removal envelopes from members who have since been removed
        #[arg(long)]
        allow_removed: bool,
        /// Output verified metadata and plaintext as JSON instead of raw plaintext bytes
        #[arg(long)]
        json: bool,
    },
    /// List pending and welcomed (awaiting join) requests with KeyPackage fingerprints
    Review {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Approve a pending member into the MLS group
    Welcome {
        /// Member ID from `mlsgit review`
        member_id: String,
        /// Expected KeyPackage fingerprint from `mlsgit review` (blocks server substitution TOCTOU)
        #[arg(long)]
        expect_fp: Option<String>,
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
    /// Set the authenticated plaintext allowlist on `refs/mlsgit/epoch` (e.g. `.github/workflows/*.yml`)
    Plaintext {
        /// Scoped plaintext patterns (pass empty to clear)
        patterns: Vec<String>,
    },
    /// List active members from the authenticated MLS roster
    Ls {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Verify a commit's embedded Merkle seal and MLS roster signature (defaults to HEAD)
    Verify {
        #[arg(default_value = "HEAD")]
        rev: String,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Stateless audit of commits for CI / servers (no decryption keys needed)
    Audit {
        #[arg(default_value = "HEAD")]
        rev_range: String,
        /// Scan full reachable commit ancestry (catches pre-init plaintext commits)
        #[arg(long)]
        history: bool,
    },
    /// Fetch remote, process new MLS commits, pull, verify, and decrypt
    Sync,
    /// Show git log with encrypted commit messages decrypted
    Log {
        /// Additional arguments forwarded to `git log` (e.g. `-n 10`, `--oneline`, `main..HEAD`)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run `git rebase` (including `-i`) with encrypted commit subjects decrypted in the todo editor
    Rebase {
        /// Arguments forwarded to `git rebase` (e.g. `-i HEAD~3`)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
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
    Process,
    Textconv { file_path: PathBuf },
    Merge {
        base: PathBuf,
        ours: PathBuf,
        theirs: PathBuf,
        file_path: String,
    },
    Gpg {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    PreCommit,
    CommitMsg { msg_file: PathBuf },
    RebaseTodo { todo_file: PathBuf },
    PostCheckout {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        _args: Vec<String>,
    },
    PrePush {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        _args: Vec<String>,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let root = mlsgit_core::git::find_git_root(None)?;

    match cli.command {
        Commands::Init { name } => mlsgit_core::ops::group::init(&root, &name),
        Commands::Join {
            name,
            expect_member_fp,
        } => mlsgit_core::ops::group::join(&root, name.as_deref(), expect_member_fp.as_deref()),
        Commands::Attach => mlsgit_core::ops::session::attach(&root),
        Commands::Status { json } => mlsgit_core::ops::session::status(&root, json),
        Commands::Backup { show_key } => mlsgit_core::ops::session::backup(&root, show_key),
        Commands::Restore { recovery_key } => {
            mlsgit_core::ops::session::restore(&root, recovery_key.as_deref())
        }
        Commands::Box { context, prev } => {
            let mut buf = Vec::new();
            std::io::stdin().read_to_end(&mut buf)?;
            println!(
                "{}",
                mlsgit_core::ops::session::box_message_chained(
                    &root,
                    &context,
                    prev.as_deref(),
                    &buf
                )?
            );
            Ok(())
        }
        Commands::Unbox {
            context,
            allow_removed,
            json,
        } => {
            let mut buf = Vec::new();
            std::io::stdin().read_to_end(&mut buf)?;
            let msg = mlsgit_core::ops::session::unbox_message(
                &root,
                context.as_deref(),
                allow_removed,
                &buf,
            )?;
            if json {
                println!("{}", serde_json::to_string(&msg)?);
            } else {
                std::io::stdout().write_all(&msg.raw_plaintext)?;
            }
            Ok(())
        }
        Commands::Review { json } => mlsgit_core::ops::group::review(&root, json),
        Commands::Welcome {
            member_id,
            expect_fp,
        } => mlsgit_core::ops::group::welcome(&root, &member_id, expect_fp.as_deref()),
        Commands::Remove {
            member_id,
            reencrypt,
        } => mlsgit_core::ops::group::remove(&root, &member_id, reencrypt),
        Commands::Update => mlsgit_core::ops::group::update(&root),
        Commands::Plaintext { patterns } => mlsgit_core::ops::group::set_plaintext(&root, patterns),
        Commands::Ls { json } => mlsgit_core::ops::group::ls(&root, json),
        Commands::Verify { rev, json } => {
            mlsgit_core::ops::integrity::verify_revision(&root, &rev, true, json)
        }
        Commands::Audit { rev_range, history } => {
            mlsgit_core::ops::integrity::audit(&root, &rev_range, history).map(|_| ())
        }
        Commands::Sync => mlsgit_core::ops::session::sync(&root),
        Commands::Log { args } => mlsgit_core::ops::session::log(&root, &args),
        Commands::Rebase { args } => mlsgit_core::ops::session::rebase(&root, &args),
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
                FilterCommands::CommitMsg { msg_file } => {
                    mlsgit_core::ops::hooks::commit_msg(&root, &msg_file)
                }
                FilterCommands::RebaseTodo { todo_file } => {
                    mlsgit_core::ops::hooks::rebase_todo(&root, &todo_file)
                }
                FilterCommands::PostCheckout { _args } => {
                    mlsgit_core::ops::hooks::post_checkout(&root, &_args)
                }
                FilterCommands::PrePush { .. } => {
                    let mut stdin = String::new();
                    std::io::stdin().read_to_string(&mut stdin)?;
                    mlsgit_core::ops::hooks::pre_push(&root, &stdin)
                }
            }
        }
    }
}
