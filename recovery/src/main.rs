use anyhow::{ensure, Result};
use clap::Parser;
use mlsgit_recovery::{recovery_key, Archive};
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

/// Inspect a recovery archive, or decrypt a trusted blob to stdout in an offline Git mirror.
#[derive(Parser)]
struct Args {
    archive: PathBuf,
    /// Keychain account returned by mlsgit-backup --remember. Otherwise pipe the hex key.
    #[arg(long)]
    keychain: Option<String>,
    /// Full trusted Git blob OID, not a branch or revision expression.
    #[arg(requires = "path")]
    blob: Option<String>,
    /// Original repository-relative path.
    #[arg(requires = "blob")]
    path: Option<String>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let key = recovery_key(args.keychain.as_deref())?;
    let archive = Archive::open(&std::fs::read(args.archive)?, &key)?;
    let (Some(oid), Some(path)) = (args.blob, args.path) else {
        println!("{}", archive.coverage());
        return Ok(());
    };
    ensure!(
        mlsgit_tcb::seal::is_valid_git_oid_bytes(oid.as_bytes()),
        "expected full blob OID"
    );
    let raw = Command::new("git")
        .args(["--no-replace-objects", "cat-file", "blob", &oid])
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .output()?;
    ensure!(
        raw.status.success(),
        "blob unavailable in local Git objects"
    );
    let mut hash = Command::new("git")
        .args(["hash-object", "--no-filters", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    hash.stdin.take().unwrap().write_all(&raw.stdout)?;
    let digest = hash.wait_with_output()?;
    ensure!(
        digest.status.success() && std::str::from_utf8(&digest.stdout)?.trim() == oid,
        "blob hash mismatch"
    );
    let plain = archive.decrypt(&path, &raw.stdout)?;
    std::io::stdout().lock().write_all(&plain)?;
    Ok(())
}
