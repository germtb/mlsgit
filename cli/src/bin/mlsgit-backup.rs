use anyhow::{ensure, Context, Result};
use clap::Parser;
use mlsgit_core::{
    config::{LocalIdentity, RepoConfig},
    epoch_log, keychain,
    paths::MlsGitPaths,
};
use mlsgit_recovery::{recovery_key, remember, Archive};
use std::{fs::File, io::Write, path::PathBuf};

/// Export verified local content keys, never signing keys or membership state. Run from the repo root.
#[derive(Parser)]
struct Args {
    /// New archive path outside the repository. Existing files are never replaced.
    archive: PathBuf,
    /// Read an existing recovery key from Keychain instead of hex on stdin.
    #[arg(long)]
    keychain: Option<String>,
    /// Also cache the supplied recovery key in a fresh OS Keychain entry.
    #[arg(long, conflicts_with = "keychain")]
    remember: bool,
}

fn snapshot(recovery_key: &[u8; 32]) -> Result<Archive> {
    let root = std::env::current_dir()?;
    let paths = MlsGitPaths::new(&root);
    let lock = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(paths.sync_lock())?;
    lock.lock_shared()?;
    paths.require_attached()?;
    for backup in [
        "mls.sqlite.bak",
        "mls.sqlite.sync.bak",
        "mls.sqlite.join.bak",
    ] {
        ensure!(
            !paths.state_dir().join(backup).try_exists()?,
            "unfinished transaction; complete sync first"
        );
    }
    let id = LocalIdentity::read(&paths.identity_toml())?;
    let cfg = RepoConfig::read(&paths.config_toml())?;
    let genesis = id
        .verify_against_config(&cfg)?
        .context("missing genesis pin")?;
    let gid = cfg.group_id_bytes()?;
    let tip = epoch_log::resolve_ref(&root, epoch_log::EPOCH_REF).context("missing epoch tip")?;
    let chain = epoch_log::verify_epoch_chain(&root, &tip, &gid, Some(genesis))?;
    let storage = keychain::resolve_storage_key(&id)?;
    ensure!(&*storage != recovery_key, "use an independent recovery key");
    let journal = epoch_log::load_epoch_secrets_journal(&paths, &storage)?;
    ensure!(
        journal.len() == chain.len(),
        "journal coverage differs from local history; sync first"
    );
    let mut archive = Archive::new(&gid, genesis, &tip)?;
    for (_, meta) in chain {
        let secret = journal.get(&meta.epoch).context("missing journal epoch")?;
        archive.append(meta.epoch, secret, &meta.secret_commitment)?;
    }
    Ok(archive)
}

fn main() -> Result<()> {
    let args = Args::parse();
    let out = std::path::absolute(&args.archive)?;
    let dir = out
        .parent()
        .context("missing archive directory")?
        .canonicalize()?;
    ensure!(
        !dir.starts_with(std::env::current_dir()?.canonicalize()?),
        "store backups outside the repository"
    );
    let key = recovery_key(args.keychain.as_deref())?;
    let archive = snapshot(&key)?;
    let mut file = tempfile::NamedTempFile::new_in(&dir)?;
    file.write_all(&archive.seal(&key)?)?;
    file.as_file().sync_all()?;
    let checked = Archive::open(&std::fs::read(file.path())?, &key)?;
    ensure!(checked == archive, "archive readback failed");
    file.persist_noclobber(out)?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    println!("{}", checked.coverage());
    if args.remember {
        println!("keychain={}", remember(&key)?);
    }
    Ok(())
}
