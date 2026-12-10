use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};

use crate::archive::EpochKeyArchive;
use crate::config::{LocalIdentity, RepoConfig};
use crate::crypto::{generate_member_id, random_bytes};
use crate::git;
use crate::mls::{self, MemberCredential, SqliteProvider};
use crate::paths::MlsGitPaths;

/// Initialize mlsgit in a git repository at epoch 0.
pub fn init(root: &Path, name: &str, require_touchid: bool) -> anyhow::Result<()> {
    let initial_paths = MlsGitPaths::new(root);
    if initial_paths.mlsgit_dir().exists() {
        anyhow::bail!("mlsgit is already initialized in this repository");
    }

    let group_id = random_bytes::<16>();
    let paths = MlsGitPaths::with_group_id(root, &group_id);
    paths.ensure_dirs()?;

    let member_id = generate_member_id();
    let cred = MemberCredential {
        member_id: member_id.clone(),
        name: name.to_string(),
    };

    // Create 32-byte SQLite storage key in OS Keychain and open encrypted MLS store.
    let (keychain_account, storage_key) = crate::keychain::create_and_store_key()?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let keys = mls::generate_signing_keys(&provider)?;
    let group = mls::create_group(&provider, &keys, &group_id, &cred)?;
    let epoch = group.epoch().as_u64();
    let epoch_secret = mls::export_epoch_secret(&provider, &group)?;

    // Write local untracked identity.
    let config = RepoConfig::new(&group_id);
    LocalIdentity {
        member_id: member_id.clone(),
        name: name.to_string(),
        group_id: config.group_id.clone(),
        public_key: B64.encode(keys.public()),
        keychain_account,
        require_touchid,
        evicted_at_epoch: None,
        max_verified_epoch: epoch,
    }
    .write(&paths.identity_toml())?;

    // Write tracked public/encrypted repo metadata (never private state).
    config.write(&paths.config_toml())?;
    let archive = EpochKeyArchive::with_secret(epoch, epoch_secret.clone());
    archive.write_encrypted(&paths.epoch_keys(), &group_id, epoch, &epoch_secret)?;

    // Write gitattributes (including nested .gitattributes/.gitignore) and gitignore.
    std::fs::write(
        paths.root_gitattributes(),
        "* filter=mlsgit diff=mlsgit merge=mlsgit\n\
         .gitattributes -filter !diff !merge\n\
         .gitignore -filter !diff !merge\n\
         **/.gitattributes -filter !diff !merge\n\
         **/.gitignore -filter !diff !merge\n",
    )?;
    std::fs::write(paths.mlsgit_gitattributes(), "* -filter !diff !merge\n")?;
    ensure_gitignore(&paths.gitignore())?;

    // Install git clean/smudge filters, merge driver, and hooks.
    let binary = git::resolve_binary()?;
    git::install_git_config(root, &binary)?;
    git::install_hooks(root, &binary)?;

    // If Touch ID mode was enabled, spawn the RAM unlock agent for this session.
    if require_touchid {
        crate::keychain::spawn_unlock_agent(
            root,
            &paths,
            &storage_key,
            crate::keychain::DEFAULT_UNLOCK_TTL_SECS,
        )?;
    }

    // Re-encrypt any pre-existing tracked content files in the index so the initial commit succeeds.
    let existing = git::ls_content_files(root)?;
    let mut migrated = 0usize;
    for f in &existing {
        let disk_path = root.join(f);
        if disk_path.is_file() {
            let plaintext = std::fs::read(&disk_path)?;
            let ct = crate::delta::encrypt_full(&plaintext, &epoch_secret, &group_id, f, epoch)?;
            let oid = git::hash_object_write(root, ct.as_bytes())?;
            let mode = git::index_file_mode(root, f)?;
            git::git_run(
                root,
                &["update-index", "--cacheinfo", &format!("{},{},{}", mode, oid, f)],
            )?;
            crate::delta::cache_put(&paths, f, &plaintext, &ct)?;
            migrated += 1;
        }
    }

    println!("Initialized mlsgit for '{}'", name);
    println!("  Member ID:   {}", member_id);
    println!("  Fingerprint: {}", crate::crypto::public_key_fingerprint(keys.public()));
    println!("  Group ID:    {}", config.group_id);
    println!("  Epoch:       {}", epoch);
    if migrated > 0 {
        println!(
            "  Migrated:    {} existing tracked file(s) re-encrypted in index (note: pre-init git history remains plaintext)",
            migrated
        );
    }
    println!();
    println!("Next steps:");
    println!("  1. git add .mlsgit .gitattributes .gitignore");
    println!("  2. git commit -m 'init mlsgit'");
    println!("  3. Standard git add/commit/push now encrypt and sign automatically (use `git diff` for plaintext diffs).");
    Ok(())
}

fn ensure_gitignore(path: &Path) -> anyhow::Result<()> {
    let mut content = if path.exists() {
        std::fs::read_to_string(path)?
    } else {
        String::new()
    };
    if !content.contains(".git/mlsgit/") {
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(".git/mlsgit/\n");
    }
    std::fs::write(path, content)?;
    Ok(())
}
