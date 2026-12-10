use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};

use crate::archive::EpochKeyArchive;
use crate::config::{LocalIdentity, RepoConfig};
use crate::crypto::{generate_member_id, key_package_fingerprint};
use crate::git;
use crate::mls::{self, MemberCredential, SqliteProvider};
use crate::paths::MlsGitPaths;

/// Join an mlsgit repository (Phase 1: publish KeyPackage; Phase 2: process Welcome).
pub fn join(
    root: &Path,
    name: Option<&str>,
    expect_member_fp: Option<&str>,
    require_touchid: bool,
) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    if !paths.config_toml().exists() {
        anyhow::bail!("this repository is not initialized with mlsgit");
    }

    if !paths.identity_toml().exists() {
        let name = name.ok_or_else(|| anyhow::anyhow!("--name is required for initial join"))?;
        phase1_request(root, &paths, name, require_touchid)
    } else {
        let identity = LocalIdentity::read(&paths.identity_toml())?;
        if !identity.group_id.is_empty() {
            // Same-machine re-clone: automatically re-attach checkout to existing local MLS state.
            if !paths.gpg_wrapper().exists() {
                return super::attach::attach(root);
            }
            anyhow::bail!("you are already a member of this group");
        }
        phase2_complete(root, &paths, identity, expect_member_fp)
    }
}

/// Phase 1: generate KeyPackage in encrypted local SQLite store and commit it on `welcome/<member_id>`.
fn phase1_request(
    root: &Path,
    paths: &MlsGitPaths,
    name: &str,
    require_touchid: bool,
) -> anyhow::Result<()> {
    std::fs::create_dir_all(paths.local_dir())?;
    std::fs::create_dir_all(paths.pending_dir())?;

    let member_id = generate_member_id();
    let cred = MemberCredential {
        member_id: member_id.clone(),
        name: name.to_string(),
    };

    let (keychain_account, storage_key) = crate::keychain::create_and_store_key()?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let keys = mls::generate_signing_keys(&provider)?;
    let kp_bytes = mls::generate_key_package(&provider, &keys, &cred)?;
    let fp = key_package_fingerprint(&kp_bytes);

    // Save local identity (group_id left empty until Phase 2 completes).
    LocalIdentity {
        member_id: member_id.clone(),
        name: name.to_string(),
        group_id: String::new(),
        public_key: B64.encode(keys.public()),
        keychain_account,
        require_touchid,
        evicted_at_epoch: None,
        max_verified_epoch: 0,
    }
    .write(&paths.identity_toml())?;

    let branch = format!("welcome/{}", member_id);
    git::git_run(root, &["checkout", "-b", &branch])?;
    std::fs::write(paths.pending_kp(&member_id), &kp_bytes)?;

    let kp_rel = format!(".mlsgit/pending/{}.kp", member_id);
    git::git_run(root, &["add", &kp_rel])?;
    git::git_run(
        root,
        &[
            "commit",
            "--no-verify",
            "--no-gpg-sign",
            "-m",
            &format!("mlsgit: join request for {}", name),
        ],
    )?;

    println!("Join request created for '{}'", name);
    println!("  Member ID:   {}", member_id);
    println!("  Branch:      {}", branch);
    println!("  Fingerprint: {}", fp);
    println!();
    println!("Next steps:");
    println!("  1. git push -u origin {}", branch);
    println!("  2. Share your fingerprint with an existing member and ask them to run:");
    println!("     mlsgit welcome {}", member_id);
    println!("  3. Once welcomed, run: mlsgit join (fetches automatically)");
    Ok(())
}

/// Phase 2: fetch Welcome, join OpenMLS group, optionally verify welcomer fingerprint, sync, decrypt, verify.
fn phase2_complete(
    root: &Path,
    paths: &MlsGitPaths,
    mut identity: LocalIdentity,
    expect_member_fp: Option<&str>,
) -> anyhow::Result<()> {
    let member_id = identity.member_id.clone();
    let welcome_branch = format!("welcome/{}", member_id);
    let welcome_rel = format!(".mlsgit/welcome/{}.mls", member_id);

    if super::has_origin(root) {
        let _ = git::git_run(root, &["fetch", "origin"]);
        let _ = git::git_run(
            root,
            &[
                "fetch",
                "origin",
                &format!("refs/heads/{}:refs/remotes/origin/{}", welcome_branch, welcome_branch),
            ],
        );
    }

    // Locate Welcome bytes: prefer remote welcome branch, fallback to local file.
    let welcome_bytes = git::show_rev_blob(root, &format!("origin/{}", welcome_branch), &welcome_rel)
        .or_else(|_| std::fs::read(paths.welcome_file(&member_id)).map_err(anyhow::Error::from))
        .map_err(|_| {
            anyhow::anyhow!(
                "no Welcome message found for '{}'. Has a member run `mlsgit welcome {}`?",
                member_id,
                member_id
            )
        })?;

    // Resolve storage key (prompting biometric if Touch ID mode was chosen at Phase 1).
    let storage_key = if identity.require_touchid {
        crate::keychain::authenticate_user("Complete mlsgit join and unlock repository keys")?;
        let key = crate::keychain::load_from_keychain(&identity.keychain_account)?;
        crate::keychain::spawn_unlock_agent(
            root,
            paths,
            &key,
            crate::keychain::DEFAULT_UNLOCK_TTL_SECS,
        )?;
        key
    } else {
        crate::keychain::resolve_storage_key(paths, &identity)?
    };

    // Snapshot mls.sqlite so a failed mutual-auth fingerprint check leaves joiner state intact.
    let db_bak = paths.state_dir().join("mls.sqlite.join.bak");
    std::fs::copy(paths.mls_sqlite(), &db_bak)?;

    // Join the OpenMLS group using the private KeyPackage stored in mls.sqlite.
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let mut group = match mls::join_from_welcome(&provider, &welcome_bytes) {
        Ok(g) => g,
        Err(e) => {
            let _ = std::fs::copy(&db_bak, paths.mls_sqlite());
            let _ = std::fs::remove_file(&db_bak);
            return Err(e);
        }
    };

    // Mutual authentication (prevents rogue-group Welcome injection by malicious Git server).
    if let Some(expected_fp) = expect_member_fp {
        let roster = mls::roster(&group)?;
        let matched = roster.iter().any(|m| {
            m.member_id != member_id
                && crate::crypto::public_key_fingerprint(&m.signature_key)
                    .eq_ignore_ascii_case(expected_fp.trim())
        });
        if !matched {
            let _ = std::fs::copy(&db_bak, paths.mls_sqlite());
            let _ = std::fs::remove_file(&db_bak);
            anyhow::bail!(
                "Welcome rejected: no existing group member matches expected fingerprint '{}'",
                expected_fp
            );
        }
    }
    let _ = std::fs::remove_file(&db_bak);
    let joined_group_id = group.group_id().as_slice().to_vec();

    // Switch to main and pull latest changes (applying any commits newer than our join epoch).
    let main_branch = git::get_main_branch(root)?;
    let current_branch = git::get_current_branch(root)?;
    if current_branch != main_branch {
        git::git_run(root, &["checkout", &main_branch])?;
    }

    if super::has_origin(root) {
        let remote_main = format!("origin/{}", main_branch);
        super::sync::apply_commits_from_ref(root, &provider, &mut group, &remote_main)?;
        git::git_run(root, &["merge", "--ff-only", &remote_main])?;
    } else {
        super::sync::apply_commits_from_disk(paths, &provider, &mut group)?;
    }

    // Verify joined group_id matches .mlsgit/config.toml and record it locally.
    let config = RepoConfig::read(&paths.config_toml())?;
    let config_gid = config.group_id_bytes()?;
    if joined_group_id != config_gid {
        anyhow::bail!("Welcome group_id does not match .mlsgit/config.toml");
    }
    identity.group_id = config.group_id.clone();
    identity.write(&paths.identity_toml())?;

    // Verify we can decrypt the existing epoch_keys.enc (never overwrite history!).
    let epoch = group.epoch().as_u64();
    let epoch_secret = mls::export_epoch_secret(&provider, &group)?;
    let _archive = EpochKeyArchive::read_encrypted(
        &paths.epoch_keys(),
        &config_gid,
        epoch,
        &epoch_secret,
    )?;

    // Install git filters, merge driver, and hooks before re-checkout.
    let binary = git::resolve_binary()?;
    git::install_git_config(root, &binary)?;
    git::install_hooks(root, &binary)?;

    // Clean up transient welcome branch locally and remotely.
    let _ = git::git_run(root, &["branch", "-D", &welcome_branch]);
    if super::has_origin(root) {
        git::delete_remote_branch(root, &welcome_branch);
    }
    let _ = std::fs::remove_file(paths.welcome_file(&member_id));

    // Re-checkout tracked content files so smudge decrypts them, then verify HEAD.
    git::recheckout_content_files(root)?;
    super::verify::verify(root)?;

    println!("Successfully joined group!");
    println!("  Member ID: {}", member_id);
    println!("  Epoch:     {}", epoch);
    println!("  Members:   {}", mls::roster(&group)?.len());
    Ok(())
}
