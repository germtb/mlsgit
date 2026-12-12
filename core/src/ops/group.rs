use std::collections::HashSet;
use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Serialize;

use crate::archive::EpochKeyArchive;
use crate::config::{LocalIdentity, RepoConfig};
use crate::crypto::{generate_member_id, hex_encode, random_bytes, short_fingerprint};
use crate::delta;
use crate::filter;
use crate::git;
use crate::keychain;
use crate::mls::{self, MemberCredential, SqliteProvider};
use crate::paths::MlsGitPaths;

/// Initialize mlsgit at epoch 0, migrating any pre-existing tracked files in the index.
pub fn init(root: &Path, name: &str) -> anyhow::Result<()> {
    if MlsGitPaths::new(root).mlsgit_dir().exists() {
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

    let (keychain_account, storage_key) = keychain::create_and_store_key()?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let keys = mls::generate_signing_keys(&provider)?;
    let group = mls::create_group(&provider, &keys, &group_id, &cred)?;
    let epoch = group.epoch().as_u64();
    let epoch_secret = mls::export_epoch_secret(&provider, &group)?;

    let config = RepoConfig::new(&group_id);
    config.write(&paths.config_toml())?;
    let mut archive = EpochKeyArchive::with_secret(epoch, epoch_secret.clone());
    archive.insert_roster(epoch, super::snapshot_roster(&group)?);
    archive.insert_tree_hash(epoch, mls::tree_hash(&group));
    let history_hash = archive
        .history_chain_hash(epoch)
        .map(|h| hex_encode(&h))
        .unwrap_or_default();
    std::fs::write(
        paths.epoch_keys(),
        archive.encrypt(&group_id, epoch, &epoch_secret)?,
    )?;

    LocalIdentity {
        member_id: member_id.clone(),
        name: name.to_string(),
        group_id: config.group_id.clone(),
        public_key: B64.encode(keys.public()),
        keychain_account,
        evicted_at_epoch: None,
        max_verified_epoch: epoch,
        verified_history_epoch: epoch,
        verified_history_hash: history_hash,
    }
    .write(&paths.identity_toml())?;

    std::fs::write(
        paths.root_gitattributes(),
        "* -text filter=mlsgit diff=mlsgit merge=mlsgit\n\
         .gitattributes -filter !diff !merge\n\
         .gitignore -filter !diff !merge\n\
         **/.gitattributes -filter !diff !merge\n\
         **/.gitignore -filter !diff !merge\n",
    )?;
    std::fs::write(paths.mlsgit_gitattributes(), "* -filter !diff !merge\n")?;
    std::fs::write(
        paths.mlsgit_dir().join("README.md"),
        "# Encrypted Repository (mlsgit)\n\n\
         This repository's content files are end-to-end encrypted with `mlsgit` (OpenMLS + SGitChar).\n\
         To join this repository:\n\n\
         ```sh\n\
         mlsgit join --name <your-name>\n\
         git push -u origin welcome/<your-member-id>\n\
         # Ask an existing member to approve with: mlsgit welcome <your-member-id>\n\
         mlsgit join\n\
         ```\n\n\
         Already joined on this machine? Run `mlsgit attach`.\n\
         Check current state anytime with `mlsgit status`.\n",
    )?;
    ensure_gitignore(&paths.gitignore())?;

    let binary = git::resolve_binary()?;
    git::install_git_config(root, &binary)?;
    git::install_hooks(root, &binary)?;

    let all_tracked = git::ls_index_all(root)?;
    let mut migrated = 0usize;
    let mut plaintext_meta = Vec::new();
    for f in &all_tracked {
        if git::is_content_file(f) {
            let disk = root.join(f);
            if disk.is_file() {
                let plaintext = std::fs::read(&disk)?;
                let ct = delta::encrypt_full(&plaintext, &epoch_secret, &group_id, f, epoch)?;
                let oid = git::hash_object_write(root, ct.as_bytes())?;
                let mode = git::index_file_mode(root, f)?;
                git::git_run(root, &["update-index", "--cacheinfo", &format!("{},{},{}", mode, oid, f)])?;
                filter::cache_put(&paths, f, &plaintext, &ct)?;
                migrated += 1;
            }
        } else if !f.starts_with(".mlsgit/") {
            plaintext_meta.push(f.as_str());
        }
    }

    println!("Initialized mlsgit for '{}'", name);
    println!("  Member ID:   {}", member_id);
    println!("  Fingerprint: {}", short_fingerprint(keys.public()));
    println!("  Group ID:    {}", config.group_id);
    println!("  Epoch:       {}", epoch);
    if migrated > 0 {
        println!(
            "  Migrated:    {} existing tracked file(s) re-encrypted in index",
            migrated
        );
        if !plaintext_meta.is_empty() {
            println!(
                "  Plaintext:   {} kept unencrypted for Git ({})",
                plaintext_meta.len(),
                plaintext_meta.join(", ")
            );
        }
        println!("  Warning:     pre-init commits in git history remain plaintext; rotate any previously committed secrets (or rewrite history).");
    }
    println!();
    println!("Next steps:");
    println!("  1. git add .mlsgit .gitattributes .gitignore");
    println!("  2. git commit -m 'init mlsgit'");
    println!("  3. Standard git add/commit/push now encrypt and sign automatically (use `git diff` for plaintext diffs).");
    Ok(())
}

/// Join an mlsgit repository (Phase 1: publish KeyPackage; Phase 2: process Welcome; auto-attaches same-machine re-clones).
pub fn join(root: &Path, name: Option<&str>, expect_member_fp: Option<&str>) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    if !paths.config_toml().exists() {
        anyhow::bail!("this repository is not initialized with mlsgit");
    }
    if !paths.identity_toml().exists() {
        let name = name.ok_or_else(|| anyhow::anyhow!("--name is required for initial join"))?;
        join_phase1(root, &paths, name)
    } else {
        let identity = LocalIdentity::read(&paths.identity_toml())?;
        if !identity.group_id.is_empty() {
            if !paths.gpg_wrapper().exists() {
                return super::session::attach(root);
            }
            anyhow::bail!("you are already a member of this group");
        }
        join_phase2(root, &paths, identity, expect_member_fp)
    }
}

fn join_phase1(root: &Path, paths: &MlsGitPaths, name: &str) -> anyhow::Result<()> {
    std::fs::create_dir_all(paths.state_dir())?;
    std::fs::create_dir_all(paths.pending_dir())?;

    let member_id = generate_member_id();
    let cred = MemberCredential {
        member_id: member_id.clone(),
        name: name.to_string(),
    };
    let (keychain_account, storage_key) = keychain::create_and_store_key()?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let keys = mls::generate_signing_keys(&provider)?;
    let kp_bytes = mls::generate_key_package(&provider, &keys, &cred)?;

    LocalIdentity {
        member_id: member_id.clone(),
        name: name.to_string(),
        group_id: String::new(),
        public_key: B64.encode(keys.public()),
        keychain_account,
        evicted_at_epoch: None,
        max_verified_epoch: 0,
        verified_history_epoch: 0,
        verified_history_hash: String::new(),
    }
    .write(&paths.identity_toml())?;

    let branch = format!("welcome/{}", member_id);
    git::git_run(root, &["checkout", "-b", &branch])?;
    std::fs::write(paths.pending_kp(&member_id), &kp_bytes)?;
    git::git_run(root, &["add", &format!(".mlsgit/pending/{}.kp", member_id)])?;
    git::git_run(
        root,
        &["commit", "--no-verify", "--no-gpg-sign", "-m", &format!("mlsgit: join request for {}", name)],
    )?;

    println!("Join request created for '{}'", name);
    println!("  Member ID:   {}", member_id);
    println!("  Branch:      {}", branch);
    println!("  Fingerprint: {}", short_fingerprint(&kp_bytes));
    println!();
    println!("Next steps:");
    println!("  1. git push -u origin {}", branch);
    println!("  2. Share your fingerprint with an existing member and ask them to run:");
    println!("     mlsgit welcome {}", member_id);
    println!("  3. Once welcomed, run: mlsgit join (fetches automatically)");
    Ok(())
}

fn join_phase2(
    root: &Path,
    paths: &MlsGitPaths,
    mut identity: LocalIdentity,
    expect_member_fp: Option<&str>,
) -> anyhow::Result<()> {
    let member_id = identity.member_id.clone();
    let welcome_branch = format!("welcome/{}", member_id);
    let welcome_rel = format!(".mlsgit/welcome/{}.mls", member_id);

    if super::has_origin(root) {
        let _ = git::git_run(root, &["fetch", "--prune", "origin"]);
        let _ = git::git_run(
            root,
            &["fetch", "origin", &format!("refs/heads/{}:refs/remotes/origin/{}", welcome_branch, welcome_branch)],
        );
    }
    let welcome_bytes = git::show_rev_blob(root, &format!("origin/{}", welcome_branch), &welcome_rel)
        .or_else(|_| std::fs::read(paths.welcome_file(&member_id)).map_err(anyhow::Error::from))
        .map_err(|_| anyhow::anyhow!("no Welcome found for '{}' (has a member run `mlsgit welcome {}`?)", member_id, member_id))?;

    let storage_key = keychain::resolve_storage_key(&identity)?;

    let db_bak = paths.state_dir().join("mls.sqlite.join.bak");
    std::fs::copy(paths.mls_sqlite(), &db_bak)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let (mut group, welcome_sender) = match mls::join_from_welcome(&provider, &welcome_bytes) {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::copy(&db_bak, paths.mls_sqlite());
            let _ = std::fs::remove_file(&db_bak);
            return Err(e);
        }
    };

    // Verify `--expect-member-fp` strictly against the authenticated `welcome_sender` who signed
    // GroupInfo (blocks RFC 9420 §7.2 KeyPackage replay into a rogue server-created group).
    if let Some(expected_fp) = expect_member_fp {
        let sender_fp = short_fingerprint(&welcome_sender.signature_key);
        if !sender_fp.eq_ignore_ascii_case(expected_fp.trim()) {
            let _ = std::fs::copy(&db_bak, paths.mls_sqlite());
            let _ = std::fs::remove_file(&db_bak);
            anyhow::bail!(
                "Welcome rejected: GroupInfo was signed by '{}' ({}, fp {}), expected welcomer fp '{}'",
                welcome_sender.name,
                welcome_sender.member_id,
                sender_fp,
                expected_fp
            );
        }
    }
    let _ = std::fs::remove_file(&db_bak);
    let joined_gid = group.group_id().as_slice().to_vec();

    let main_branch = git::get_main_branch(root)?;
    if git::get_current_branch(root)? != main_branch {
        git::git_run(root, &["checkout", &main_branch])?;
    }
    if super::has_origin(root) {
        let remote_main = format!("origin/{}", main_branch);
        super::session::apply_commits_from_ref(root, &provider, &mut group, &remote_main)?;
        git::git_run(root, &["merge", "--ff-only", &remote_main])?;
    } else {
        super::session::apply_commits_from_disk(paths, &provider, &mut group)?;
    }

    let config = RepoConfig::read(&paths.config_toml())?;
    let config_gid = config.group_id_bytes()?;
    if joined_gid != config_gid {
        anyhow::bail!("Welcome group_id does not match .mlsgit/config.toml");
    }
    identity.group_id = config.group_id;

    // Verify access and binding to existing epoch_keys.enc (never overwrite history!).
    let epoch = group.epoch().as_u64();
    let epoch_secret = mls::export_epoch_secret(&provider, &group)?;
    let archive = EpochKeyArchive::decrypt(
        &std::fs::read(paths.epoch_keys())?,
        &config_gid,
        epoch,
        &epoch_secret,
    )?;
    super::verify_and_pin_archive_continuity(&mut identity, &paths.identity_toml(), &group, &archive)?;
    identity.write(&paths.identity_toml())?;

    let binary = git::resolve_binary()?;
    git::install_git_config(root, &binary)?;
    git::install_hooks(root, &binary)?;

    let _ = git::git_run(root, &["branch", "-D", &welcome_branch]);
    if super::has_origin(root) {
        git::delete_remote_branch(root, &welcome_branch);
    }
    let _ = std::fs::remove_file(paths.welcome_file(&member_id));

    git::recheckout_content_files(root)?;
    super::integrity::verify(root)?;

    println!("Successfully joined group!");
    println!("  Member ID: {}", member_id);
    println!("  Epoch:     {}", epoch);
    println!("  Members:   {}", mls::roster(&group)?.len());
    Ok(())
}

/// Approve a pending member's KeyPackage, advance epoch via shared CAS engine, and deliver Welcome.
pub fn welcome(root: &Path, member_id: &str, expect_fp: Option<&str>) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let (kp_bytes, remote_branch) = fetch_pending_kp(root, &paths, member_id)?;
    let kp_fp = short_fingerprint(&kp_bytes);
    if let Some(expected) = expect_fp {
        if !kp_fp.eq_ignore_ascii_case(expected.trim()) {
            anyhow::bail!(
                "KeyPackage fingerprint mismatch for '{}': fetched '{}', expected '{}' (possible server substitution between review and welcome)",
                member_id,
                kp_fp,
                expected.trim()
            );
        }
    }
    let preview = mls::inspect_key_package(&kp_bytes)?;
    if preview.member_id != member_id {
        anyhow::bail!("KeyPackage member_id '{}' does not match '{}'", preview.member_id, member_id);
    }

    let msg = format!("mlsgit: welcome {} ({})", preview.name, member_id);
    let (new_epoch, _secret, own_pk, _reenc, welcome_bytes) =
        super::advance_epoch(root, &msg, false, |provider, group, keys, paths, _| {
            let (kp, _) = mls::parse_key_package(provider, &kp_bytes)?;
            let (commit_bytes, welcome_bytes, ep) = mls::add_member(provider, group, keys, kp)?;
            let local_kp = paths.pending_kp(member_id);
            if local_kp.exists() {
                let _ = std::fs::remove_file(&local_kp);
            }
            Ok((commit_bytes, ep, welcome_bytes))
        })?;

    if let Some(branch) = remote_branch {
        push_welcome_to_branch(root, &paths, member_id, &welcome_bytes, &branch)?;
    } else {
        std::fs::create_dir_all(paths.welcome_dir())?;
        std::fs::write(paths.welcome_file(member_id), &welcome_bytes)?;
    }

    println!("Welcomed '{}' ({})", preview.name, member_id);
    println!("  Member KP fp:  {}", kp_fp);
    println!("  Your key fp:   {}", short_fingerprint(&own_pk));
    println!("  New epoch:     {}", new_epoch);
    Ok(())
}

/// Remove a member by immutable member_id, advancing epoch via shared CAS engine.
pub fn remove(root: &Path, member_id: &str, reencrypt: bool) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.member_id == member_id {
        anyhow::bail!("cannot remove yourself from the group");
    }

    let msg = format!("mlsgit: remove member {}", member_id);
    let (new_epoch, _secret, _pk, reencrypted, target_name) =
        super::advance_epoch(root, &msg, reencrypt, |provider, group, keys, _, _| {
            let target = mls::roster(group)?
                .into_iter()
                .find(|m| m.member_id == member_id)
                .ok_or_else(|| anyhow::anyhow!("member '{}' not found in MLS roster", member_id))?;
            let (commit_bytes, new_epoch) = mls::remove_member(provider, group, keys, target.index)?;
            Ok((commit_bytes, new_epoch, target.name))
        })?;

    println!("Removed '{}' ({})", target_name, member_id);
    println!("  New epoch: {}", new_epoch);
    if reencrypt {
        println!("  Re-encrypted {} file(s)", reencrypted);
    }
    Ok(())
}

/// Rotate caller's own MLS leaf keypair (PCS) via shared CAS engine.
pub fn update(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    let msg = format!("mlsgit: key update by {} ({})", identity.name, identity.member_id);
    let (new_epoch, _, _, _, _) =
        super::advance_epoch(root, &msg, false, |provider, group, keys, _, _| {
            let (commit_bytes, ep) = mls::self_update(provider, group, keys)?;
            Ok((commit_bytes, ep, ()))
        })?;
    println!("Rotated leaf keypair");
    println!("  New epoch: {}", new_epoch);
    Ok(())
}

#[derive(Serialize)]
struct ReviewEntry {
    member_id: String,
    name: String,
    fingerprint: String,
    status: &'static str,
    source: &'static str,
    branch: Option<String>,
}

/// List pending and welcomed-awaiting-join requests with KeyPackage fingerprints.
pub fn review(root: &Path, json: bool) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let active_ids = load_active_member_ids(&paths);
    let mut entries = Vec::new();

    if paths.pending_dir().exists() {
        for entry in std::fs::read_dir(paths.pending_dir())? {
            let p = entry?.path();
            if p.extension().and_then(|s| s.to_str()) == Some("kp") {
                let kp = std::fs::read(&p)?;
                let cred = mls::inspect_key_package(&kp)?;
                let is_welcomed = paths.welcome_file(&cred.member_id).exists() || active_ids.contains(&cred.member_id);
                entries.push(ReviewEntry {
                    member_id: cred.member_id,
                    name: cred.name,
                    fingerprint: short_fingerprint(&kp),
                    status: if is_welcomed { "welcomed" } else { "pending" },
                    source: "local",
                    branch: None,
                });
            }
        }
    }
    if super::has_origin(root) {
        let _ = git::git_run(
            root,
            &["fetch", "--prune", "origin", "refs/heads/welcome/*:refs/remotes/origin/welcome/*"],
        );
    }
    if let Ok(refs) = git::git_run(root, &["for-each-ref", "--format=%(refname:short)", "refs/remotes/origin/welcome/"]) {
        for r in refs.lines().map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(id) = r.strip_prefix("origin/welcome/") {
                if let Ok(kp) = git::show_rev_blob(root, r, &format!(".mlsgit/pending/{}.kp", id)) {
                    let cred = mls::inspect_key_package(&kp)?;
                    let is_welcomed = git::show_rev_blob(root, r, &format!(".mlsgit/welcome/{}.mls", id)).is_ok()
                        || active_ids.contains(&cred.member_id);
                    entries.push(ReviewEntry {
                        member_id: cred.member_id,
                        name: cred.name,
                        fingerprint: short_fingerprint(&kp),
                        status: if is_welcomed { "welcomed" } else { "pending" },
                        source: "remote",
                        branch: Some(format!("welcome/{}", id)),
                    });
                }
            }
        }
    }
    if json {
        println!("{}", serde_json::to_string(&entries)?);
        return Ok(());
    }
    if entries.is_empty() {
        println!("No pending join requests.");
        return Ok(());
    }
    for e in entries {
        let status_label = if e.status == "welcomed" { "welcomed — awaiting join" } else { "pending" };
        match e.branch {
            Some(b) => println!("  {} - {} ({}, branch {})\n    fingerprint: {}", e.member_id, e.name, status_label, b, e.fingerprint),
            None => println!("  {} - {} ({}, local)\n    fingerprint: {}", e.member_id, e.name, status_label, e.fingerprint),
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct LsMemberJson {
    member_id: String,
    name: String,
    fingerprint: String,
    is_self: bool,
    awaiting_join: bool,
}

#[derive(Serialize)]
struct LsJson {
    group_id: String,
    epoch: u64,
    members: Vec<LsMemberJson>,
}

/// List active members directly from the authenticated OpenMLS roster.
pub fn ls(root: &Path, json: bool) -> anyhow::Result<()> {
    let st = super::open_group_state(root)?;
    let awaiting = awaiting_join_ids(root, &st.paths);
    let epoch = st.group.epoch().as_u64();
    let members: Vec<LsMemberJson> = mls::roster(&st.group)?
        .into_iter()
        .map(|m| LsMemberJson {
            is_self: m.member_id == st.identity.member_id,
            awaiting_join: awaiting.contains(&m.member_id),
            fingerprint: short_fingerprint(&m.signature_key),
            member_id: m.member_id,
            name: m.name,
        })
        .collect();

    if json {
        println!(
            "{}",
            serde_json::to_string(&LsJson {
                group_id: st.config.group_id,
                epoch,
                members,
            })?
        );
        return Ok(());
    }

    println!("Group {} (epoch {}):", st.config.group_id, epoch);
    for m in members {
        let mut tags = Vec::new();
        if m.is_self {
            tags.push("you");
        }
        if m.awaiting_join {
            tags.push("awaiting join");
        }
        if tags.is_empty() {
            println!("  {} - {} [{}]", m.member_id, m.name, m.fingerprint);
        } else {
            println!("  {} - {} ({}) [{}]", m.member_id, m.name, tags.join(", "), m.fingerprint);
        }
    }
    Ok(())
}

// --- Helpers ---

fn fetch_pending_kp(root: &Path, paths: &MlsGitPaths, member_id: &str) -> anyhow::Result<(Vec<u8>, Option<String>)> {
    let local = paths.pending_kp(member_id);
    if local.exists() {
        return Ok((std::fs::read(&local)?, None));
    }
    let branch = format!("welcome/{}", member_id);
    if super::has_origin(root) {
        let _ = git::git_run(root, &["fetch", "origin", &format!("refs/heads/{}:refs/remotes/origin/{}", branch, branch)]);
    }
    let rel = format!(".mlsgit/pending/{}.kp", member_id);
    let kp = git::show_rev_blob(root, &format!("origin/{}", branch), &rel)
        .or_else(|_| git::show_rev_blob(root, &branch, &rel))
        .map_err(|_| anyhow::anyhow!("no pending KeyPackage found for '{}'", member_id))?;
    Ok((kp, Some(branch)))
}

fn push_welcome_to_branch(
    root: &Path,
    paths: &MlsGitPaths,
    member_id: &str,
    welcome_bytes: &[u8],
    branch: &str,
) -> anyhow::Result<()> {
    let wt_dir = paths.local_dir().join("tmp-welcome-wt");
    let _ = git::git_run(root, &["worktree", "remove", "--force", &wt_dir.to_string_lossy()]);
    let _ = std::fs::remove_dir_all(&wt_dir);

    let start_ref = if git::git_run(root, &["rev-parse", "--verify", &format!("origin/{}", branch)]).is_ok() {
        format!("origin/{}", branch)
    } else {
        branch.to_string()
    };
    let no_filter = [
        "-c", "filter.mlsgit.required=false",
        "-c", "filter.mlsgit.process=",
        "-c", "filter.mlsgit.clean=cat",
        "-c", "filter.mlsgit.smudge=cat",
    ];
    let mut add_args = no_filter.to_vec();
    let wt_str = wt_dir.to_string_lossy().to_string();
    add_args.extend(["worktree", "add", "--detach", &wt_str, &start_ref]);
    git::git_run(root, &add_args)?;

    let res = (|| -> anyhow::Result<()> {
        let wt_paths = MlsGitPaths::new(&wt_dir);
        std::fs::create_dir_all(wt_paths.welcome_dir())?;
        std::fs::write(wt_paths.welcome_file(member_id), welcome_bytes)?;
        let rel = format!(".mlsgit/welcome/{}.mls", member_id);
        let mut a = no_filter.to_vec();
        a.extend(["add", &rel]);
        git::git_run(&wt_dir, &a)?;
        let msg = format!("mlsgit: welcome {}", member_id);
        let mut c = no_filter.to_vec();
        c.extend(["commit", "--no-verify", "--no-gpg-sign", "-m", &msg]);
        git::git_run(&wt_dir, &c)?;
        if super::has_origin(root) {
            git::git_run(&wt_dir, &["push", "origin", &format!("HEAD:refs/heads/{}", branch)])?;
        } else {
            git::git_run(&wt_dir, &["branch", "-f", branch, "HEAD"])?;
        }
        Ok(())
    })();

    let _ = git::git_run(root, &["worktree", "remove", "--force", &wt_str]);
    let _ = std::fs::remove_dir_all(&wt_dir);
    res
}

fn load_active_member_ids(paths: &MlsGitPaths) -> HashSet<String> {
    (|| -> Option<HashSet<String>> {
        let gid = RepoConfig::read(&paths.config_toml()).ok()?.group_id_bytes().ok()?;
        let id = LocalIdentity::read(&paths.identity_toml()).ok()?;
        let sk = keychain::resolve_storage_key(&id).ok()?;
        let p = SqliteProvider::open(&paths.mls_sqlite(), &sk).ok()?;
        let g = mls::load_group(&p, &gid).ok()?;
        Some(mls::roster(&g).ok()?.into_iter().map(|m| m.member_id).collect())
    })()
    .unwrap_or_default()
}

fn awaiting_join_ids(root: &Path, paths: &MlsGitPaths) -> HashSet<String> {
    let mut ids = HashSet::new();
    if let Ok(refs) = git::git_run(root, &["for-each-ref", "--format=%(refname:short)", "refs/remotes/origin/welcome/"]) {
        for r in refs.lines().map(str::trim) {
            if let Some(id) = r.strip_prefix("origin/welcome/") {
                ids.insert(id.to_string());
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(paths.welcome_dir()) {
        for entry in entries.flatten() {
            if let Some(id) = entry.file_name().to_string_lossy().strip_suffix(".mls") {
                ids.insert(id.to_string());
            }
        }
    }
    ids
}

fn ensure_gitignore(path: &Path) -> anyhow::Result<()> {
    let mut content = if path.exists() { std::fs::read_to_string(path)? } else { String::new() };
    if !content.contains(".git/mlsgit/") {
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(".git/mlsgit/\n");
    }
    std::fs::write(path, content)?;
    Ok(())
}
