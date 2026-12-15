use std::collections::HashSet;
use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Serialize;

use crate::config::{LocalIdentity, RepoConfig};
use crate::crypto::{generate_member_id, random_bytes, short_fingerprint};
use crate::delta;
use crate::epoch_log::{self, EPOCH_REF};
use crate::git;
use crate::keychain;
use crate::mls::{self, MemberCredential, SqliteProvider};
use crate::paths::MlsGitPaths;

use super::EpochMutation;

/// Initialize mlsgit at epoch 0 on `refs/mlsgit/epoch`, migrating any pre-existing tracked files in the index.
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
    let auth = mls::tree_hash(&group);
    let roster = super::snapshot_roster(&group)?;

    let mut config = RepoConfig::new(&group_id);
    // Write genesis control-plane commit C_0 on `refs/mlsgit/epoch` and pin its OID in `.mlsgit/config.toml`!
    let init_checkpoints = super::integrity::snapshot_verified_checkpoints(root, None, &group_id);
    config.genesis_oid = epoch_log::build_and_write_epoch_commit(
        root,
        None,
        &group_id,
        epoch,
        &[],
        &auth,
        &epoch_secret,
        &member_id,
        &keys,
        roster,
        init_checkpoints,
        None,
        None,
        None,
    )?;
    let mut init_journal = std::collections::BTreeMap::new();
    init_journal.insert(epoch, epoch_secret.clone());
    epoch_log::persist_epoch_secrets_journal(&paths, &storage_key, &init_journal)?;
    let pub_key_bytes = keys.to_public_vec();
    // Explicitly flush & check errors on MLSE3 store BEFORE spawning git filter subprocesses.
    provider.flush()?;
    drop(group);
    drop(provider);

    config.write(&paths.config_toml())?;

    LocalIdentity {
        member_id: member_id.clone(),
        name: name.to_string(),
        group_id: config.group_id.clone(),
        genesis_oid: config.genesis_oid.clone(),
        public_key: B64.encode(&pub_key_bytes),
        keychain_account,
        evicted_at_epoch: None,
        max_verified_epoch: epoch,
        last_verified_main_oid: String::new(),
    }
    .write(&paths.identity_toml())?;
    paths.pin_local_group_id(&config.group_id)?;

    // Preserve any existing user `.gitattributes` rules instead of truncating the file.
    {
        let existing = std::fs::read_to_string(paths.root_gitattributes()).unwrap_or_default();
        let mut out = existing;
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        for rule in [
            "* -text filter=mlsgit diff=mlsgit merge=mlsgit",
            ".gitattributes -filter !diff !merge",
            ".gitignore -filter !diff !merge",
            "**/.gitattributes -filter !diff !merge",
            "**/.gitignore -filter !diff !merge",
        ] {
            if !out.lines().any(|l| l.trim() == rule) {
                out.push_str(rule);
                out.push('\n');
            }
        }
        std::fs::write(paths.root_gitattributes(), out)?;
    }
    std::fs::write(paths.mlsgit_gitattributes(), "* -filter !diff !merge\n")?;
    std::fs::write(
        paths.mlsgit_dir().join("README.md"),
        "# Encrypted Repository (mlsgit)\n\n\
         This repository's content files are end-to-end encrypted with `mlsgit` (OpenMLS + SGitChar).\n\
         To join this repository:\n\n\
         ```sh\n\
         mlsgit join --name <your-name>\n\
         git push -u origin welcome/<your-member-id>\n\
         # Ask an existing member to approve with: mlsgit welcome <your-member-id> --expect-fp <your-kp-fp>\n\
         mlsgit join --expect-member-fp <welcomer-fp>\n\
         ```\n\n\
         Already joined on this machine? Run `mlsgit join`.\n\
         Check current state anytime with `mlsgit status`.\n",
    )?;
    ensure_gitignore(&paths.gitignore())?;

    let binary = git::resolve_binary()?;
    git::install_git_config(root, &binary)?;
    git::install_hooks(root, &binary)?;

    let all_tracked = git::ls_index_all(root)?;
    // Reject symlinks (`120000`) and submodules (`160000`) UP FRONT before mutating the index!
    for f in &all_tracked {
        if git::is_content_file(f) {
            let mode = git::index_file_mode(root, f)?;
            if mode != "100644" && mode != "100755" {
                anyhow::bail!(
                    "mlsgit init does not support tracked {} '{}' (mode {}); remove or untrack it first",
                    if mode == "120000" { "symlink" } else { "submodule/special entry" },
                    f,
                    mode
                );
            }
        }
    }
    let mut migrated = 0usize;
    let mut plaintext_meta = Vec::new();
    for f in &all_tracked {
        if git::is_content_file(f) {
            // Read the STAGED Git index blob (never unstaged working-tree drafts!) so partial staging is preserved.
            if let Ok(plaintext) = git::show_index_blob(root, f) {
                let ct = delta::encrypt_full(&plaintext, &epoch_secret, &group_id, f, epoch)?;
                let oid = git::hash_object_write(root, ct.as_bytes())?;
                let mode = git::index_file_mode(root, f)?;
                git::git_run(
                    root,
                    &["update-index", "--cacheinfo", &format!("{},{},{}", mode, oid, f)],
                )?;
                migrated += 1;
            }
        } else if !f.starts_with(".mlsgit/") {
            plaintext_meta.push(f.as_str());
        }
    }

    println!("Initialized mlsgit for '{}'", name);
    println!("  Member ID:   {}", member_id);
    println!("  Fingerprint: {}", short_fingerprint(&pub_key_bytes));
    println!("  Group ID:    {}", config.group_id);
    println!("  Epoch:       {} (control plane: {})", epoch, EPOCH_REF);
    if migrated > 0 {
        println!("  Migrated:    {} existing tracked file(s) encrypted in Git index", migrated);
    }
    if !plaintext_meta.is_empty() {
        println!(
            "  Note:        {} metadata file(s) stay plaintext by design ({})",
            plaintext_meta.len(),
            plaintext_meta.join(", ")
        );
    }
    println!();
    println!("Next steps:");
    println!("  1. git add .mlsgit .gitattributes .gitignore");
    println!("  2. git commit -m 'init mlsgit'");
    println!("  3. Standard git add/commit/push now encrypt and sign automatically (use `mlsgit log` for decrypted commit messages).");
    Ok(())
}

/// Join an mlsgit repository (Phase 1: publish KeyPackage; Phase 2: join from `refs/mlsgit/epoch`; auto-attaches same-machine re-clones).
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
        // Allow previously evicted/removed members to cleanly re-join with `--name`!
        // Also remove the old `epoch_secrets.enc` (encrypted under the discarded identity's key).
        if identity.evicted_at_epoch.is_some() {
            let name = name.ok_or_else(|| {
                anyhow::anyhow!("you were removed from this group; pass `--name <name>` to request re-joining")
            })?;
            let _ = std::fs::remove_file(paths.mls_sqlite());
            let _ = std::fs::remove_file(paths.identity_toml());
            let _ = std::fs::remove_file(paths.state_dir().join("epoch_secrets.enc"));
            return join_phase1(root, &paths, name);
        }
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
    // Clear any stale journal from an earlier discarded identity before creating a fresh StorageKey.
    let _ = std::fs::remove_file(paths.state_dir().join("epoch_secrets.enc"));

    let member_id = generate_member_id();
    let cred = MemberCredential {
        member_id: member_id.clone(),
        name: name.to_string(),
    };
    let (keychain_account, storage_key) = keychain::create_and_store_key()?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let keys = mls::generate_signing_keys(&provider)?;
    let kp_bytes = mls::generate_key_package(&provider, &keys, &cred)?;
    let pub_key_bytes = keys.to_public_vec();
    provider.flush()?;
    drop(provider);

    LocalIdentity {
        member_id: member_id.clone(),
        name: name.to_string(),
        group_id: String::new(),
        genesis_oid: String::new(),
        public_key: B64.encode(&pub_key_bytes),
        keychain_account,
        evicted_at_epoch: None,
        max_verified_epoch: 0,
        last_verified_main_oid: String::new(),
    }
    .write(&paths.identity_toml())?;

    let branch = format!("welcome/{}", member_id);
    git::git_run(root, &["checkout", "-b", &branch])?;
    std::fs::write(paths.pending_kp(&member_id), &kp_bytes)?;
    git::git_run(root, &["add", "-f", &format!(".mlsgit/pending/{}.kp", member_id)])?;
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

    let fp = short_fingerprint(&kp_bytes);
    println!("Join request created for '{}'", name);
    println!("  Member ID:   {}", member_id);
    println!("  Branch:      {}", branch);
    println!("  Fingerprint: {}", fp);
    println!();
    println!("Next steps:");
    println!("  1. git push -u origin {}", branch);
    println!("  2. Share your fingerprint with an existing member and ask them to run:");
    println!("     mlsgit welcome {} --expect-fp {}", member_id, fp);
    println!("  3. Once welcomed, run: mlsgit join --expect-member-fp <welcomer-fp>");
    Ok(())
}

fn join_phase2(
    root: &Path,
    paths: &MlsGitPaths,
    mut identity: LocalIdentity,
    expect_member_fp: Option<&str>,
) -> anyhow::Result<()> {
    // Guard against silently discarding uncommitted edits during final `recheckout_content_files`.
    if !git::git_run(root, &["status", "--porcelain", "--untracked-files=no"])
        .unwrap_or_default()
        .trim()
        .is_empty()
    {
        anyhow::bail!(
            "working tree has uncommitted changes; commit or stash them before completing `mlsgit join`"
        );
    }
    let member_id = identity.member_id.clone();
    let welcome_branch = format!("welcome/{}", member_id);

    let config = RepoConfig::read(&paths.config_toml())?;
    let config_gid = config.group_id_bytes()?;

    if super::has_origin(root) {
        let _ = git::git_run(root, &["fetch", "--prune", "origin"]);
        epoch_log::fetch_epoch_ref(root);
    }

    let genesis = Some(config.genesis_oid.as_str()).filter(|s| !s.is_empty());
    let (welcomed_epoch, welcome_bytes) =
        epoch_log::find_welcome_for_member(root, &config_gid, genesis, &member_id)?;
    let storage_key = keychain::resolve_storage_key(&identity)?;

    let db_bak = paths.state_dir().join("mls.sqlite.join.bak");
    // Preserve an existing `mls.sqlite.join.bak` if a prior `join_phase2` was SIGKILLed after
    // flushing `mls.sqlite` and before writing `identity.toml` (never overwrite with consumed KP DB!).
    if !db_bak.exists() {
        epoch_log::atomic_copy_0600(&paths.mls_sqlite(), &db_bak)?;
    }
    let restore_join_bak = || {
        if epoch_log::atomic_copy_0600(&db_bak, &paths.mls_sqlite()).is_ok() {
            let _ = std::fs::remove_file(&db_bak);
        }
    };
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let (mut group, welcome_sender) = match mls::join_from_welcome(&provider, &welcome_bytes) {
        Ok(v) => v,
        Err(e) => {
            drop(provider);
            restore_join_bak();
            return Err(e);
        }
    };

    // Pin `--expect-member-fp` strictly against the authenticated `welcome_sender` who signed GroupInfo.
    if let Some(expected_fp) = expect_member_fp {
        let sender_fp = short_fingerprint(&welcome_sender.signature_key);
        if !sender_fp.eq_ignore_ascii_case(expected_fp.trim()) {
            drop(group);
            drop(provider);
            restore_join_bak();
            anyhow::bail!(
                "Welcome rejected: GroupInfo was signed by '{}' ({}, fp {}), expected welcomer fp '{}'",
                welcome_sender.name,
                welcome_sender.member_id,
                sender_fp,
                expected_fp
            );
        }
    } else {
        eprintln!(
            "mlsgit warning: --expect-member-fp omitted (TOFU); verify welcomer '{}' fp {} out-of-band",
            welcome_sender.name,
            short_fingerprint(&welcome_sender.signature_key)
        );
    }
    if group.group_id().as_slice() != config_gid.as_slice() {
        drop(group);
        drop(provider);
        restore_join_bak();
        anyhow::bail!("Welcome group_id does not match .mlsgit/config.toml");
    }

    // Step 1: Verify Welcome sender & genesis anti-hijack BEFORE advancing OpenMLS.
    let group_epoch_at_welcome = group.epoch().as_u64();
    let welcome_auth_res = (|| -> anyhow::Result<(bool, [u8; 32], [u8; 32])> {
        let tip = epoch_log::latest_epoch_ref(root)
            .ok_or_else(|| anyhow::anyhow!("missing refs/mlsgit/epoch"))?;
        let chain = epoch_log::verify_epoch_chain(root, &tip, &config_gid, genesis)?;
        let welcome_sender_signed_meta = epoch_log::verify_epoch_signed_by_key(
            root,
            &chain,
            welcomed_epoch,
            &config_gid,
            &welcome_sender.member_id,
            &welcome_sender.signature_key,
        )
        .unwrap_or(false);
        let chain_genesis_hash: [u8; 32] = chain
            .first()
            .map(|(oid, _)| mlsgit_tcb::archive::hash_meta_bytes(oid.as_bytes()))
            .and_then(|v| v.try_into().ok())
            .unwrap_or([0u8; 32]);
        let config_genesis_hash: [u8; 32] =
            mlsgit_tcb::archive::hash_meta_bytes(config.genesis_oid.as_bytes())
                .try_into()
                .unwrap_or([0u8; 32]);
        if group_epoch_at_welcome != welcomed_epoch {
            anyhow::bail!(
                "Welcome epoch {} does not match refs/mlsgit/epoch commit epoch {}",
                group_epoch_at_welcome,
                welcomed_epoch
            );
        }
        if !welcome_sender_signed_meta {
            anyhow::bail!("Join rejected: refs/mlsgit/epoch commit was NOT signed by the authenticated Welcome sender (possible server hijack!)");
        }
        if config.genesis_oid.is_empty()
            || !crate::protocol::bytes_eq_32(&chain_genesis_hash, &config_genesis_hash)
        {
            anyhow::bail!("Join rejected: refs/mlsgit/epoch genesis does not match .mlsgit/config.toml genesis_oid");
        }
        Ok((welcome_sender_signed_meta, chain_genesis_hash, config_genesis_hash))
    })();
    let (welcome_sender_signed_meta, chain_genesis_hash, config_genesis_hash) = match welcome_auth_res {
        Ok(v) => v,
        Err(err) => {
            drop(group);
            drop(provider);
            restore_join_bak();
            return Err(err);
        }
    };
    // Step 2: Advance along any subsequent epochs AFTER `welcomed_epoch` BEFORE checking full
    // ladder coverage — so a self-healing repair commit pushed at `welcomed_epoch + 1` heals a
    // poisoned historical `prev_key.enc` for this joiner too!
    let (full_archive, tip_epoch) = match epoch_log::sync_and_resolve_archive(
        root,
        paths,
        &storage_key,
        &provider,
        &mut group,
        &config_gid,
        genesis,
    ) {
        Ok(v) => v,
        Err(err) => {
            drop(group);
            drop(provider);
            restore_join_bak();
            return Err(err);
        }
    };
    let ladder_check_res = (|| -> anyhow::Result<()> {
        let tip = epoch_log::latest_epoch_ref(root)
            .ok_or_else(|| anyhow::anyhow!("missing refs/mlsgit/epoch"))?;
        let chain = epoch_log::verify_epoch_chain(root, &tip, &config_gid, genesis)?;
        let live_secret = mls::export_epoch_secret(&provider, &group)?;
        let (_resolved, accepted_rungs) = epoch_log::unwrap_key_ladder_counted(
            root,
            &chain,
            tip_epoch,
            live_secret,
            &config_gid,
        )?;
        if let Err(code) = crate::protocol::verify_join_decision(
            tip_epoch,
            group.epoch().as_u64(),
            welcome_sender_signed_meta,
            !config.genesis_oid.is_empty(),
            &chain_genesis_hash,
            &config_genesis_hash,
            accepted_rungs as u64,
        ) {
            let reason = match code {
                1 => "Welcome epoch does not match refs/mlsgit/epoch commit",
                2 => "refs/mlsgit/epoch commit was NOT signed by the authenticated Welcome sender (possible server hijack!)",
                3 => "refs/mlsgit/epoch genesis does not match .mlsgit/config.toml genesis_oid",
                _ => "incomplete or poisoned prev_key.enc backward ladder during join",
            };
            anyhow::bail!("Join rejected: {}", reason);
        }
        Ok(())
    })();
    if let Err(err) = ladder_check_res {
        drop(group);
        drop(provider);
        restore_join_bak();
        return Err(err);
    }
    let _ = &full_archive;

    let epoch = group.epoch().as_u64();
    let member_count = mls::roster(&group)?.len();
    let main_branch = git::get_main_branch(root)?;
    let remote_main = format!("origin/{}", main_branch);

    // Keep `db_bak` and previous `identity` intact until `origin/<main>` verification succeeds
    // so any verification error restores the unconsumed KeyPackage cleanly for retry!
    let prev_identity = identity.clone();
    identity.group_id = config.group_id.clone();
    identity.genesis_oid = config.genesis_oid.clone();
    identity.write(&paths.identity_toml())?;
    paths.pin_local_group_id(&config.group_id)?;
    provider.flush()?;
    drop(group);
    drop(provider);

    let verify_main_res = (|| -> anyhow::Result<()> {
        if super::has_origin(root)
            && git::git_run(root, &["rev-parse", "--verify", &remote_main]).is_ok()
        {
            let canonical_main = format!("refs/heads/{}", main_branch);
            if let Ok(remote_main_oid) = git::git_run(root, &["rev-parse", "--verify", &remote_main]) {
                super::integrity::verify_branch_against_checkpoints(
                    root,
                    &canonical_main,
                    remote_main_oid.trim(),
                )?;
            }
            // Verify full reachable mlsgit ancestry on `origin/<main>` before checking out (not just tip!).
            let all_main_shas: Vec<String> = git::git_run(root, &["rev-list", "--reverse", &remote_main])?
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            super::integrity::verify_commit_range(
                root,
                &all_main_shas,
                None,
                Some(&canonical_main),
                None,
                "join",
            )?;
            super::integrity::verify_revision_for_ref(root, &remote_main, Some(&canonical_main), false, false)?;
        }
        Ok(())
    })();
    if let Err(err) = verify_main_res {
        if epoch_log::atomic_copy_0600(&db_bak, &paths.mls_sqlite()).is_ok() {
            let _ = std::fs::remove_file(&db_bak);
        }
        let _ = prev_identity.write(&paths.identity_toml());
        let _ = std::fs::remove_file(paths.local_group_id_pin());
        return Err(err);
    }
    let _ = std::fs::remove_file(&db_bak);

    let binary = git::resolve_binary()?;
    git::install_git_config(root, &binary)?;
    git::install_hooks(root, &binary)?;
    if git::get_current_branch(root)? != main_branch {
        git::git_run(root, &["checkout", &main_branch])?;
    }
    if super::has_origin(root)
        && git::git_run(root, &["rev-parse", "--verify", &remote_main]).is_ok()
    {
        git::git_run(root, &["merge", "--ff-only", &remote_main])?;
    }

    let _ = git::git_run(root, &["branch", "-D", &welcome_branch]);
    if super::has_origin(root) {
        git::delete_remote_branch(root, &welcome_branch);
    }

    git::recheckout_content_files(root)?;
    super::integrity::verify(root)?;

    println!("Successfully joined group!");
    println!("  Member ID: {}", member_id);
    println!("  Epoch:     {}", epoch);
    println!("  Members:   {}", member_count);
    Ok(())
}

/// Approve a pending member's KeyPackage and deliver Welcome atomically on `refs/mlsgit/epoch`.
pub fn welcome(root: &Path, member_id: &str, expect_fp: Option<&str>) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let kp_bytes = fetch_pending_kp(root, &paths, member_id)?;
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
    } else {
        eprintln!(
            "mlsgit warning: TOFU welcome without --expect-fp — verify member KeyPackage fingerprint '{}' out-of-band before trusting!",
            kp_fp
        );
    }
    let preview = mls::inspect_key_package(&kp_bytes)?;
    if preview.member_id != member_id {
        anyhow::bail!(
            "KeyPackage member_id '{}' does not match '{}'",
            preview.member_id,
            member_id
        );
    }

    let mid = member_id.to_string();
    let (new_epoch, _secret, own_pk, ()) =
        super::advance_epoch(root, |provider, group, keys, paths, gid| {
            let (kp, _) = mls::parse_key_package(provider, &kp_bytes)?;
            // Reject welcoming any previously retired `(member_id, signature_key)` pair (matches
            // Lean-verified `validate_key_never_resurrected` in `verify_epoch_chain`!).
            let kp_sig_key = kp.leaf_node().signature_key().as_slice();
            if let Some(tip) = epoch_log::latest_epoch_ref(root) {
                let gen = RepoConfig::read(&paths.config_toml())
                    .ok()
                    .and_then(|c| (!c.genesis_oid.is_empty()).then_some(c.genesis_oid));
                if let Ok(chain) = epoch_log::verify_epoch_chain(root, &tip, gid, gen.as_deref()) {
                    let mut timeline: Vec<bool> = chain
                        .iter()
                        .map(|(_, m)| {
                            m.roster.iter().any(|r| {
                                r.member_id == mid && r.signature_key.as_slice() == kp_sig_key
                            })
                        })
                        .collect();
                    timeline.push(true);
                    if !crate::protocol::validate_key_never_resurrected(&timeline) {
                        anyhow::bail!(
                            "KeyPackage rejected: (member_id, signature_key) for '{}' was previously retired and cannot be resurrected",
                            mid
                        );
                    }
                }
            }
            let (commit_mls, welcome_mls, new_epoch) = mls::add_member(provider, group, keys, kp)?;
            let local_kp = paths.pending_kp(&mid);
            if local_kp.exists() {
                let _ = std::fs::remove_file(&local_kp);
            }
            Ok(EpochMutation {
                commit_mls,
                new_epoch,
                welcome_mls: Some(welcome_mls),
                welcomed_member_id: Some(mid),
                new_public_key: None,
                extra: (),
            })
        })?;

    println!("Welcomed '{}' ({})", preview.name, member_id);
    println!("  Member KP fp:  {}", kp_fp);
    println!("  Your key fp:   {}", short_fingerprint(&own_pk));
    println!("  New epoch:     {} (pushed atomically on {})", new_epoch, EPOCH_REF);
    Ok(())
}

/// Remove a member by immutable member_id, advancing `refs/mlsgit/epoch` via CAS.
pub fn remove(root: &Path, member_id: &str) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.member_id == member_id {
        anyhow::bail!("cannot remove yourself from the group");
    }

    let (new_epoch, _secret, _pk, target_name) =
        super::advance_epoch(root, |provider, group, keys, _, _| {
            let target = mls::roster(group)?
                .into_iter()
                .find(|m| m.member_id == member_id)
                .ok_or_else(|| anyhow::anyhow!("member '{}' not found in MLS roster", member_id))?;
            let (commit_mls, new_epoch) = mls::remove_member(provider, group, keys, target.index)?;
            Ok(EpochMutation {
                commit_mls,
                new_epoch,
                welcome_mls: None,
                welcomed_member_id: None,
                new_public_key: None,
                extra: target.name,
            })
        })?;

    println!("Removed '{}' ({})", target_name, member_id);
    println!("  New epoch: {}", new_epoch);
    Ok(())
}

/// Rotate BOTH the caller's HPKE leaf encryption key AND Ed25519 signing keypair (full PCS) on `refs/mlsgit/epoch`.
pub fn update(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    let cred = MemberCredential {
        member_id: identity.member_id,
        name: identity.name,
    };
    let (new_epoch, _, _, new_fp) =
        super::advance_epoch(root, |provider, group, keys, _, _| {
            let (commit_mls, new_epoch, new_pub) =
                mls::self_update_with_new_signer(provider, group, keys, &cred)?;
            let fp = short_fingerprint(&new_pub);
            Ok(EpochMutation {
                commit_mls,
                new_epoch,
                welcome_mls: None,
                welcomed_member_id: None,
                new_public_key: Some(new_pub),
                extra: fp,
            })
        })?;
    println!("Rotated HPKE leaf key and Ed25519 signing key (full PCS)");
    println!("  New epoch:   {}", new_epoch);
    println!("  New key fp:  {}", new_fp);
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
                let is_welcomed = active_ids.contains(&cred.member_id);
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
                    let is_welcomed = active_ids.contains(&cred.member_id);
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

fn fetch_pending_kp(root: &Path, paths: &MlsGitPaths, member_id: &str) -> anyhow::Result<Vec<u8>> {
    let local = paths.pending_kp(member_id);
    if local.exists() {
        return Ok(std::fs::read(&local)?);
    }
    let branch = format!("welcome/{}", member_id);
    if super::has_origin(root) {
        let _ = git::git_run(
            root,
            &["fetch", "origin", &format!("refs/heads/{}:refs/remotes/origin/{}", branch, branch)],
        );
    }
    let rel = format!(".mlsgit/pending/{}.kp", member_id);
    git::show_rev_blob(root, &format!("origin/{}", branch), &rel)
        .or_else(|_| git::show_rev_blob(root, &branch, &rel))
        .map_err(|_| anyhow::anyhow!("no pending KeyPackage found for '{}'", member_id))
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
        for r in refs.lines().map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(id) = r.strip_prefix("origin/welcome/") {
                ids.insert(id.to_string());
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(paths.pending_dir()) {
        for e in entries.flatten() {
            if let Some(stem) = e.path().file_stem().and_then(|s| s.to_str()) {
                ids.insert(stem.to_string());
            }
        }
    }
    ids
}

fn ensure_gitignore(path: &Path) -> anyhow::Result<()> {
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let entries = [".mlsgit/pending/", ".mlsgit/welcome/"];
    let mut additions = Vec::new();
    for entry in entries {
        if !existing.lines().any(|l| l.trim() == entry) {
            additions.push(entry);
        }
    }
    if !additions.is_empty() {
        let mut content = existing;
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        for a in additions {
            content.push_str(a);
            content.push('\n');
        }
        std::fs::write(path, content)?;
    }
    Ok(())
}
