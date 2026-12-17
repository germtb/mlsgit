use anyhow::{ensure, Context};
use std::collections::{BTreeMap, HashSet};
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

use super::{EpochMutation, Roster, Change};
use crate::archive::ArchivedMember;

/// Initialize mlsgit at epoch 0 on `refs/mlsgit/epoch`, migrating any pre-existing tracked files in the index.
pub fn init(root: &Path, name: &str) -> anyhow::Result<()> {
    if MlsGitPaths::new(root).mlsgit_dir().try_exists()?
        || epoch_log::resolve_ref(root, super::publication::LOG).is_some()
    {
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
    let roster = Roster::next(None, &member_id, Change::Put(vec![ArchivedMember {
        member_id: member_id.clone(), name: name.into(), signature_key: keys.to_public_vec(),
    }]))?;

    let mut config = RepoConfig::new(&group_id);
    // Write genesis control-plane commit C_0 on `refs/mlsgit/epoch` and pin its OID in `.mlsgit/config.toml`!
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
        None,
        None,
        None,
    )?;
    let mut init_journal = std::collections::BTreeMap::new();
    init_journal.insert(epoch, epoch_secret.clone());
    epoch_log::persist_epoch_secrets_journal(&paths, &storage_key, &init_journal)?;
    let pub_key_bytes = keys.to_public_vec();
    // Explicitly flush & check errors on MLSE3 store BEFORE spawning git filter subprocesses.
    provider.flush_live(&group, &config.genesis_oid)?;
    drop(group);
    drop(provider);

    LocalIdentity {
        member_id: member_id.clone(),
        name: name.to_string(),
        group_id: config.group_id.clone(),
        genesis_oid: config.genesis_oid.clone(),
        public_key: B64.encode(&pub_key_bytes),
        keychain_account,
        evicted_at_epoch: None,
    }
    .write(&paths.identity_toml())?;
    paths.pin_local_group_id(&config.group_id)?;

    // Publish the initialization marker only after all private state is durable.
    std::fs::create_dir(paths.mlsgit_dir())?;
    config.write(&paths.config_toml())?;
    git::git_run(
        root,
        &[
            "update-ref",
            super::publication::LOG,
            &config.genesis_oid,
            "",
        ],
    )?;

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
    if !paths.identity_toml().try_exists()? {
        let name = name.ok_or_else(|| anyhow::anyhow!("--name is required for initial join"))?;
        join_phase1(root, &paths, name)
    } else {
        let identity = LocalIdentity::read(&paths.identity_toml())?;
        // Allow previously evicted/removed members to cleanly re-join with `--name`!
        if identity.evicted_at_epoch.is_some() {
            let name = name.ok_or_else(|| {
                anyhow::anyhow!("you were removed from this group; pass `--name <name>` to request re-joining")
            })?;
            let _ = std::fs::remove_file(paths.mls_sqlite());
            let _ = std::fs::remove_file(paths.identity_toml());
            return join_phase1(root, &paths, name);
        }
        if !identity.group_id.is_empty() {
            if paths.attaching().try_exists()? || !paths.gpg_wrapper().exists() {
                return super::session::attach(root);
            }
            anyhow::bail!("you are already a member of this group");
        }
        let request = paths.state_dir().join("enrolling");
        if request.try_exists()? {
            let bytes = std::fs::read(&request)?;
            return commit_request(root, &paths, &identity.member_id, &identity.name, &bytes);
        }
        join_phase2(root, &paths, identity, expect_member_fp)
    }
}

fn join_phase1(root: &Path, paths: &MlsGitPaths, name: &str) -> anyhow::Result<()> {
    std::fs::create_dir_all(paths.state_dir())?;
    let lock = std::fs::OpenOptions::new().create(true).write(true).open(paths.sync_lock())?;
    lock.lock()?;
    anyhow::ensure!(!paths.identity_toml().try_exists()?, "enrollment already started");
    let request = paths.state_dir().join("enrolling");
    if paths.mls_sqlite().try_exists()? {
        anyhow::ensure!(request.try_exists()?, "refusing to replace an existing MLS store");
        crate::paths::remove_durable(&paths.mls_sqlite())?;
    }
    crate::paths::write_file_0600(&request, &[])?;
    // Keep the old journal isolated from a replacement identity.
    for name in ["epoch_secrets.enc", "epoch_secrets.d"] {
        let path = paths.state_dir().join(name);
        if path.try_exists()? {
            std::fs::rename(&path, path.with_extension(generate_member_id()))?;
            crate::paths::sync_parent(&path)?;
        }
    }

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
    crate::paths::write_file_0600(&request, &kp_bytes)?;

    LocalIdentity {
        member_id: member_id.clone(),
        name: name.to_string(),
        group_id: String::new(),
        genesis_oid: String::new(),
        public_key: B64.encode(&pub_key_bytes),
        keychain_account,
        evicted_at_epoch: None,
    }
    .write(&paths.identity_toml())?;

    commit_request(root, paths, &member_id, name, &kp_bytes)
}

fn commit_request(
    root: &Path,
    paths: &MlsGitPaths,
    member_id: &str,
    name: &str,
    kp_bytes: &[u8],
) -> anyhow::Result<()> {
    let branch = format!("welcome/{member_id}");
    if git::get_current_branch(root)? != branch {
        git::git_run(root, &["checkout", "-b", &branch])?;
    }
    let file = format!(".mlsgit/pending/{member_id}.kp");
    if git::show_rev_blob(root, "HEAD", &file).as_deref().ok() != Some(kp_bytes) {
        std::fs::create_dir_all(paths.pending_dir())?;
        crate::paths::write_file_0600(&paths.pending_kp(member_id), kp_bytes)?;
        git::git_run(root, &["add", "-f", &file])?;
        git::git_run(
            root,
            &[
                "commit",
                "--no-verify",
                "--no-gpg-sign",
                "-m",
                &format!("mlsgit: join request for {name}"),
                "--",
                &file,
            ],
        )?;
    }
    crate::paths::remove_durable(&paths.state_dir().join("enrolling"))?;
    let fp = short_fingerprint(kp_bytes);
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
    // Guard against silently discarding uncommitted edits during checkout attachment.
    if !git::git_run(root, &["status", "--porcelain", "--untracked-files=no"])?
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
        git::git_run(root, &["fetch", "--prune", "origin"])?;
        super::publication::refresh(root, &super::publication::origin(root)?, true)?;
    }

    let genesis = Some(config.genesis_oid.as_str()).filter(|s| !s.is_empty());
    let (welcomed_epoch, welcome_bytes) =
        epoch_log::find_welcome_for_member(root, &config_gid, genesis, &member_id)?;
    let storage_key = keychain::resolve_storage_key(&identity)?;

    let db_bak = paths.state_dir().join("mls.sqlite.join.bak");
    // Preserve an existing `mls.sqlite.join.bak` if a prior `join_phase2` was SIGKILLed after
    // flushing `mls.sqlite` and before writing `identity.toml` (never overwrite with consumed KP DB!).
    if db_bak.try_exists()? {
        epoch_log::atomic_copy_0600(&db_bak, &paths.mls_sqlite())?;
        if paths.attaching().try_exists()? {
            crate::paths::remove_durable(&paths.attaching())?;
        }
    } else {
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
    let resolved = match epoch_log::sync_and_resolve_archive(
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
    let ladder_check_res = (|| -> anyhow::Result<&str> {
        let (tip, meta) = resolved.chain.last().ok_or_else(|| anyhow::anyhow!("missing MLS epoch"))?;
        anyhow::ensure!(epoch_log::latest_epoch_ref(root).as_ref() == Some(tip), "epoch advanced during join; retry");
        if let Err(code) = crate::protocol::verify_join_decision(
            meta.epoch,
            group.epoch().as_u64(),
            welcome_sender_signed_meta,
            !config.genesis_oid.is_empty(),
            &chain_genesis_hash,
            &config_genesis_hash,
            resolved.public_rungs as u64,
        ) {
            let reason = match code {
                1 => "Welcome epoch does not match refs/mlsgit/epoch commit",
                2 => "refs/mlsgit/epoch commit was NOT signed by the authenticated Welcome sender (possible server hijack!)",
                3 => "refs/mlsgit/epoch genesis does not match .mlsgit/config.toml genesis_oid",
                _ => "incomplete or poisoned prev_key.enc backward ladder during join",
            };
            anyhow::bail!("Join rejected: {}", reason);
        }
        Ok(tip)
    })();
    let tip = match ladder_check_res {
        Ok(tip) => tip,
        Err(err) => {
            drop(group);
            drop(provider);
            restore_join_bak();
            return Err(err);
        }
    };

    let epoch = group.epoch().as_u64();
    let member_count = group.members().count();
    let main_branch = git::get_main_branch(root)?;
    let remote_main = format!("refs/remotes/origin/{main_branch}");

    // Keep `db_bak` and previous `identity` intact until `origin/<main>` verification succeeds
    // so any verification error restores the unconsumed KeyPackage cleanly for retry!
    let prev_identity = identity.clone();
    identity.group_id = config.group_id.clone();
    identity.genesis_oid = config.genesis_oid.clone();
    provider.flush_live(&group, tip)?;
    drop(group);
    drop(provider);
    let target = epoch_log::resolve_ref(root, &remote_main)
        .ok_or_else(|| anyhow::anyhow!("missing published default branch"))?;
    super::session::record_attachment(paths, &main_branch, &target)?;
    paths.pin_local_group_id(&config.group_id)?;
    identity.write(&paths.identity_toml())?;
    let name = format!("refs/heads/{main_branch}");
    if let Err(err) = super::session::verify_join_history(root, &target, &name) {
        prev_identity.write(&paths.identity_toml())?;
        crate::paths::remove_durable(&paths.attaching())?;
        restore_join_bak();
        let _ = std::fs::remove_file(paths.local_group_id_pin());
        return Err(err);
    }
    crate::paths::remove_durable(&db_bak)?;
    super::session::materialize(paths, &main_branch, &target)?;

    let _ = git::git_run(root, &["branch", "-D", &welcome_branch]);
    if super::has_origin(root) {
        git::delete_remote_branch(root, &welcome_branch);
    }

    super::integrity::verify(root)?;

    println!("Successfully joined group!");
    println!("  Member ID: {}", member_id);
    println!("  Epoch:     {}", epoch);
    println!("  Members:   {}", member_count);
    Ok(())
}

/// Check pins in argument order, then publish one canonical Add batch.
pub fn welcome(root: &Path, ids: &[String], pins: &[String]) -> anyhow::Result<()> {
    ensure!(!ids.is_empty() && (pins.is_empty() || pins.len() == ids.len()), "provide one --expect-fp per member or none");
    let paths = MlsGitPaths::new(root);
    let mut requests = BTreeMap::new();
    for (i, id) in ids.iter().enumerate() {
        ensure!(!id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'), "invalid member ID");
        ensure!(requests.insert(id, i).is_none(), "duplicate member ID");
    }
    let remote = super::has_origin(root) && ids.iter().any(|id| !paths.pending_kp(id).exists());
    if remote { fetch_requests(root)?; }
    let mut objects = git::ObjectReader::open(root)?;
    let mut pending = Vec::new();
    for (id, i) in requests {
        let bytes = if paths.pending_kp(id).try_exists()? {
            std::fs::read(paths.pending_kp(id))?
        } else {
            let branch = if remote { "refs/remotes/origin" } else { "refs/heads" };
            objects.blob(root, &format!("{branch}/welcome/{id}"), &format!(".mlsgit/pending/{id}.kp"))?
                .with_context(|| format!("no pending KeyPackage found for '{id}'"))?
        };
        let fp = short_fingerprint(&bytes);
        if let Some(pin) = pins.get(i) {
            ensure!(fp.eq_ignore_ascii_case(pin.trim()), "KeyPackage fingerprint mismatch for '{id}': fetched '{fp}', expected '{pin}'");
        } else {
            eprintln!("mlsgit warning: TOFU welcome without --expect-fp for '{id}'; verify '{fp}' out-of-band");
        }
        pending.push((id, bytes, fp));
    }
    objects.finish()?;
    let (epoch, own_pk, names) = super::advance_epoch(root, |provider, group, keys, _, history| {
        let mut packages = Vec::new();
        let mut members = Vec::new();
        for (id, bytes, _) in &pending {
            let (kp, cred) = mls::parse_key_package(provider, bytes)?;
            ensure!(&cred.member_id == *id, "KeyPackage member_id mismatch for '{id}'");
            ensure!(history.epoch_meta.roster.get(id)?.is_none(), "member already active");
            let signature_key = kp.leaf_node().signature_key().as_slice().to_vec();
            let seen = history.index.seen(id, &signature_key)?;
            ensure!(crate::protocol::validate_key_never_resurrected(&[seen, false, true]), "KeyPackage rejected: signing key for '{id}' is retired");
            members.push(ArchivedMember { member_id: cred.member_id, name: cred.name, signature_key });
            packages.push(kp);
        }
        let (commit_mls, welcome, new_epoch) = mls::add_checked(provider, group, keys, &packages)?;
        let extra = members.iter().map(|m| m.name.clone()).collect::<Vec<_>>();
        Ok(EpochMutation { commit_mls, new_epoch, welcome_mls: Some(welcome), change: Change::Put(members), extra })
    })?;
    for ((id, bytes, fp), name) in pending.into_iter().zip(names) {
        let path = paths.pending_kp(id);
        if std::fs::read(&path).as_ref().ok() == Some(&bytes) { let _ = std::fs::remove_file(path); }
        println!("Welcomed '{name}' ({id})\n  Member KP fp:  {fp}");
    }
    println!("  Your key fp:   {}", short_fingerprint(&own_pk));
    println!("  New epoch:     {epoch} (pushed atomically on {EPOCH_REF})");
    Ok(())
}

/// Resolve every target against the same predecessor and walk the private tree once.
pub fn remove(root: &Path, ids: &[String]) -> anyhow::Result<()> {
    ensure!(!ids.is_empty(), "empty removal");
    let (epoch, _, targets) = super::advance_epoch(root, |provider, group, keys, _, history| {
        let mut targets = BTreeMap::new();
        for id in ids {
            let m = history.epoch_meta.roster.get(id)?.with_context(|| format!("member '{id}' not found in MLS roster"))?;
            ensure!(targets.insert(id, m).is_none(), "duplicate member ID");
        }
        let mut leaves = Vec::new();
        for leaf in group.members() {
            let id = MemberCredential::from_credential(&leaf.credential)?.member_id;
            if let Some(m) = targets.get(&id) {
                ensure!(leaf.index != group.own_leaf_index(), "cannot remove yourself from the group");
                ensure!(leaf.signature_key == m.signature_key, "wrong MLS leaf");
                leaves.push(leaf.index);
            }
        }
        ensure!(leaves.len() == ids.len(), "missing MLS leaf");
        let (commit_mls, new_epoch) = mls::remove_members(provider, group, keys, &leaves)?;
        let change = Change::Remove(targets.keys().map(|id| (*id).clone()).collect());
        Ok(EpochMutation { commit_mls, new_epoch, welcome_mls: None, change, extra: targets })
    })?;
    for (id, m) in targets { println!("Removed '{}' ({id})", m.name); }
    println!("  New epoch: {epoch}");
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
    let (new_epoch, _, new_fp) =
        super::advance_epoch(root, |provider, group, keys, _, _| {
            let (commit_mls, new_epoch, new_pub) =
                mls::self_update_with_new_signer(provider, group, keys, &cred)?;
            let fp = short_fingerprint(&new_pub);
            Ok(EpochMutation {
                commit_mls,
                new_epoch,
                welcome_mls: None,
                change: Change::Put(vec![ArchivedMember { member_id: cred.member_id, name: cred.name, signature_key: new_pub }]),
                extra: fp,
            })
        })?;
    println!("Rotated HPKE leaf key and Ed25519 signing key (full PCS)");
    println!("  New epoch:   {}", new_epoch);
    println!("  New key fp:  {}", new_fp);
    Ok(())
}

#[derive(Serialize)]
struct PendingEntryJson {
    member_id: String,
    name: String,
    fingerprint: String,
    status: &'static str,
    source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch: Option<String>,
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
    pending: Vec<PendingEntryJson>,
}

/// List active members from the authenticated OpenMLS roster AND pending/welcomed join requests
/// with KeyPackage fingerprints (replacing the separate `review` command).
pub fn ls(root: &Path, json: bool) -> anyhow::Result<()> {
    let st = super::RepoSession::open(root)?;
    let p = SqliteProvider::open_readonly_memory(&st.paths.mls_sqlite(), &st.storage_key)?;
    let group = mls::load_group(&p, &st.group_id)?;
    let epoch = group.epoch().as_u64();
    let roster = mls::roster(&group)?;
    let active_ids: HashSet<String> = roster.iter().map(|m| m.member_id.clone()).collect();
    let pending = collect_pending_requests(root, &st.paths, &active_ids)?;
    let awaiting: HashSet<&str> = pending.iter().map(|p| p.member_id.as_str()).collect();

    let members: Vec<LsMemberJson> = roster
        .into_iter()
        .map(|m| LsMemberJson {
            is_self: m.member_id == st.identity.member_id,
            awaiting_join: awaiting.contains(m.member_id.as_str()),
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
                pending,
            })?
        );
        return Ok(());
    }

    println!("Group {} (epoch {}):", st.config.group_id, epoch);
    for m in &members {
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
    if !pending.is_empty() {
        println!("Pending join requests:");
        for e in &pending {
            let status_label = if e.status == "welcomed" {
                "welcomed — awaiting join"
            } else {
                "pending"
            };
            match &e.branch {
                Some(b) => println!(
                    "  {} - {} ({}, branch {})\n    fingerprint: {}",
                    e.member_id, e.name, status_label, b, e.fingerprint
                ),
                None => println!(
                    "  {} - {} ({}, local)\n    fingerprint: {}",
                    e.member_id, e.name, status_label, e.fingerprint
                ),
            }
        }
    }
    Ok(())
}

// --- Helpers ---

fn collect_pending_requests(
    root: &Path,
    paths: &MlsGitPaths,
    active_ids: &HashSet<String>,
) -> anyhow::Result<Vec<PendingEntryJson>> {
    let mut entries = Vec::new();
    if paths.pending_dir().exists() {
        for entry in std::fs::read_dir(paths.pending_dir())? {
            let p = entry?.path();
            if p.extension().and_then(|s| s.to_str()) == Some("kp") {
                let kp = std::fs::read(&p)?;
                let cred = mls::inspect_key_package(&kp)?;
                entries.push(PendingEntryJson {
                    status: if active_ids.contains(&cred.member_id) { "welcomed" } else { "pending" },
                    member_id: cred.member_id,
                    name: cred.name,
                    fingerprint: short_fingerprint(&kp),
                    source: "local",
                    branch: None,
                });
            }
        }
    }
    if super::has_origin(root) {
        let _ = fetch_requests(root);
    }
    if let Ok(refs) = git::git_run(
        root,
        &["for-each-ref", "--format=%(refname:short)", "refs/remotes/origin/welcome/"],
    ) {
        for r in refs.lines().map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(id) = r.strip_prefix("origin/welcome/") {
                if let Ok(kp) = git::show_rev_blob(root, r, &format!(".mlsgit/pending/{}.kp", id)) {
                    let cred = mls::inspect_key_package(&kp)?;
                    entries.push(PendingEntryJson {
                        status: if active_ids.contains(&cred.member_id) { "welcomed" } else { "pending" },
                        member_id: cred.member_id,
                        name: cred.name,
                        fingerprint: short_fingerprint(&kp),
                        source: "remote",
                        branch: Some(format!("welcome/{}", id)),
                    });
                }
            }
        }
    }
    Ok(entries)
}

fn fetch_requests(root: &Path) -> anyhow::Result<String> {
    git::git_run(root, &["fetch", "--prune", "origin", "refs/heads/welcome/*:refs/remotes/origin/welcome/*"])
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
