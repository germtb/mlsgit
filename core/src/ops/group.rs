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

fn founder(root: &Path, name: &str) -> anyhow::Result<RepoConfig> {
    let group_id = random_bytes::<16>();
    let paths = MlsGitPaths::with_group_id(root, &group_id);
    paths.ensure_dirs()?;

    let member_id = generate_member_id();
    let cred = MemberCredential { member_id: member_id.clone(), name: name.to_string() };

    let (keychain_account, storage_key) = keychain::create_and_store_key()?;
    let lock = crate::paths::SyncLock::exclusive(&paths.sync_lock())?;
    let provider = SqliteProvider::open_locked(&paths.mls_sqlite(), &storage_key, &lock)?;
    let keys = mls::generate_signing_keys(&provider)?;
    let group = mls::create_group(&provider, &keys, &group_id, &cred)?;
    let epoch = group.epoch().as_u64();
    let epoch_secret = mls::export_epoch_secret(&provider, &group)?;
    let auth = mls::tree_hash(&group);
    let roster = Roster::next(
        None,
        &member_id,
        Change::Put(vec![ArchivedMember {
            member_id: member_id.clone(),
            name: name.into(),
            signature_key: keys.to_public_vec(),
        }]),
    )?;

    let mut config = RepoConfig::new(&group_id);
    // Build genesis without exposing either ref.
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
    Ok(config)
}

// The only index mutation is one Git transaction. A retry reuses the durable founder.
pub fn init(root: &Path, name: &str) -> anyhow::Result<()> {
    let local = MlsGitPaths::new(root);
    let marker = local.initializing();
    let resume = marker.try_exists()?;
    let log = super::publication::LOG;
    ensure!(
        resume
            || (!local.mlsgit_dir().try_exists()?
                && !local.local_group_id_pin().try_exists()?
                && [log, EPOCH_REF].iter().all(|r| epoch_log::resolve_ref(root, r).is_none())),
        "mlsgit is already initialized in this repository"
    );
    git::append_rules(&local.git_dir().join("info/attributes"), git::RULES)?;
    let attributes = git::append_rules(&local.root_gitattributes(), git::RULES)?;
    let ignore = git::append_rules(&local.gitignore(), &[".mlsgit/pending/", ".mlsgit/welcome/"])?;
    let binary = git::resolve_binary()?;
    let staged = || {
        git::git_run_bytes(
            root,
            &["ls-files", "-z", "--format=%(objectmode) %(stage) %(objectsize) %(objectname)%x09%(path)"],
        )
    };
    let snapshot = staged()?;
    let mut files = Vec::new();
    for row in std::str::from_utf8(&snapshot)?.split_terminator('\0') {
        let (info, path) = row.split_once('\t').context("invalid Git index entry")?;
        let mut parts = info.split_whitespace();
        let mode = parts.next().context("missing file mode")?;
        ensure!(git::is_regular_file_mode(mode), "mlsgit init does not support tracked symlinks or submodules: {path}");
        ensure!(parts.next() == Some("0"), "resolve index conflicts before initialization");
        if git::is_content_file(path) {
            let len: usize = parts.next().context("missing blob size")?.parse()?;
            ensure!(resume || len <= delta::MAX_FULL_BYTES, "{path} exceeds the 100 MiB encrypted Git blob limit");
            files.push((mode, parts.next().context("missing blob OID")?, path));
        }
    }
    std::fs::create_dir_all(local.local_dir())?;
    let lock = std::fs::OpenOptions::new().create(true).write(true).open(local.local_dir().join("init.lock"))?;
    lock.try_lock()?;
    ensure!(
        marker.try_exists()? == resume && (resume || !local.mlsgit_dir().try_exists()?),
        "initialization changed; retry"
    );
    let config = if resume {
        RepoConfig::read(&marker)?
    } else {
        let config = founder(root, name)?;
        crate::paths::write_file_0600(&marker, toml::to_string_pretty(&config)?.as_bytes())?;
        config
    };
    let gid = config.group_id_bytes()?;
    let paths = MlsGitPaths::with_group_id(root, &gid);
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    identity.verify_against_config(&config)?;
    let sk = keychain::resolve_storage_key(&identity)?;
    let db = SqliteProvider::open_readonly_memory(&paths.mls_sqlite(), &sk)?;
    let group = mls::load_group(&db, &gid)?;
    let key = mls::export_epoch_secret(&db, &group)?;
    let tip = &config.genesis_oid;
    ensure!(group.epoch().as_u64() == 0, "initialization epoch changed");
    let mut updates = Vec::new();
    let mut objects = git::ObjectReader::open(root)?;
    for &(mode, oid, path) in &files {
        let plain = objects.read("blob", oid)?;
        if resume && delta::decrypt_chain(&plain, &|_| Ok(key.clone()), &gid, path).is_ok() {
            continue;
        }
        let ct = delta::encrypt_full(&plain, &key, &gid, path, 0)?;
        let encrypted = git::hash_object_write(root, ct.as_bytes())?;
        updates.extend_from_slice(format!("{mode} {encrypted}\t{path}\0").as_bytes());
    }
    objects.finish()?;
    paths.pin_local_group_id(&config.group_id)?;
    if epoch_log::resolve_ref(root, log).as_ref() != Some(tip)
        || epoch_log::resolve_ref(root, EPOCH_REF).as_ref() != Some(tip)
    {
        git::git_run_stdin(
            root,
            &["update-ref", "--stdin"],
            format!("create {log} {tip}\ncreate {EPOCH_REF} {tip}\n").as_bytes(),
        )?;
    }
    let write = crate::paths::write_file_0600;
    write(&paths.config_toml(), &std::fs::read(&marker)?)?;
    write(&paths.mlsgit_gitattributes(), b"* -filter !diff !merge\n")?;
    write(&paths.mlsgit_dir().join("README.md"), include_bytes!("join.txt"))?;
    write(&paths.root_gitattributes(), attributes.as_bytes())?;
    write(&paths.gitignore(), ignore.as_bytes())?;
    git::install_git_config(root, &binary)?;
    git::install_hooks(root, &binary)?;
    ensure!(snapshot == staged()?, "index changed during initialization; retry");
    if !updates.is_empty() {
        git::git_run_stdin(root, &["update-index", "-z", "--index-info"], &updates)?;
    }
    crate::paths::remove_durable(&marker)?;
    println!("Initialized mlsgit for '{}'\n  Member ID:   {}\n  Fingerprint: {}\n  Group ID:    {}\n  Epoch:       0 (control plane: {})",
        identity.name, identity.member_id, short_fingerprint(&identity.public_key_bytes()?), config.group_id, EPOCH_REF);
    if !files.is_empty() {
        println!("  Migrated:    {} existing tracked file(s) encrypted in Git index", files.len());
    }
    println!("Next steps: git add .mlsgit .gitattributes .gitignore && git commit -m 'init mlsgit'");
    Ok(())
}

/// Join an mlsgit repository (Phase 1: publish KeyPackage; Phase 2: join from `refs/mlsgit/epoch`; auto-attaches same-machine re-clones).
pub fn join(root: &Path, name: Option<&str>, expect_member_fp: Option<&str>) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    ensure!(!paths.initializing().try_exists()?, "initialization incomplete; retry mlsgit init");
    ensure!(paths.config_toml().exists(), "this repository is not initialized with mlsgit");
    let paths = if paths.identity_toml().try_exists()?
        && LocalIdentity::read(&paths.identity_toml())?.evicted_at_epoch.is_some()
    {
        LocalIdentity::read(&paths.identity_toml())?.verify_against_config(&RepoConfig::read(&paths.config_toml())?)?;
        paths.successor()
    } else {
        paths
    };
    if !paths.identity_toml().try_exists()? {
        return join_phase1(root, &paths, name.context("pass --name to request membership")?);
    }
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if !identity.group_id.is_empty() {
        ensure!(
            paths.attaching().try_exists()? || !paths.gpg_wrapper().exists(),
            "you are already a member of this group"
        );
        return super::session::attach(root);
    }
    let request = paths.state_dir().join("enrolling");
    if request.try_exists()? {
        return commit_request(root, &paths, &identity.member_id, &identity.name, &std::fs::read(request)?);
    }
    join_phase2(root, &paths, identity, expect_member_fp)
}

fn join_phase1(root: &Path, paths: &MlsGitPaths, name: &str) -> anyhow::Result<()> {
    let member_id = generate_member_id();
    let cred = MemberCredential { member_id: member_id.clone(), name: name.to_string() };
    cred.validate()?;
    paths.ensure_dirs()?;
    let lock = crate::paths::SyncLock::exclusive(&paths.sync_lock())?;
    anyhow::ensure!(!paths.identity_toml().try_exists()?, "enrollment already started");
    let request = paths.state_dir().join("enrolling");
    if paths.mls_sqlite().try_exists()? {
        anyhow::ensure!(request.try_exists()?, "refusing to replace an existing MLS store");
        crate::paths::remove_durable(&paths.mls_sqlite())?;
    }
    crate::paths::write_file_0600(&request, &[])?;
    let (keychain_account, storage_key) = keychain::create_and_store_key()?;
    let provider = SqliteProvider::open_locked(&paths.mls_sqlite(), &storage_key, &lock)?;
    let keys = mls::generate_signing_keys(&provider)?;
    let kp_bytes = mls::generate_key_package(&provider, &keys, &cred)?;
    let pub_key_bytes = keys.to_public_vec();
    provider.flush()?;
    drop(provider);
    crate::paths::write_file_0600(&request, &kp_bytes)?;
    LocalIdentity {
        member_id: member_id.clone(), name: name.to_string(), group_id: String::new(),
        genesis_oid: String::new(), public_key: B64.encode(&pub_key_bytes),
        keychain_account, evicted_at_epoch: None,
    }.write(&paths.identity_toml())?;
    commit_request(root, paths, &member_id, name, &kp_bytes)
}

fn commit_request(root: &Path, paths: &MlsGitPaths, member_id: &str, name: &str, kp_bytes: &[u8]) -> anyhow::Result<()> {
    let branch = format!("welcome/{member_id}");
    if git::get_current_branch(root)? != branch { git::git_run(root, &["checkout", "-b", &branch])?; }
    let file = format!(".mlsgit/pending/{member_id}.kp");
    if git::show_rev_blob(root, "HEAD", &file).as_deref().ok() != Some(kp_bytes) {
        std::fs::create_dir_all(paths.pending_dir())?;
        crate::paths::write_file_0600(&paths.pending_kp(member_id), kp_bytes)?;
        git::git_run(root, &["add", "-f", &file])?;
        git::git_run(root, &["commit", "--no-verify", "--no-gpg-sign", "-m", &format!("mlsgit: join request for {name}"), "--", &file])?;
    }
    crate::paths::remove_durable(&paths.state_dir().join("enrolling"))?;
    let fp = short_fingerprint(kp_bytes);
    println!("Join request created for '{name}'\n  Member ID:   {member_id}\n  Branch:      {branch}\n  Fingerprint: {fp}\n");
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

    let lock = crate::paths::SyncLock::exclusive(&paths.sync_lock())?;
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
    let provider = SqliteProvider::open_locked(&paths.mls_sqlite(), &storage_key, &lock)?;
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
    identity.group_id = config.group_id.clone();
    identity.genesis_oid = config.genesis_oid.clone();
    provider.flush_live(&group, tip)?;
    drop(group);
    drop(provider);
    drop(lock);
    let target = epoch_log::resolve_ref(root, &remote_main)
        .ok_or_else(|| anyhow::anyhow!("missing published default branch"))?;
    super::session::record_attachment(paths, &main_branch, &target)?;
    let name = format!("refs/heads/{main_branch}");
    let candidate = super::RepoSession { paths: paths.clone(), config, group_id: config_gid, identity: identity.clone(), storage_key };
    if let Err(err) = super::session::verify_join_history(candidate, &target, &name) {
        crate::paths::remove_durable(&paths.attaching())?;
        restore_join_bak();
        return Err(err);
    }
    paths.pin_local_group_id(&identity.group_id)?;
    identity.write(&paths.identity_toml())?;
    crate::paths::remove_durable(&db_bak)?;
    super::integrity::verify_revision_for_ref(root, &target, Some(&name), false, false)
        .and_then(|_| super::session::materialize(paths, &main_branch, &target))
        .context("joined MLS group; checkout incomplete, run `mlsgit sync` to retry")?;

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
        ensure!(crate::protocol::is_valid_member_id_bytes(id.as_bytes()), "invalid member ID");
        ensure!(requests.insert(id, i).is_none(), "duplicate member ID");
    }
    let remote = super::has_origin(root) && ids.iter().any(|id| !paths.pending_kp(id).exists());
    if remote { fetch_requests(root)?; }
    let mut objects = git::ObjectReader::open(root)?;
    let mut pending = Vec::new();
    for (id, i) in requests {
        let kp_path = paths.pending_kp(id);
        let bytes = if kp_path.try_exists()? {
            let meta = std::fs::metadata(&kp_path)?;
            ensure!(meta.is_file() && meta.len() <= crate::protocol::MAX_KEY_PACKAGE_BYTES as u64, "KeyPackage for '{id}' exceeds size limit");
            std::fs::read(&kp_path)?
        } else {
            let branch = if remote { "refs/remotes/origin" } else { "refs/heads" };
            let rev = format!("{branch}/welcome/{id}");
            let rel = format!(".mlsgit/pending/{id}.kp");
            let size: u64 = git::git_run(root, &["cat-file", "-s", &format!("{rev}:{rel}")])
                .with_context(|| format!("no pending KeyPackage found for '{id}'"))?
                .trim().parse().context("invalid KeyPackage object size")?;
            ensure!(size <= crate::protocol::MAX_KEY_PACKAGE_BYTES as u64, "KeyPackage for '{id}' exceeds size limit");
            objects.blob(root, &rev, &rel)?.with_context(|| format!("no pending KeyPackage found for '{id}'"))?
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
    println!("Rotated HPKE leaf key and Ed25519 signing key (dual-key MLS rotation)");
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

    let members: Vec<LsMemberJson> = roster.into_iter().map(|m| LsMemberJson {
        is_self: m.member_id == st.identity.member_id,
        awaiting_join: awaiting.contains(m.member_id.as_str()),
        fingerprint: short_fingerprint(&m.signature_key),
        member_id: m.member_id, name: m.name,
    }).collect();
    if json {
        println!("{}", serde_json::to_string(&LsJson { group_id: st.config.group_id, epoch, members, pending })?);
        return Ok(());
    }
    println!("Group {} (epoch {}):", st.config.group_id, epoch);
    for m in &members {
        let mut tags = Vec::new();
        if m.is_self { tags.push("you"); }
        if m.awaiting_join { tags.push("awaiting join"); }
        if tags.is_empty() {
            println!("  {} - {} [{}]", m.member_id, m.name, m.fingerprint);
        } else {
            println!("  {} - {} ({}) [{}]", m.member_id, m.name, tags.join(", "), m.fingerprint);
        }
    }
    if !pending.is_empty() {
        println!("Pending join requests:");
        for e in &pending {
            let status_label = if e.status == "welcomed" { "welcomed — awaiting join" } else { "pending" };
            let loc = e.branch.as_deref().map_or_else(|| "local".to_string(), |b| format!("branch {b}"));
            println!("  {} - {} ({status_label}, {loc})\n    fingerprint: {}", e.member_id, e.name, e.fingerprint);
        }
    }
    Ok(())
}

// --- Helpers ---

fn parse_pending_entry(
    kp: &[u8], expected_id: &str, active_ids: &HashSet<String>, source: &'static str, branch: Option<String>,
) -> Option<PendingEntryJson> {
    let cred = mls::inspect_key_package(kp).ok()?;
    if cred.member_id != expected_id { return None; }
    Some(PendingEntryJson {
        status: if active_ids.contains(&cred.member_id) { "welcomed" } else { "pending" },
        member_id: cred.member_id, name: cred.name, fingerprint: short_fingerprint(kp), source, branch,
    })
}

fn collect_pending_requests(
    root: &Path, paths: &MlsGitPaths, active_ids: &HashSet<String>,
) -> anyhow::Result<Vec<PendingEntryJson>> {
    let max_kp = crate::protocol::MAX_KEY_PACKAGE_BYTES as u64;
    let mut entries = Vec::new();
    if paths.pending_dir().exists() {
        for entry in std::fs::read_dir(paths.pending_dir())? {
            let p = entry?.path();
            if p.extension().and_then(|s| s.to_str()) != Some("kp") { continue; }
            let ok = p.file_stem().and_then(|s| s.to_str())
                .filter(|id| crate::protocol::is_valid_member_id_bytes(id.as_bytes()))
                .filter(|_| std::fs::metadata(&p).ok().is_some_and(|m| m.is_file() && m.len() <= max_kp))
                .and_then(|id| std::fs::read(&p).ok().and_then(|kp| parse_pending_entry(&kp, id, active_ids, "local", None)));
            match ok {
                Some(e) => entries.push(e),
                None => eprintln!("mlsgit warning: skipping invalid pending KeyPackage '{}'", p.display()),
            }
        }
    }
    if super::has_origin(root) { let _ = fetch_requests(root); }
    if let Ok(refs) = git::git_run(root, &["for-each-ref", "--format=%(refname:short)", "refs/remotes/origin/welcome/"]) {
        for r in refs.lines().map(str::trim).filter(|s| !s.is_empty()) {
            let Some(id) = r.strip_prefix("origin/welcome/") else { continue };
            let rel = format!(".mlsgit/pending/{id}.kp");
            let ok = crate::protocol::is_valid_member_id_bytes(id.as_bytes())
                .then(|| git::git_run(root, &["cat-file", "-s", &format!("{r}:{rel}")]).ok())
                .flatten()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .filter(|&sz| sz > 0 && sz <= max_kp)
                .and_then(|_| git::show_rev_blob(root, r, &rel).ok())
                .and_then(|kp| parse_pending_entry(&kp, id, active_ids, "remote", Some(format!("welcome/{id}"))));
            match ok {
                Some(e) => entries.push(e),
                None => eprintln!("mlsgit warning: skipping invalid remote pending request 'welcome/{id}'"),
            }
        }
    }
    Ok(entries)
}

fn fetch_requests(root: &Path) -> anyhow::Result<String> {
    git::git_run(root, &["fetch", "--prune", "origin", "refs/heads/welcome/*:refs/remotes/origin/welcome/*"])
}
