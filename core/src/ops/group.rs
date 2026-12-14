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
    let mut group = mls::create_group(&provider, &keys, &group_id, &cred)?;
    let ep0 = group.epoch().as_u64();
    let ep0_secret = mls::export_epoch_secret(&provider, &group)?;
    let auth0 = mls::tree_hash(&group);
    let roster0 = super::snapshot_roster(&group)?;

    let mut config = RepoConfig::new(&group_id);
    // Write genesis control-plane commit C_0 on `refs/mlsgit/epoch` and pin its OID in `.mlsgit/config.toml`!
    config.genesis_oid = epoch_log::build_and_write_epoch_commit(
        root,
        None,
        &group_id,
        ep0,
        &[],
        &auth0,
        &ep0_secret,
        &member_id,
        &keys,
        roster0,
        None,
        None,
        None,
    )?;

    // Automatically enroll an offline deterministic X-Wing Recovery Leaf at epoch 1 (non-expiring
    // Lifetime 0..u64::MAX) so losing all devices / wiping Keychain can always recover the repo.
    let recovery_key = random_bytes::<32>();
    let rec_member_id = format!("rec-{}", member_id);
    let rec_cred = MemberCredential {
        member_id: rec_member_id.clone(),
        name: format!("recovery:{}", name),
    };
    let rec_kp_bytes = {
        let scratch_db = paths.tmp_dir().join("rec-kp.sqlite");
        let scratch_sk = zeroize::Zeroizing::new(random_bytes::<32>());
        let sp = SqliteProvider::open(&scratch_db, &scratch_sk)?;
        let (kp, _) =
            mls::generate_recovery_key_package(&sp, &recovery_key, &group_id, &rec_cred)?;
        drop(sp);
        let _ = std::fs::remove_file(&scratch_db);
        kp
    };
    let (rec_kp, _) = mls::parse_key_package(&provider, &rec_kp_bytes)?;
    let (commit1, welcome1, epoch) = mls::add_member(&provider, &mut group, &keys, rec_kp)?;
    let epoch_secret = mls::export_epoch_secret(&provider, &group)?;
    let auth1 = mls::tree_hash(&group);
    let roster1 = super::snapshot_roster(&group)?;
    let prev_key1 = crate::archive::wrap_prev_epoch_secret(
        &group_id,
        epoch,
        &auth0,
        &epoch_secret,
        &ep0_secret,
    )?;
    epoch_log::build_and_write_epoch_commit(
        root,
        Some(&config.genesis_oid),
        &group_id,
        epoch,
        &auth0,
        &auth1,
        &epoch_secret,
        &member_id,
        &keys,
        roster1,
        Some(&commit1),
        Some((&rec_member_id, &welcome1)),
        Some(&prev_key1),
    )?;
    let mut init_journal = std::collections::BTreeMap::new();
    init_journal.insert(ep0, ep0_secret);
    init_journal.insert(epoch, epoch_secret.clone());
    epoch_log::persist_epoch_secrets_journal(&paths, &storage_key, &init_journal)?;
    let recovery_key_display = mls::format_recovery_key(&recovery_key);
    let pub_key_bytes = keys.to_public_vec();
    // Flush encrypted MLSE3 store to disk BEFORE spawning any git filter subprocesses (`update-index`).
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
        expected_recovery_pk: String::new(),
    }
    .write(&paths.identity_toml())?;
    paths.pin_local_group_id(&config.group_id)?;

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
         # Ask an existing member to approve with: mlsgit welcome <your-member-id> --expect-fp <your-kp-fp>\n\
         mlsgit join --expect-member-fp <welcomer-fp>\n\
         ```\n\n\
         Already joined on this machine? Run `mlsgit join` (or `mlsgit join --recovery-key <key>` on a new device).\n\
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
    println!("  Member ID:    {}", member_id);
    println!("  Fingerprint:  {}", short_fingerprint(&pub_key_bytes));
    println!("  Group ID:     {}", config.group_id);
    println!("  Epoch:        {} (control plane: {})", epoch, EPOCH_REF);
    println!("  Recovery key: {}", recovery_key_display);
    println!("  (Save this recovery key offline / in 1Password — `mlsgit join --recovery-key <key>` restores the full repo if all devices are lost.)");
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
        if identity.evicted_at_epoch.is_some() {
            let name = name.ok_or_else(|| {
                anyhow::anyhow!("you were removed from this group; pass `--name <name>` to request re-joining")
            })?;
            let _ = std::fs::remove_file(paths.mls_sqlite());
            let _ = std::fs::remove_file(paths.identity_toml());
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
    let config = RepoConfig::read(&paths.config_toml())?;
    let gid = config.group_id_bytes()?;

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
    drop(provider);

    // Also generate a deterministic offline X-Wing Recovery Leaf KeyPackage so `mlsgit welcome`
    // atomically enrolls BOTH the device AND personal recovery leaf in 1 MLS Commit!
    // Save its public key in `expected_recovery_pk` so `join_phase2` detects hostile-server `.rec.kp` swaps!
    let rec_key = random_bytes::<32>();
    let rec_mid = format!("rec-{}", member_id);
    let rec_cred = MemberCredential {
        member_id: rec_mid,
        name: format!("recovery:{}", name),
    };
    let (rec_kp_bytes, rec_pk_bytes) = {
        let scratch_db = paths.tmp_dir().join("join-rec-kp.sqlite");
        let scratch_sk = zeroize::Zeroizing::new(random_bytes::<32>());
        let sp = SqliteProvider::open(&scratch_db, &scratch_sk)?;
        let (kp, rk) = mls::generate_recovery_key_package(&sp, &rec_key, &gid, &rec_cred)?;
        let rpk = rk.to_public_vec();
        drop(sp);
        let _ = std::fs::remove_file(&scratch_db);
        (kp, rpk)
    };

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
        expected_recovery_pk: B64.encode(&rec_pk_bytes),
    }
    .write(&paths.identity_toml())?;

    let branch = format!("welcome/{}", member_id);
    git::git_run(root, &["checkout", "-b", &branch])?;
    std::fs::write(paths.pending_kp(&member_id), &kp_bytes)?;
    let rec_kp_path = paths.pending_dir().join(format!("{}.rec.kp", member_id));
    std::fs::write(&rec_kp_path, &rec_kp_bytes)?;
    git::git_run(
        root,
        &[
            "add",
            "-f",
            &format!(".mlsgit/pending/{}.kp", member_id),
            &format!(".mlsgit/pending/{}.rec.kp", member_id),
        ],
    )?;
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

    let fp = join_request_fingerprint(&kp_bytes, Some(&rec_kp_bytes));
    println!("Join request created for '{}'", name);
    println!("  Member ID:    {}", member_id);
    println!("  Branch:       {}", branch);
    println!("  Fingerprint:  {}", fp);
    println!("  Recovery key: {}", mls::format_recovery_key(&rec_key));
    println!("  (Save this recovery key offline / in 1Password — `mlsgit join --recovery-key <key>` restores the repo if your device is lost.)");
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
    std::fs::copy(paths.mls_sqlite(), &db_bak)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let (mut group, welcome_sender) = match mls::join_from_welcome(&provider, &welcome_bytes) {
        Ok(v) => v,
        Err(e) => {
            drop(provider);
            let _ = std::fs::copy(&db_bak, paths.mls_sqlite());
            let _ = std::fs::remove_file(&db_bak);
            return Err(e);
        }
    };

    // Pin `--expect-member-fp` strictly against the authenticated `welcome_sender` who signed GroupInfo.
    if let Some(expected_fp) = expect_member_fp {
        let sender_fp = short_fingerprint(&welcome_sender.signature_key);
        if !sender_fp.eq_ignore_ascii_case(expected_fp.trim()) {
            drop(group);
            drop(provider);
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
        let _ = std::fs::copy(&db_bak, paths.mls_sqlite());
        let _ = std::fs::remove_file(&db_bak);
        anyhow::bail!("Welcome group_id does not match .mlsgit/config.toml");
    }

    // Break 1 + Pass-8 Bug #3 defense (Lean-verified `verify_join_decision`): check bounds & unwrap
    // with guaranteed `db_bak` restoration on ANY error so a malformed Welcome NEVER bricks KeyPackage!
    let group_epoch_at_welcome = group.epoch().as_u64();
    let welcome_check_res = (|| -> anyhow::Result<crate::archive::EpochKeyArchive> {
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
            anyhow::bail!("Welcome epoch {} does not match refs/mlsgit/epoch commit epoch {}", group_epoch_at_welcome, welcomed_epoch);
        }
        // Anti-backdoor check: if Phase 1 generated a personal recovery leaf, verify the enrolled
        // `rec-<member_id>` leaf in the authenticated MLS roster has OUR exact recovery public key
        // (blocks a hostile Git host from silently swapping `.rec.kp` during a TOFU welcome!).
        if !identity.expected_recovery_pk.is_empty() {
            let expected_pk = B64.decode(&identity.expected_recovery_pk)?;
            let rec_prefix = format!("rec-{}", member_id);
            let enrolled_rec = mls::roster(&group)?.into_iter().find(|m| {
                m.member_id == rec_prefix || m.member_id.starts_with(&format!("{}-", rec_prefix))
            });
            match enrolled_rec {
                Some(r) if r.signature_key == expected_pk => {}
                Some(r) => anyhow::bail!(
                    "SECURITY ALERT: enrolled recovery leaf '{}' has unexpected signing key (possible hostile-server .rec.kp substitution during welcome!)",
                    r.member_id
                ),
                None => anyhow::bail!(
                    "SECURITY ALERT: expected recovery leaf '{}' was not enrolled in the group roster (possible hostile-server tampering during welcome!)",
                    rec_prefix
                ),
            }
        }
        let live_secret = mls::export_epoch_secret(&provider, &group)?;
        let (welcome_archive, accepted_rungs) = epoch_log::unwrap_key_ladder_counted(
            root,
            &chain,
            group_epoch_at_welcome,
            live_secret,
            &config_gid,
        )?;
        if let Err(code) = crate::protocol::verify_join_decision(
            welcomed_epoch,
            group_epoch_at_welcome,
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
        Ok(welcome_archive)
    })();
    let welcome_archive = match welcome_check_res {
        Ok(a) => a,
        Err(err) => {
            drop(group);
            drop(provider);
            let _ = std::fs::copy(&db_bak, paths.mls_sqlite());
            let _ = std::fs::remove_file(&db_bak);
            return Err(err);
        }
    };
    // Advance along any subsequent epochs after `welcomed_epoch` BEFORE deleting `db_bak`
    // (so any mid-join failure restores the unconsumed KeyPackage cleanly — Bug #6b!).
    let (full_archive, _) = match epoch_log::sync_and_resolve_archive(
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
            let _ = epoch_log::atomic_copy_0600(&db_bak, &paths.mls_sqlite());
            let _ = std::fs::remove_file(&db_bak);
            return Err(err);
        }
    };
    let _ = std::fs::remove_file(&db_bak);
    let _ = (&welcome_archive, &full_archive);

    let epoch = group.epoch().as_u64();
    let member_count = mls::roster(&group)?.len();
    let main_branch = git::get_main_branch(root)?;
    let remote_main = format!("origin/{}", main_branch);

    // §2D fix: write identity & verify `origin/<main>` BEFORE fast-forwarding or smudging plaintext to disk!
    identity.group_id = config.group_id.clone();
    identity.genesis_oid = config.genesis_oid.clone();
    identity.write(&paths.identity_toml())?;
    paths.pin_local_group_id(&config.group_id)?;
    drop(group);
    drop(provider);

    let binary = git::resolve_binary()?;
    git::install_git_config(root, &binary)?;
    git::install_hooks(root, &binary)?;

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

/// Recover full repository access on a brand-new machine using only a 32-byte `mlsgit-rec-...` recovery key.
/// Re-derives the deterministic X-Wing recovery leaf keypair, verifies `welcome_sender` + `verify_join_decision`
/// + `origin/<main>` checkpoints/seals BEFORE smudging any files, and replays every subsequent `commit.mls`.
pub fn recover(
    root: &Path,
    recovery_key_raw: &str,
    expect_member_fp: Option<&str>,
) -> anyhow::Result<()> {
    let rec_key = mls::parse_recovery_key(recovery_key_raw)?;
    let paths = MlsGitPaths::new(root);
    if !paths.config_toml().exists() {
        anyhow::bail!("this repository is not initialized with mlsgit (.mlsgit/config.toml missing)");
    }
    if paths.identity_toml().exists() && paths.mls_sqlite().exists() {
        anyhow::bail!("this machine already has local mlsgit state for this group; run `mlsgit join` or `mlsgit sync` instead");
    }
    let config = RepoConfig::read(&paths.config_toml())?;
    let gid = config.group_id_bytes()?;
    let genesis = (!config.genesis_oid.is_empty()).then_some(config.genesis_oid.as_str());
    paths.ensure_dirs()?;

    if super::has_origin(root) {
        let _ = git::git_run(root, &["fetch", "--prune", "origin"]);
        epoch_log::fetch_epoch_ref(root);
    }
    let tip = epoch_log::latest_epoch_ref(root)
        .ok_or_else(|| anyhow::anyhow!("missing {} — fetch from origin first", EPOCH_REF))?;
    let chain = epoch_log::verify_epoch_chain(root, &tip, &gid, genesis)?;

    let (keychain_account, storage_key) = keychain::create_and_store_key()?;
    let mut matched: Option<(String, String, Vec<u8>, u64)> = None;

    // Scan verified control-plane commits carrying `welcome.mls` for any newly added `rec-*` leaf.
    for (idx, (oid, meta)) in chain.iter().enumerate() {
        let Ok(welcome_bytes) = git::show_rev_blob(root, oid, "welcome.mls") else {
            continue;
        };
        let prev_ids: HashSet<&str> = if idx > 0 {
            chain[idx - 1].1.roster.iter().map(|m| m.member_id.as_str()).collect()
        } else {
            HashSet::new()
        };
        for roster_entry in &meta.roster {
            if !roster_entry.member_id.starts_with("rec-")
                || prev_ids.contains(roster_entry.member_id.as_str())
            {
                continue;
            }
            let _ = std::fs::remove_file(paths.mls_sqlite());
            let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
            let rec_cred = MemberCredential {
                member_id: roster_entry.member_id.clone(),
                name: roster_entry.name.clone(),
            };
            let (_, rec_keys) =
                mls::generate_recovery_key_package(&provider, &rec_key, &gid, &rec_cred)?;
            if let Ok((mut group, sender)) = mls::join_from_welcome(&provider, &welcome_bytes) {
                let group_ep = group.epoch().as_u64();
                let sender_fp = short_fingerprint(&sender.signature_key);
                if let Some(expected_fp) = expect_member_fp {
                    if !sender_fp.eq_ignore_ascii_case(expected_fp.trim()) {
                        let _ = std::fs::remove_file(paths.mls_sqlite());
                        anyhow::bail!(
                            "Welcome sender fingerprint mismatch during recovery: got '{}' ({}), expected '{}'",
                            sender_fp,
                            sender.name,
                            expected_fp.trim()
                        );
                    }
                }
                let sender_signed_meta = epoch_log::verify_epoch_signed_by_key(
                    root,
                    &chain,
                    meta.epoch,
                    &gid,
                    &sender.member_id,
                    &sender.signature_key,
                )
                .unwrap_or(false);
                let chain_genesis_hash: [u8; 32] = chain
                    .first()
                    .map(|(g_oid, _)| mlsgit_tcb::archive::hash_meta_bytes(g_oid.as_bytes()))
                    .and_then(|v| v.try_into().ok())
                    .unwrap_or([0u8; 32]);
                let config_genesis_hash: [u8; 32] =
                    mlsgit_tcb::archive::hash_meta_bytes(config.genesis_oid.as_bytes())
                        .try_into()
                        .unwrap_or([0u8; 32]);
                let live_sec = mls::export_epoch_secret(&provider, &group)?;
                let (_, accepted_rungs) = epoch_log::unwrap_key_ladder_counted(
                    root,
                    &chain,
                    group_ep,
                    live_sec,
                    &gid,
                )?;
                if let Err(code) = crate::protocol::verify_join_decision(
                    meta.epoch,
                    group_ep,
                    sender_signed_meta,
                    !config.genesis_oid.is_empty(),
                    &chain_genesis_hash,
                    &config_genesis_hash,
                    accepted_rungs as u64,
                ) {
                    let _ = std::fs::remove_file(paths.mls_sqlite());
                    anyhow::bail!("recovery Welcome failed join verification (code {})", code);
                }
                let (_, tip_ep) = epoch_log::sync_and_resolve_archive(
                    root,
                    &paths,
                    &storage_key,
                    &provider,
                    &mut group,
                    &gid,
                    genesis,
                )?;
                matched = Some((
                    roster_entry.member_id.clone(),
                    roster_entry.name.clone(),
                    rec_keys.to_public_vec(),
                    tip_ep,
                ));
                break;
            }
        }
        if matched.is_some() {
            break;
        }
    }

    let Some((rec_mid, rec_name, rec_pk, epoch)) = matched else {
        let _ = std::fs::remove_file(paths.mls_sqlite());
        anyhow::bail!("recovery key did not match any active recovery leaf on {}", EPOCH_REF);
    };

    LocalIdentity {
        member_id: rec_mid.clone(),
        name: rec_name.clone(),
        group_id: config.group_id.clone(),
        genesis_oid: config.genesis_oid.clone(),
        public_key: B64.encode(&rec_pk),
        keychain_account,
        evicted_at_epoch: None,
        max_verified_epoch: epoch,
        last_verified_main_oid: String::new(),
        expected_recovery_pk: String::new(),
    }
    .write(&paths.identity_toml())?;
    paths.pin_local_group_id(&config.group_id)?;

    let binary = git::resolve_binary()?;
    git::install_git_config(root, &binary)?;
    git::install_hooks(root, &binary)?;

    // Verify-before-decrypt: verify `origin/<main>` checkpoints & full CommitSeal ancestry BEFORE
    // smudging any files into the working tree!
    let main_branch = git::get_main_branch(root)?;
    let remote_main = format!("origin/{}", main_branch);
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
            "recover",
        )?;
        super::integrity::verify_revision_for_ref(root, &remote_main, Some(&canonical_main), false, false)?;
        if git::get_current_branch(root).ok().as_deref() != Some(main_branch.as_str()) {
            git::git_run(root, &["checkout", &main_branch])?;
        }
        git::git_run(root, &["merge", "--ff-only", &remote_main])?;
    }

    git::recheckout_content_files(root)?;
    super::integrity::verify(root)?;

    println!("Recovered mlsgit repository!");
    println!("  Member ID: {}", rec_mid);
    println!("  Identity:  {}", rec_name);
    println!("  Epoch:     {}", epoch);
    println!("  Note:      this recovery key is break-glass; once this device advances an epoch, add a fresh device via `mlsgit join --name <dev>` for a new recovery key.");
    Ok(())
}

/// Approve a pending member's KeyPackage (and optional personal recovery KeyPackage) atomically on `refs/mlsgit/epoch`.
pub fn welcome(root: &Path, member_id: &str, expect_fp: Option<&str>) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let (kp_bytes, rec_kp_opt) = fetch_pending_kp(root, &paths, member_id)?;
    let kp_fp = join_request_fingerprint(&kp_bytes, rec_kp_opt.as_deref());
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
    if let Some(ref rkp) = rec_kp_opt {
        let rec_preview = mls::inspect_key_package(rkp)?;
        let expected_rec = format!("rec-{}", member_id);
        if rec_preview.member_id != expected_rec
            && !rec_preview.member_id.starts_with(&format!("{}-", expected_rec))
        {
            anyhow::bail!(
                "recovery KeyPackage member_id '{}' is not bound to '{}' (rejecting possible substitution)",
                rec_preview.member_id,
                member_id
            );
        }
    }

    let mid = member_id.to_string();
    let (new_epoch, _secret, own_pk, ()) =
        super::advance_epoch(root, |provider, group, keys, paths, _| {
            let (kp, _) = mls::parse_key_package(provider, &kp_bytes)?;
            let mut kps = vec![kp];
            if let Some(ref rkp) = rec_kp_opt {
                let (rec_kp, _) = mls::parse_key_package(provider, rkp)?;
                kps.push(rec_kp);
            }
            let (commit_mls, welcome_mls, new_epoch) = mls::add_members(provider, group, keys, &kps)?;
            let local_kp = paths.pending_kp(&mid);
            if local_kp.exists() {
                let _ = std::fs::remove_file(&local_kp);
            }
            let local_rec_kp = paths.pending_dir().join(format!("{}.rec.kp", mid));
            if local_rec_kp.exists() {
                let _ = std::fs::remove_file(&local_rec_kp);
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

/// Remove a member (and any owned recovery leaf) by immutable member_id, advancing `refs/mlsgit/epoch` via CAS.
pub fn remove(root: &Path, member_id: &str) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.member_id == member_id {
        anyhow::bail!("cannot remove yourself from the group");
    }

    let (new_epoch, _secret, _pk, target_name) =
        super::advance_epoch(root, |provider, group, keys, _, _| {
            let roster = mls::roster(group)?;
            let target = roster
                .iter()
                .find(|m| m.member_id == member_id)
                .ok_or_else(|| anyhow::anyhow!("member '{}' not found in MLS roster", member_id))?;
            // Atomically remove BOTH `<member_id>` AND any owned recovery leaf (`rec-<member_id>` or
            // legacy `rec-<member_id>-*`) in the same MLS Commit — NEVER including our own active
            // recovered leaf (so a recovered device can cleanly revoke its lost/stolen laptop!).
            let rec_exact = format!("rec-{}", member_id);
            let rec_prefix = format!("{}-", rec_exact);
            let mut indices = vec![target.index];
            for m in &roster {
                if (m.member_id == rec_exact || m.member_id.starts_with(&rec_prefix))
                    && m.index != target.index
                    && m.member_id != identity.member_id
                {
                    indices.push(m.index);
                }
            }
            let (commit_mls, new_epoch) = mls::remove_members(provider, group, keys, &indices)?;
            Ok(EpochMutation {
                commit_mls,
                new_epoch,
                welcome_mls: None,
                welcomed_member_id: None,
                new_public_key: None,
                extra: target.name.clone(),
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
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname.ends_with(".kp") && !fname.ends_with(".rec.kp") {
                let kp = std::fs::read(&p)?;
                let cred = mls::inspect_key_package(&kp)?;
                let rec_kp = std::fs::read(paths.pending_dir().join(format!("{}.rec.kp", cred.member_id))).ok();
                let is_welcomed = active_ids.contains(&cred.member_id);
                entries.push(ReviewEntry {
                    member_id: cred.member_id,
                    name: cred.name,
                    fingerprint: join_request_fingerprint(&kp, rec_kp.as_deref()),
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
                    let rec_kp = git::show_rev_blob(root, r, &format!(".mlsgit/pending/{}.rec.kp", id)).ok();
                    let is_welcomed = active_ids.contains(&cred.member_id);
                    entries.push(ReviewEntry {
                        member_id: cred.member_id,
                        name: cred.name,
                        fingerprint: join_request_fingerprint(&kp, rec_kp.as_deref()),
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

fn join_request_fingerprint(kp_bytes: &[u8], rec_kp: Option<&[u8]>) -> String {
    match rec_kp {
        Some(rkp) => {
            let mut combined = Vec::with_capacity(kp_bytes.len() + rkp.len());
            combined.extend_from_slice(kp_bytes);
            combined.extend_from_slice(rkp);
            short_fingerprint(&combined)
        }
        None => short_fingerprint(kp_bytes),
    }
}

fn fetch_pending_kp(
    root: &Path,
    paths: &MlsGitPaths,
    member_id: &str,
) -> anyhow::Result<(Vec<u8>, Option<Vec<u8>>)> {
    let local = paths.pending_kp(member_id);
    if local.exists() {
        let rec = std::fs::read(paths.pending_dir().join(format!("{}.rec.kp", member_id))).ok();
        return Ok((std::fs::read(&local)?, rec));
    }
    let branch = format!("welcome/{}", member_id);
    if super::has_origin(root) {
        let _ = git::git_run(
            root,
            &["fetch", "origin", &format!("refs/heads/{}:refs/remotes/origin/{}", branch, branch)],
        );
    }
    let rel = format!(".mlsgit/pending/{}.kp", member_id);
    let rec_rel = format!(".mlsgit/pending/{}.rec.kp", member_id);
    let kp = git::show_rev_blob(root, &format!("origin/{}", branch), &rel)
        .or_else(|_| git::show_rev_blob(root, &branch, &rel))
        .map_err(|_| anyhow::anyhow!("no pending KeyPackage found for '{}'", member_id))?;
    let rec = git::show_rev_blob(root, &format!("origin/{}", branch), &rec_rel)
        .or_else(|_| git::show_rev_blob(root, &branch, &rec_rel))
        .ok();
    Ok((kp, rec))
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
