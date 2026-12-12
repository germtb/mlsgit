//! Decoupled MLS control plane stored on a dedicated strictly linear orphan ref (`refs/mlsgit/epoch`).
//!
//! Each commit `C_E` on `refs/mlsgit/epoch` (parent = `C_{E-1}`) carries:
//!   - `epoch_meta.json`: signed metadata (`prev_meta_hash`, `prev_epoch_authenticator`, `epoch_authenticator`,
//!                        `secret_commitment`, `author_id`, `roster`, `main_checkpoint`, `collab_checkpoints`)
//!   - `commit.mls`     : OpenMLS Commit bytes transitioning `E-1 -> E` (for `E > 0`)
//!   - `prev_key.enc`   : `epoch_secret[E-1]` wrapped under `epoch_secret[E]` (backward key ladder, `E > 0`)
//!   - `welcome.mls`    : HPKE-encrypted OpenMLS Welcome (atomic with Add commit on `welcome` epochs)

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use openmls::prelude::MlsGroup;
use openmls_basic_credential::SignatureKeyPair;

use crate::archive::{
    compute_secret_commitment, hash_meta_bytes, unwrap_prev_epoch_secret, ArchivedMember,
    EpochKeyArchive, EpochMeta,
};
use crate::config::{LocalIdentity, PROTOCOL_VERSION};
use crate::crypto::verify_ed25519;
use crate::git;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

pub const EPOCH_REF: &str = "refs/mlsgit/epoch";
pub const REMOTE_EPOCH_REF: &str = "refs/remotes/origin/mlsgit/epoch";

/// Fetch `refs/mlsgit/epoch` from `origin` (strictly fast-forward — NO `+` force-fetch).
pub fn fetch_epoch_ref(root: &Path) {
    if crate::ops::has_origin(root) {
        let _ = git::git_run(
            root,
            &[
                "fetch",
                "--prune",
                "origin",
                &format!("{}:{}", EPOCH_REF, REMOTE_EPOCH_REF),
            ],
        );
    }
}

/// Return the commit OID of `ref_name`, if it exists.
pub fn resolve_ref(root: &Path, ref_name: &str) -> Option<String> {
    git::git_run(root, &["rev-parse", "--verify", "--quiet", ref_name])
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Read `epoch_meta.json` from a specific commit on `refs/mlsgit/epoch`.
pub fn read_epoch_meta(root: &Path, rev: &str) -> anyhow::Result<EpochMeta> {
    let bytes = git::show_rev_blob(root, rev, "epoch_meta.json")?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Return the most advanced ref between `refs/remotes/origin/mlsgit/epoch` and local `refs/mlsgit/epoch`.
pub fn latest_epoch_ref(root: &Path) -> Option<String> {
    let local_oid = resolve_ref(root, EPOCH_REF);
    let remote_oid = resolve_ref(root, REMOTE_EPOCH_REF);
    match (local_oid, remote_oid) {
        (Some(l), Some(r)) => {
            let le = read_epoch_meta(root, &l).map(|m| m.epoch).unwrap_or(0);
            let re = read_epoch_meta(root, &r).map(|m| m.epoch).unwrap_or(0);
            if re >= le { Some(r) } else { Some(l) }
        }
        (None, Some(r)) => Some(r),
        (Some(l), None) => Some(l),
        (None, None) => None,
    }
}

/// Highest epoch number visible on `refs/mlsgit/epoch` / `refs/remotes/origin/mlsgit/epoch`.
pub fn latest_epoch_number(root: &Path) -> u64 {
    latest_epoch_ref(root)
        .and_then(|r| read_epoch_meta(root, &r).ok())
        .map(|m| m.epoch)
        .unwrap_or(0)
}

/// Write a raw control-plane commit on `refs/mlsgit/epoch` using pure Git plumbing.
pub fn write_epoch_commit(
    root: &Path,
    parent_oid: Option<&str>,
    meta: &EpochMeta,
    commit_mls: Option<&[u8]>,
    welcome_mls: Option<&[u8]>,
    prev_key_enc: Option<&[u8]>,
) -> anyhow::Result<String> {
    let mut tree_lines = Vec::new();
    let meta_oid = git::hash_object_write(root, &serde_json::to_vec(meta)?)?;
    tree_lines.push(format!("100644 blob {}\tepoch_meta.json", meta_oid));
    for (name, data) in [
        ("commit.mls", commit_mls),
        ("welcome.mls", welcome_mls),
        ("prev_key.enc", prev_key_enc),
    ] {
        if let Some(bytes) = data {
            let oid = git::hash_object_write(root, bytes)?;
            tree_lines.push(format!("100644 blob {}\t{}", oid, name));
        }
    }
    tree_lines.sort();
    let tree_spec = format!("{}\n", tree_lines.join("\n"));
    let tree_oid = git::git_run_stdin(root, &["mktree"], tree_spec.as_bytes())?
        .trim()
        .to_string();

    let msg = format!("mlsgit: epoch {}", meta.epoch);
    let mut args = vec!["-c", "commit.gpgsign=false", "commit-tree", &tree_oid];
    if let Some(p) = parent_oid {
        args.push("-p");
        args.push(p);
    }
    args.push("-m");
    args.push(&msg);
    let commit_oid = git::git_run(root, &args)?.trim().to_string();
    match parent_oid {
        Some(old) => git::git_run(root, &["update-ref", EPOCH_REF, &commit_oid, old])?,
        None => git::git_run(root, &["update-ref", EPOCH_REF, &commit_oid])?,
    };
    Ok(commit_oid)
}

/// Sign `EpochMeta` (binding `prev_meta_hash`, `secret_commitment`, checkpoints, and all blobs)
/// and commit it to `refs/mlsgit/epoch`. Shared by `init` and `advance_epoch`.
#[allow(clippy::too_many_arguments)]
pub fn build_and_write_epoch_commit(
    root: &Path,
    parent_oid: Option<&str>,
    group_id: &[u8],
    epoch: u64,
    prev_auth: &[u8],
    auth: &[u8],
    epoch_secret: &[u8],
    author_id: &str,
    keys: &SignatureKeyPair,
    roster: Vec<ArchivedMember>,
    commit_mls: Option<&[u8]>,
    welcome_mls: Option<(&str, &[u8])>,
    prev_key_enc: Option<&[u8]>,
) -> anyhow::Result<String> {
    let prev_meta_hash = match parent_oid {
        Some(p) => hash_meta_bytes(&git::show_rev_blob(root, p, "epoch_meta.json")?),
        None => Vec::new(),
    };
    let secret_commitment = compute_secret_commitment(epoch_secret, group_id, epoch);
    let collab_checkpoints = snapshot_collab_checkpoints(root);
    let main_checkpoint = snapshot_main_checkpoint(root);
    let welcomed_member_id = welcome_mls.map(|(m, _)| m.to_string());
    let welcome_bytes = welcome_mls.map(|(_, b)| b);
    let sig_payload = EpochMeta::signing_payload(
        group_id,
        epoch,
        &prev_meta_hash,
        prev_auth,
        auth,
        &secret_commitment,
        author_id,
        &roster,
        welcomed_member_id.as_deref(),
        &collab_checkpoints,
        main_checkpoint.as_deref(),
        commit_mls.unwrap_or(&[]),
        welcome_bytes.unwrap_or(&[]),
        prev_key_enc.unwrap_or(&[]),
    );
    let sig = mls::sign_bytes(keys, &sig_payload)?;
    let meta = EpochMeta {
        v: PROTOCOL_VERSION,
        group_id: B64.encode(group_id),
        epoch,
        prev_meta_hash,
        prev_epoch_authenticator: prev_auth.to_vec(),
        epoch_authenticator: auth.to_vec(),
        secret_commitment,
        author_id: author_id.to_string(),
        roster,
        welcomed_member_id,
        collab_checkpoints,
        main_checkpoint,
        sig,
    };
    write_epoch_commit(root, parent_oid, &meta, commit_mls, welcome_bytes, prev_key_enc)
}

/// Walk and cryptographically verify the entire linear control-plane chain `C_0 .. C_E` at `tip_rev`.
pub fn verify_epoch_chain(
    root: &Path,
    tip_rev: &str,
    expected_group_id: &[u8],
    expected_genesis_oid: Option<&str>,
) -> anyhow::Result<Vec<(String, EpochMeta)>> {
    let expected_gid_b64 = B64.encode(expected_group_id);
    let oids: Vec<String> = git::git_run(root, &["rev-list", "--reverse", tip_rev])?
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if oids.is_empty() {
        anyhow::bail!("refs/mlsgit/epoch is empty");
    }
    if let Some(gen_oid) = expected_genesis_oid.filter(|s| !s.is_empty()) {
        if oids[0] != gen_oid {
            anyhow::bail!(
                "refs/mlsgit/epoch genesis mismatch: chain starts at {}, pinned genesis_oid is {} (possible control-plane history rewrite!)",
                &oids[0][..8.min(oids[0].len())],
                &gen_oid[..8.min(gen_oid.len())]
            );
        }
    }

    let mut chain: Vec<(String, EpochMeta)> = Vec::with_capacity(oids.len());
    for (idx, oid) in oids.iter().enumerate() {
        // Strict tree whitelist: ONLY these 4 files are ever permitted on `refs/mlsgit/epoch`.
        for (mode, path) in git::ls_tree_entries(root, oid)? {
            if !git::is_regular_file_mode(&mode)
                || !matches!(
                    path.as_str(),
                    "epoch_meta.json" | "commit.mls" | "welcome.mls" | "prev_key.enc"
                )
            {
                anyhow::bail!("unexpected entry '{}' inside refs/mlsgit/epoch commit {}", path, &oid[..8]);
            }
        }

        let meta_raw = git::show_rev_blob(root, oid, "epoch_meta.json")?;
        let meta: EpochMeta = serde_json::from_slice(&meta_raw)?;
        if meta.v != PROTOCOL_VERSION || meta.group_id != expected_gid_b64 {
            anyhow::bail!("epoch_meta.json version or group_id mismatch on {}", &oid[..8]);
        }
        if meta.epoch != idx as u64 {
            anyhow::bail!("non-sequential epoch {} at chain index {}", meta.epoch, idx);
        }

        let commit_mls = if idx == 0 { Vec::new() } else { git::show_rev_blob(root, oid, "commit.mls")? };
        let prev_key_enc = if idx == 0 { Vec::new() } else { git::show_rev_blob(root, oid, "prev_key.enc")? };
        let welcome_mls = git::show_rev_blob(root, oid, "welcome.mls").unwrap_or_default();

        let signer_key = if idx == 0 {
            if !meta.prev_epoch_authenticator.is_empty() || !meta.prev_meta_hash.is_empty() {
                anyhow::bail!("genesis epoch 0 must have empty prev_epoch_authenticator and prev_meta_hash");
            }
            meta.roster
                .iter()
                .find(|m| m.member_id == meta.author_id)
                .map(|m| m.signature_key.clone())
                .ok_or_else(|| anyhow::anyhow!("genesis epoch 0 author '{}' missing from roster", meta.author_id))?
        } else {
            let (prev_oid, prev_meta) = &chain[idx - 1];
            if git::commit_parents(root, oid)?.as_slice() != [prev_oid.as_str()] {
                anyhow::bail!("non-linear parent on refs/mlsgit/epoch at epoch {}", idx);
            }
            let expected_prev_hash = hash_meta_bytes(&git::show_rev_blob(root, prev_oid, "epoch_meta.json")?);
            if meta.prev_meta_hash != expected_prev_hash {
                anyhow::bail!("prev_meta_hash chain break at epoch {}", idx);
            }
            if meta.prev_epoch_authenticator != prev_meta.epoch_authenticator {
                anyhow::bail!("prev_epoch_authenticator chain break at epoch {}", idx);
            }
            prev_meta
                .roster
                .iter()
                .find(|m| m.member_id == meta.author_id)
                .map(|m| m.signature_key.clone())
                .ok_or_else(|| {
                    anyhow::anyhow!("epoch {} author '{}' was not in epoch {} roster", idx, meta.author_id, idx - 1)
                })?
        };

        let payload = EpochMeta::signing_payload(
            expected_group_id,
            meta.epoch,
            &meta.prev_meta_hash,
            &meta.prev_epoch_authenticator,
            &meta.epoch_authenticator,
            &meta.secret_commitment,
            &meta.author_id,
            &meta.roster,
            meta.welcomed_member_id.as_deref(),
            &meta.collab_checkpoints,
            meta.main_checkpoint.as_deref(),
            &commit_mls,
            &welcome_mls,
            &prev_key_enc,
        );
        if !verify_ed25519(&signer_key, &payload, &meta.sig)? {
            anyhow::bail!("epoch {} signature verification FAILED on refs/mlsgit/epoch", idx);
        }
        chain.push((oid.clone(), meta));
    }
    Ok(chain)
}

/// Unwrap the immutable `prev_key.enc` backward key ladder `local_epoch -> 0` (verifying `secret_commitment`
/// and stopping gracefully without bricking live epoch `local_epoch` if a historical rung was poisoned).
pub fn unwrap_key_ladder(
    root: &Path,
    chain: &[(String, EpochMeta)],
    local_epoch: u64,
    live_secret: Vec<u8>,
    group_id: &[u8],
) -> anyhow::Result<EpochKeyArchive> {
    let mut cur_secret = live_secret;
    let mut archive = EpochKeyArchive::with_secret(local_epoch, cur_secret.clone());
    for (_, m) in chain.iter().take((local_epoch as usize) + 1) {
        archive.insert_roster(m.epoch, m.roster.clone());
    }
    for e in (1..=local_epoch as usize).rev() {
        let (oid_e, meta_e) = &chain[e];
        let (_, meta_prev) = &chain[e - 1];
        let Ok(prev_key_enc) = git::show_rev_blob(root, oid_e, "prev_key.enc") else {
            eprintln!("mlsgit warning: missing prev_key.enc at epoch {}; stopping historical unwrap", meta_e.epoch);
            break;
        };
        let Ok(unwrapped) = unwrap_prev_epoch_secret(
            &prev_key_enc,
            group_id,
            meta_e.epoch,
            &meta_prev.epoch_authenticator,
            &cur_secret,
        ) else {
            eprintln!(
                "mlsgit warning: poisoned prev_key.enc at epoch {} by '{}'; stopping historical unwrap (live epoch {} remains operational)",
                meta_e.epoch, meta_e.author_id, local_epoch
            );
            break;
        };
        if !meta_prev.secret_commitment.is_empty()
            && compute_secret_commitment(&unwrapped, group_id, meta_prev.epoch) != meta_prev.secret_commitment
        {
            eprintln!(
                "mlsgit warning: prev_key.enc at epoch {} failed secret_commitment; stopping historical unwrap",
                meta_e.epoch
            );
            break;
        }
        cur_secret = unwrapped;
        archive.insert(meta_prev.epoch, cur_secret.clone());
    }
    Ok(archive)
}

/// Sync OpenMLS `group` along the verified linear `refs/mlsgit/epoch` chain and unwrap `prev_key.enc`.
pub fn sync_and_resolve_archive(
    root: &Path,
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    group_id: &[u8],
    expected_genesis_oid: Option<&str>,
) -> anyhow::Result<(EpochKeyArchive, u64)> {
    let tip = latest_epoch_ref(root).ok_or_else(|| {
        anyhow::anyhow!("missing control plane ref `{}` (run `mlsgit sync` or `mlsgit init`)", EPOCH_REF)
    })?;
    if let Some(local_oid) = resolve_ref(root, EPOCH_REF) {
        if local_oid != tip
            && git::git_run(root, &["merge-base", "--is-ancestor", &local_oid, &tip]).is_err()
        {
            anyhow::bail!(
                "refs/mlsgit/epoch history rewrite detected: remote tip {} is NOT a fast-forward descendant of local verified {}",
                &tip[..8.min(tip.len())],
                &local_oid[..8.min(local_oid.len())]
            );
        }
    }
    let chain = verify_epoch_chain(root, &tip, group_id, expected_genesis_oid)?;
    let tip_epoch = chain.last().map(|(_, m)| m.epoch).unwrap_or(0);

    let cur = group.epoch().as_u64();
    if tip_epoch < cur {
        anyhow::bail!(
            "epoch rollback detected: refs/mlsgit/epoch tip is at epoch {}, local MLS state is at epoch {}",
            tip_epoch,
            cur
        );
    }

    for (oid, meta) in &chain {
        if meta.epoch <= cur {
            continue;
        }
        let commit_bytes = git::show_rev_blob(root, oid, "commit.mls")?;
        mls::process_commit(provider, group, &commit_bytes)?;
        let stepped_auth = mls::tree_hash(group);
        let mut stepped_roster = crate::ops::snapshot_roster(group)?;
        stepped_roster.sort();
        let mut meta_roster = meta.roster.clone();
        meta_roster.sort();
        if meta.epoch_authenticator != stepped_auth || meta_roster != stepped_roster {
            anyhow::bail!("OpenMLS state at epoch {} diverged from signed epoch_meta.json", meta.epoch);
        }
    }

    let local_epoch = group.epoch().as_u64();
    let (local_oid, local_meta) = chain
        .get(local_epoch as usize)
        .ok_or_else(|| anyhow::anyhow!("local MLS epoch {} not found on refs/mlsgit/epoch", local_epoch))?;
    let mut live_roster = crate::ops::snapshot_roster(group)?;
    live_roster.sort();
    let mut meta_roster = local_meta.roster.clone();
    meta_roster.sort();
    if local_meta.epoch_authenticator != mls::tree_hash(group) || meta_roster != live_roster {
        anyhow::bail!("local OpenMLS state at epoch {} diverged from refs/mlsgit/epoch", local_epoch);
    }

    let _ = git::git_run(root, &["update-ref", EPOCH_REF, local_oid]);
    let live_secret = mls::export_epoch_secret(provider, group)?;
    let archive = unwrap_key_ladder(root, &chain, local_epoch, live_secret, group_id)?;
    Ok((archive, tip_epoch))
}

/// Lock-protected, crash-safe `sync_and_resolve_archive` wrapper shared by `filter`, `sync`, and `advance_epoch`.
/// Drops `SqliteProvider` cleanly before restoring `mls.sqlite.sync.bak` on error, and handles `EvictedError`.
pub fn sync_locked(
    paths: &MlsGitPaths,
    storage_key: &crate::keychain::StorageKey,
    group_id: &[u8],
    genesis: Option<&str>,
    allow_evicted_fallback: bool,
) -> anyhow::Result<(SqliteProvider, MlsGroup, LocalIdentity, EpochKeyArchive)> {
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(paths.sync_lock())?;
    lock_file.lock()?;

    let mut identity = LocalIdentity::read(&paths.identity_toml())?;
    let sync_bak = paths.state_dir().join("mls.sqlite.sync.bak");
    std::fs::copy(paths.mls_sqlite(), &sync_bak)?;

    let provider = SqliteProvider::open(&paths.mls_sqlite(), storage_key)?;
    let mut group = mls::load_group(&provider, group_id)?;

    if identity.evicted_at_epoch.is_some() && allow_evicted_fallback {
        let _ = std::fs::remove_file(&sync_bak);
        let tip = latest_epoch_ref(&paths.root)
            .ok_or_else(|| anyhow::anyhow!("missing refs/mlsgit/epoch"))?;
        let chain = verify_epoch_chain(&paths.root, &tip, group_id, genesis)?;
        let secret = mls::export_epoch_secret(&provider, &group)?;
        let archive = unwrap_key_ladder(&paths.root, &chain, group.epoch().as_u64(), secret, group_id)?;
        let _ = lock_file.unlock();
        return Ok((provider, group, identity, archive));
    }

    match sync_and_resolve_archive(&paths.root, &provider, &mut group, group_id, genesis) {
        Ok((archive, _)) => {
            let _ = std::fs::remove_file(&sync_bak);
            let _ = lock_file.unlock();
            Ok((provider, group, identity, archive))
        }
        Err(err) => {
            if let Some(ev) = err.downcast_ref::<mls::EvictedError>() {
                let _ = std::fs::remove_file(&sync_bak);
                identity.evicted_at_epoch = Some(ev.0);
                let _ = identity.write(&paths.identity_toml());
                if allow_evicted_fallback {
                    group = mls::load_group(&provider, group_id)?;
                    let tip = latest_epoch_ref(&paths.root)
                        .ok_or_else(|| anyhow::anyhow!("missing refs/mlsgit/epoch"))?;
                    let chain = verify_epoch_chain(&paths.root, &tip, group_id, genesis)?;
                    let secret = mls::export_epoch_secret(&provider, &group)?;
                    let archive = unwrap_key_ladder(&paths.root, &chain, group.epoch().as_u64(), secret, group_id)?;
                    let _ = lock_file.unlock();
                    return Ok((provider, group, identity, archive));
                }
            } else {
                drop(group);
                drop(provider);
                let _ = std::fs::copy(&sync_bak, paths.mls_sqlite());
                let _ = std::fs::remove_file(&sync_bak);
            }
            let _ = lock_file.unlock();
            Err(err)
        }
    }
}

/// Snapshot the most advanced main commit OID (preferring `origin/<main>` if it fast-forwards local `<main>`)
/// so a stale local checkout never records an outdated `main_checkpoint`.
pub fn snapshot_main_checkpoint(root: &Path) -> Option<String> {
    if let Ok(branch) = git::get_main_branch(root) {
        let local = resolve_ref(root, &branch);
        let remote = resolve_ref(root, &format!("origin/{}", branch));
        match (local, remote) {
            (Some(l), Some(r)) => {
                if git::git_run(root, &["merge-base", "--is-ancestor", &l, &r]).is_ok() {
                    return Some(r);
                }
                return Some(l);
            }
            (Some(l), None) => return Some(l),
            (None, Some(r)) => return Some(r),
            (None, None) => {}
        }
    }
    resolve_ref(root, "HEAD")
}

/// Snapshot current `refs/mlsgit/collab/*` tip OIDs (for `EpochMeta.collab_checkpoints`).
pub fn snapshot_collab_checkpoints(root: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Ok(out) = git::git_run(
        root,
        &[
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            "refs/mlsgit/collab/",
            "refs/remotes/origin/mlsgit/collab/",
        ],
    ) {
        for line in out.lines().map(str::trim).filter(|s| !s.is_empty()) {
            if let Some((refname, oid)) = line.split_once(' ') {
                let canonical = refname
                    .strip_prefix("refs/remotes/origin/mlsgit/collab/")
                    .map(|s| format!("refs/mlsgit/collab/{}", s))
                    .unwrap_or_else(|| refname.to_string());
                map.entry(canonical).or_insert_with(|| oid.to_string());
            }
        }
    }
    map
}

/// Return the signed `main_checkpoint` OID recorded when `(author_id, sig_key)` was removed OR rotated
/// (bounding historical commits signed with any retired/removed key!).
pub fn main_checkpoint_for_retired_key(
    chain: &[(String, EpochMeta)],
    target_epoch: u64,
    author_id: &str,
    retired_sig_key: Option<&[u8]>,
) -> Option<String> {
    for (_, meta) in chain {
        if meta.epoch <= target_epoch {
            continue;
        }
        let still_same_key = meta.roster.iter().any(|r| {
            r.member_id == author_id
                && retired_sig_key.is_none_or(|k| r.signature_key.as_slice() == k)
        });
        if !still_same_key {
            if let Some(ref cp) = meta.main_checkpoint {
                return Some(cp.clone());
            }
        }
    }
    chain
        .iter()
        .find_map(|(_, m)| (m.epoch > target_epoch).then_some(m.main_checkpoint.as_ref()).flatten().cloned())
}

/// Verify removed member's `box` envelope existed in `collab_checkpoints` at removal epoch.
pub fn verify_removed_box_checkpoint(
    root: &Path,
    group_id: &[u8],
    expected_genesis_oid: Option<&str>,
    sender_id: &str,
    env_epoch: u64,
    raw_envelope: &[u8],
) -> anyhow::Result<()> {
    let Some(tip) = latest_epoch_ref(root) else {
        return Ok(());
    };
    let chain = verify_epoch_chain(root, &tip, group_id, expected_genesis_oid)?;
    let Some(rem_meta) = chain.iter().find_map(|(_, m)| {
        (m.epoch > env_epoch && !m.roster.iter().any(|r| r.member_id == sender_id)).then_some(m)
    }) else {
        return Ok(());
    };
    let collab_ref = format!("refs/mlsgit/collab/{}", sender_id);
    let Some(checkpoint_oid) = rem_meta.collab_checkpoints.get(&collab_ref) else {
        return Ok(());
    };
    let needle = std::str::from_utf8(raw_envelope).unwrap_or("").trim();
    if let Ok(blob) = git::show_rev_blob(root, checkpoint_oid, "events.jsonl") {
        if std::str::from_utf8(&blob).is_ok_and(|t| t.lines().any(|l| l.trim() == needle)) {
            return Ok(());
        }
    }
    anyhow::bail!(
        "envelope from removed member '{}' was NOT present in checkpointed {} at removal epoch {} (post-removal backdating rejected)",
        sender_id,
        collab_ref,
        rem_meta.epoch
    )
}

/// Find the atomic `welcome.mls` for `member_id` on `refs/mlsgit/epoch`.
pub fn find_welcome_for_member(
    root: &Path,
    group_id: &[u8],
    expected_genesis_oid: Option<&str>,
    member_id: &str,
) -> anyhow::Result<(u64, Vec<u8>)> {
    let tip = latest_epoch_ref(root).ok_or_else(|| {
        anyhow::anyhow!("no refs/mlsgit/epoch found (has an existing member welcomed you?)")
    })?;
    let chain = verify_epoch_chain(root, &tip, group_id, expected_genesis_oid)?;
    for (oid, meta) in chain.into_iter().rev() {
        if meta.welcomed_member_id.as_deref() == Some(member_id) {
            return Ok((meta.epoch, git::show_rev_blob(root, &oid, "welcome.mls")?));
        }
    }
    anyhow::bail!(
        "no Welcome found for '{}' on refs/mlsgit/epoch (has a member run `mlsgit welcome {}`?)",
        member_id,
        member_id
    )
}
