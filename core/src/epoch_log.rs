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
    compute_secret_commitment, hash_meta_bytes, unwrap_heal_keys, unwrap_prev_epoch_secret,
    wrap_heal_keys, ArchivedMember, EpochKeyArchive, EpochMeta,
};
use crate::config::{LocalIdentity, PROTOCOL_VERSION};
use crate::crypto::verify_ed25519;
use crate::git;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

pub const EPOCH_REF: &str = "refs/mlsgit/epoch";
pub const REMOTE_EPOCH_REF: &str = "refs/remotes/origin/mlsgit/epoch";

/// Fetch `refs/mlsgit/epoch` from `origin` (strictly fast-forward — NO `+` force-fetch; logs failures).
pub fn fetch_epoch_ref(root: &Path) {
    if crate::ops::has_origin(root) {
        if let Err(e) = git::git_run(
            root,
            &[
                "fetch",
                "--prune",
                "origin",
                &format!("{}:{}", EPOCH_REF, REMOTE_EPOCH_REF),
            ],
        ) {
            let msg = e.to_string();
            // Silence benign "couldn't find remote ref" on brand-new unpushed remotes; warn on real errors.
            if !msg.contains("couldn't find remote ref") {
                eprintln!(
                    "mlsgit warning: failed to fetch {} from origin (possible rewrite or network error): {}",
                    EPOCH_REF, msg
                );
            }
        }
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
#[allow(clippy::too_many_arguments)]
pub fn write_epoch_commit(
    root: &Path,
    parent_oid: Option<&str>,
    meta: &EpochMeta,
    commit_mls: Option<&[u8]>,
    welcome_mls: Option<&[u8]>,
    prev_key_enc: Option<&[u8]>,
    heal_keys_enc: Option<&[u8]>,
) -> anyhow::Result<String> {
    let mut tree_lines = Vec::new();
    let meta_oid = git::hash_object_write(root, &serde_json::to_vec(meta)?)?;
    tree_lines.push(format!("100644 blob {}\tepoch_meta.json", meta_oid));
    for (name, data) in [
        ("commit.mls", commit_mls),
        ("welcome.mls", welcome_mls),
        ("prev_key.enc", prev_key_enc),
        ("heal_keys.enc", heal_keys_enc),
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
    heal_keys_enc: Option<&[u8]>,
) -> anyhow::Result<String> {
    let prev_meta_hash = match parent_oid {
        Some(p) => hash_meta_bytes(&git::show_rev_blob(root, p, "epoch_meta.json")?),
        None => Vec::new(),
    };
    let secret_commitment = compute_secret_commitment(epoch_secret, group_id, epoch);
    let collab_checkpoints = snapshot_collab_checkpoints(root);
    let main_checkpoint = snapshot_main_checkpoint(root);
    let branch_checkpoints = snapshot_branch_checkpoints(root);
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
        &branch_checkpoints,
        commit_mls.unwrap_or(&[]),
        welcome_bytes.unwrap_or(&[]),
        prev_key_enc.unwrap_or(&[]),
        heal_keys_enc.unwrap_or(&[]),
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
        branch_checkpoints,
        sig,
    };
    write_epoch_commit(root, parent_oid, &meta, commit_mls, welcome_bytes, prev_key_enc, heal_keys_enc)
}

/// Walk and cryptographically verify the entire linear control-plane chain `C_0 .. C_E` at `tip_rev`.
/// Delegates chain-integrity & genesis-pinning enforcement to Lean-verified `verify_epoch_chain_decision`.
fn sha256_32(data: &[u8]) -> [u8; 32] {
    let h = hash_meta_bytes(data);
    h.try_into().unwrap_or([0u8; 32])
}

fn to_arr_32(bytes: &[u8]) -> [u8; 32] {
    if bytes.len() == 32 {
        bytes.try_into().unwrap_or([0u8; 32])
    } else {
        sha256_32(bytes)
    }
}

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
    let pinned_gen = expected_genesis_oid.filter(|s| !s.is_empty());
    let pinned_genesis_hash = pinned_gen.map(|g| sha256_32(g.as_bytes())).unwrap_or([0u8; 32]);

    let mut chain: Vec<(String, EpochMeta)> = Vec::with_capacity(oids.len());
    let mut steps: Vec<crate::protocol::EpochStepData> = Vec::with_capacity(oids.len());

    for (idx, oid) in oids.iter().enumerate() {
        let tree_whitelist_ok = git::ls_tree_entries(root, oid)?.into_iter().all(|(mode, path)| {
            git::is_regular_file_mode(&mode)
                && matches!(
                    path.as_str(),
                    "epoch_meta.json" | "commit.mls" | "welcome.mls" | "prev_key.enc" | "heal_keys.enc"
                )
        });
        let meta_raw = git::show_rev_blob(root, oid, "epoch_meta.json")?;
        let meta: EpochMeta = serde_json::from_slice(&meta_raw)?;
        if meta.v != PROTOCOL_VERSION || meta.group_id != expected_gid_b64 {
            anyhow::bail!("epoch_meta.json version or group_id mismatch on {}", &oid[..8]);
        }
        if meta.secret_commitment.len() != 32 {
            anyhow::bail!(
                "epoch {} on refs/mlsgit/epoch is missing required 32-byte secret_commitment",
                meta.epoch
            );
        }

        let commit_mls = if idx == 0 {
            Vec::new()
        } else {
            let cm = git::show_rev_blob(root, oid, "commit.mls")?;
            mls::validate_commit_wire(&cm, expected_group_id, (idx - 1) as u64)?;
            cm
        };
        let prev_key_enc = if idx == 0 { Vec::new() } else { git::show_rev_blob(root, oid, "prev_key.enc")? };
        let welcome_mls = git::show_rev_blob(root, oid, "welcome.mls").unwrap_or_default();
        let heal_keys_enc = git::show_rev_blob(root, oid, "heal_keys.enc").unwrap_or_default();

        let parents = if idx == 0 { Vec::new() } else { git::commit_parents(root, oid)? };
        let (has_single_parent, parent_oid_hash) = if parents.len() == 1 {
            (true, sha256_32(parents[0].as_bytes()))
        } else {
            (false, [0u8; 32])
        };

        let signer_key = if idx == 0 {
            meta.roster
                .iter()
                .find(|m| m.member_id == meta.author_id)
                .map(|m| m.signature_key.clone())
        } else {
            chain[idx - 1]
                .1
                .roster
                .iter()
                .find(|m| m.member_id == meta.author_id)
                .map(|m| m.signature_key.clone())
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
            &meta.branch_checkpoints,
            &commit_mls,
            &welcome_mls,
            &prev_key_enc,
            &heal_keys_enc,
        );
        let sig_valid = match &signer_key {
            Some(sk) => verify_ed25519(sk, &payload, &meta.sig)?,
            None => false,
        };

        steps.push(crate::protocol::EpochStepData {
            epoch: meta.epoch,
            oid_hash: sha256_32(oid.as_bytes()),
            has_single_parent,
            parent_oid_hash,
            meta_hash: sha256_32(&meta_raw),
            prev_meta_hash_empty: meta.prev_meta_hash.is_empty(),
            prev_meta_hash: to_arr_32(&meta.prev_meta_hash),
            auth_hash: to_arr_32(&meta.epoch_authenticator),
            prev_auth_empty: meta.prev_epoch_authenticator.is_empty(),
            prev_auth_hash: to_arr_32(&meta.prev_epoch_authenticator),
            author_in_expected_roster: signer_key.is_some(),
            sig_valid,
            tree_whitelist_ok,
        });
        chain.push((oid.clone(), meta));
    }

    if let Err(code) = crate::protocol::verify_epoch_chain_decision(
        &steps,
        pinned_gen.is_some(),
        &pinned_genesis_hash,
    ) {
        let msg = match code {
            1 => "refs/mlsgit/epoch is empty",
            2 => "unexpected entry inside refs/mlsgit/epoch commit",
            3 => "non-sequential epoch on refs/mlsgit/epoch",
            4 => "refs/mlsgit/epoch genesis mismatch against pinned genesis_oid (possible control-plane history rewrite!)",
            5 => "genesis epoch 0 must have empty prev_epoch_authenticator and prev_meta_hash",
            6 => "non-linear parent on refs/mlsgit/epoch",
            7 => "prev_meta_hash chain break on refs/mlsgit/epoch",
            8 => "prev_epoch_authenticator chain break on refs/mlsgit/epoch",
            9 => "epoch author not in predecessor roster",
            _ => "epoch signature verification FAILED on refs/mlsgit/epoch",
        };
        anyhow::bail!("{}", msg);
    }
    Ok(chain)
}

/// Verify that `chain[epoch]` on `refs/mlsgit/epoch` was genuinely authored & signed by `(sender_id, sender_sig_key)`.
/// Used by `join_phase2` (Break 1 defense) so `welcome_sender`'s Ed25519 signature transitively authenticates
/// `prev_meta_hash` all the way back to `C_0` (`genesis_oid`).
pub fn verify_epoch_signed_by_key(
    root: &Path,
    chain: &[(String, EpochMeta)],
    epoch: u64,
    group_id: &[u8],
    sender_id: &str,
    sender_sig_key: &[u8],
) -> anyhow::Result<bool> {
    let Some((oid, meta)) = chain.get(epoch as usize) else {
        return Ok(false);
    };
    if meta.epoch != epoch || meta.author_id != sender_id {
        return Ok(false);
    }
    let commit_mls = if epoch == 0 { Vec::new() } else { git::show_rev_blob(root, oid, "commit.mls")? };
    let prev_key_enc = if epoch == 0 { Vec::new() } else { git::show_rev_blob(root, oid, "prev_key.enc")? };
    let welcome_mls = git::show_rev_blob(root, oid, "welcome.mls").unwrap_or_default();
    let heal_keys_enc = git::show_rev_blob(root, oid, "heal_keys.enc").unwrap_or_default();
    let payload = EpochMeta::signing_payload(
        group_id,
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
        &meta.branch_checkpoints,
        &commit_mls,
        &welcome_mls,
        &prev_key_enc,
        &heal_keys_enc,
    );
    verify_ed25519(sender_sig_key, &payload, &meta.sig)
}

/// Encrypted local historical-secret cache (`~/.mlsgit/groups/<gid>/secrets_cache.enc`, mode `0600`)
/// encrypted under the OS Keychain `storage_key` (AES-256-GCM). Defeats Break 3: even if a rogue insider
/// pushes a poisoned `prev_key.enc`, existing members NEVER lose their own historical epoch secrets!
fn secrets_cache_aad(group_id: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(32 + group_id.len());
    aad.extend_from_slice(b"mlsgit-secrets-cache-v1");
    crate::crypto::write_len_prefixed(&mut aad, group_id);
    aad
}

fn load_local_secrets(
    paths: &MlsGitPaths,
    storage_key: &crate::keychain::StorageKey,
    group_id: &[u8],
) -> BTreeMap<u64, Vec<u8>> {
    let Ok(raw) = std::fs::read(paths.secrets_cache()) else {
        return BTreeMap::new();
    };
    if raw.len() < crate::crypto::NONCE_SIZE + 16 {
        return BTreeMap::new();
    }
    let (nonce, ct) = raw.split_at(crate::crypto::NONCE_SIZE);
    let Ok(pt) = crate::crypto::aead_decrypt(storage_key, nonce, ct, &secrets_cache_aad(group_id)) else {
        return BTreeMap::new();
    };
    serde_json::from_slice(&pt).unwrap_or_default()
}

fn write_local_secrets(
    paths: &MlsGitPaths,
    storage_key: &crate::keychain::StorageKey,
    group_id: &[u8],
    map: &BTreeMap<u64, Vec<u8>>,
) {
    let Ok(pt) = serde_json::to_vec(map) else { return };
    let Ok((nonce, ct)) = crate::crypto::aead_encrypt(storage_key, &pt, &secrets_cache_aad(group_id)) else {
        return;
    };
    let mut out = Vec::with_capacity(nonce.len() + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    if let Some(p) = paths.secrets_cache().parent() {
        let _ = std::fs::create_dir_all(p);
    }
    if std::fs::write(paths.secrets_cache(), out).is_ok() {
        crate::paths::set_mode_0600(&paths.secrets_cache());
    }
}

pub fn save_local_secret(
    paths: &MlsGitPaths,
    storage_key: &crate::keychain::StorageKey,
    group_id: &[u8],
    epoch: u64,
    secret: &[u8],
) {
    let mut map = load_local_secrets(paths, storage_key, group_id);
    if map.get(&epoch).is_some_and(|v| v.as_slice() == secret) {
        return;
    }
    map.insert(epoch, secret.to_vec());
    write_local_secrets(paths, storage_key, group_id, &map);
}

pub fn save_archive_secrets(
    paths: &MlsGitPaths,
    storage_key: &crate::keychain::StorageKey,
    group_id: &[u8],
    archive: &EpochKeyArchive,
) {
    let mut map = load_local_secrets(paths, storage_key, group_id);
    let mut changed = false;
    for (ep, secret) in archive.iter_secrets() {
        if !secret.is_empty() && map.get(&ep).is_none_or(|v| v.as_slice() != secret) {
            map.insert(ep, secret.to_vec());
            changed = true;
        }
    }
    if changed {
        write_local_secrets(paths, storage_key, group_id, &map);
    }
}

/// Unwrap the immutable `prev_key.enc` backward key ladder `local_epoch -> 0` (with automatic
/// self-healing from any later verified commit's `heal_keys.enc`, strictly validated against
/// each epoch's immutable `secret_commitment` inside Lean-verified `unwrap_ladder_decision`).
pub fn unwrap_key_ladder_counted(
    root: &Path,
    chain: &[(String, EpochMeta)],
    local_epoch: u64,
    live_secret: Vec<u8>,
    group_id: &[u8],
) -> anyhow::Result<(EpochKeyArchive, usize)> {
    let mut archive = EpochKeyArchive::with_secret(local_epoch, live_secret.clone());
    for (_, m) in chain.iter().take((local_epoch as usize) + 1) {
        archive.insert_roster(m.epoch, m.roster.clone());
    }
    let mut cur_secret = live_secret;
    let mut healed_pool: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut rungs = Vec::with_capacity(local_epoch as usize);
    let mut candidates: Vec<(u64, Option<Vec<u8>>)> = Vec::with_capacity(local_epoch as usize);

    for e in (1..=local_epoch as usize).rev() {
        let (oid_e, meta_e) = &chain[e];
        let (_, meta_prev) = &chain[e - 1];

        // Collect any self-healing secrets wrapped under verified `cur_secret` at epoch `e`.
        if let Ok(heal_blob) = git::show_rev_blob(root, oid_e, "heal_keys.enc") {
            if let Ok(map) = unwrap_heal_keys(&heal_blob, group_id, meta_e.epoch, &cur_secret) {
                for (hep, hsec) in map {
                    healed_pool.entry(hep).or_insert(hsec);
                }
            }
        }

        let unwrapped = git::show_rev_blob(root, oid_e, "prev_key.enc").ok().and_then(|blob| {
            unwrap_prev_epoch_secret(
                &blob,
                group_id,
                meta_e.epoch,
                &meta_prev.epoch_authenticator,
                &cur_secret,
            )
            .ok()
        });
        let has_commitment = !meta_prev.secret_commitment.is_empty();
        let expected_commitment = to_arr_32(&meta_prev.secret_commitment);

        let (decrypt_ok, computed_commitment) = match &unwrapped {
            Some(s) => (true, to_arr_32(&compute_secret_commitment(s, group_id, meta_prev.epoch))),
            None => (false, [0u8; 32]),
        };
        let healed_cand = healed_pool.get(&meta_prev.epoch).cloned();
        let (heal_ok, heal_commitment) = match &healed_cand {
            Some(s) => (true, to_arr_32(&compute_secret_commitment(s, group_id, meta_prev.epoch))),
            None => (false, [0u8; 32]),
        };

        let chosen = if decrypt_ok && (!has_commitment || computed_commitment == expected_commitment) {
            unwrapped
        } else if heal_ok && (!has_commitment || heal_commitment == expected_commitment) {
            healed_cand
        } else {
            None
        };
        if let Some(ref s) = chosen {
            cur_secret = s.clone();
        }

        rungs.push(crate::protocol::LadderRungData {
            decrypt_ok,
            heal_ok,
            has_commitment,
            computed_commitment,
            heal_commitment,
            expected_commitment,
        });
        candidates.push((meta_prev.epoch, chosen));
    }

    let accepted = crate::protocol::unwrap_ladder_decision(&rungs);
    for (ep, sec) in candidates.iter().take(accepted) {
        if let Some(s) = sec {
            archive.insert(*ep, s.clone());
        }
    }
    if accepted < rungs.len() {
        let bad_epoch = local_epoch - (accepted as u64);
        eprintln!(
            "mlsgit warning: poisoned or invalid prev_key.enc at epoch {}; stopping historical unwrap (live epoch {} remains operational)",
            bad_epoch, local_epoch
        );
    }
    Ok((archive, accepted))
}

/// If any earlier rung `0..old_epoch` on `refs/mlsgit/epoch` is poisoned/broken, automatically
/// build `heal_keys.enc` from our verified local `secrets_cache.enc` encrypted under `new_secret`
/// so a single `mlsgit remove <rogue>` (or `mlsgit update`) heals history for ALL future joiners!
pub fn build_heal_keys_if_needed(
    root: &Path,
    paths: &MlsGitPaths,
    storage_key: &crate::keychain::StorageKey,
    group_id: &[u8],
    genesis: Option<&str>,
    old_epoch: u64,
    old_secret: &[u8],
    new_epoch: u64,
    new_secret: &[u8],
) -> anyhow::Result<Option<Vec<u8>>> {
    if old_epoch == 0 {
        return Ok(None);
    }
    let Some(tip) = latest_epoch_ref(root) else {
        return Ok(None);
    };
    let chain = verify_epoch_chain(root, &tip, group_id, genesis)?;
    let (ladder_archive, accepted) =
        unwrap_key_ladder_counted(root, &chain, old_epoch, old_secret.to_vec(), group_id)?;
    if accepted as u64 == old_epoch {
        return Ok(None); // Ladder is already 100% healthy — zero overhead!
    }
    let cached = load_local_secrets(paths, storage_key, group_id);
    let mut to_heal: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    for ep in 0..old_epoch {
        if ladder_archive.get(ep).is_none() {
            if let Some(sec) = cached.get(&ep) {
                let commit_ok = chain.get(ep as usize).is_some_and(|(_, m)| {
                    m.secret_commitment.is_empty()
                        || compute_secret_commitment(sec, group_id, ep) == m.secret_commitment
                });
                if commit_ok {
                    to_heal.insert(ep, sec.clone());
                }
            }
        }
    }
    if to_heal.is_empty() {
        return Ok(None);
    }
    eprintln!(
        "mlsgit: automatically healing {} poisoned historical epoch secret(s) in heal_keys.enc at epoch {}",
        to_heal.len(),
        new_epoch
    );
    Ok(Some(wrap_heal_keys(group_id, new_epoch, new_secret, &to_heal)?))
}

/// Unwrap the backward key ladder and merge any verified local cached secrets from `secrets_cache.enc`
/// (ensuring a poisoned `prev_key.enc` never erases existing members' historical decryption — Break 3!).
pub fn unwrap_key_ladder(
    root: &Path,
    paths: &MlsGitPaths,
    storage_key: &crate::keychain::StorageKey,
    chain: &[(String, EpochMeta)],
    local_epoch: u64,
    live_secret: Vec<u8>,
    group_id: &[u8],
) -> anyhow::Result<EpochKeyArchive> {
    let (mut archive, _) = unwrap_key_ladder_counted(root, chain, local_epoch, live_secret, group_id)?;
    let cached = load_local_secrets(paths, storage_key, group_id);
    for (ep, sec) in cached {
        if ep <= local_epoch && archive.get(ep).is_none() {
            let commit_ok = chain.get(ep as usize).is_some_and(|(_, m)| {
                m.secret_commitment.is_empty()
                    || compute_secret_commitment(&sec, group_id, ep) == m.secret_commitment
            });
            if commit_ok {
                archive.insert(ep, sec);
            }
        }
    }
    save_archive_secrets(paths, storage_key, group_id, &archive);
    Ok(archive)
}

/// Sync OpenMLS `group` along the verified linear `refs/mlsgit/epoch` chain and unwrap `prev_key.enc`.
pub fn sync_and_resolve_archive(
    root: &Path,
    paths: &MlsGitPaths,
    storage_key: &crate::keychain::StorageKey,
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

    // Persist our current `epoch_secret` BEFORE advancing OpenMLS (so `max_past_epochs = 0` NEVER
    // destroys our copy if the next commit has a poisoned `prev_key.enc` — Break 3!).
    if let Ok(cur_sec) = mls::export_epoch_secret(provider, group) {
        save_local_secret(paths, storage_key, group_id, cur, &cur_sec);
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
        // Bug #1 fix: verify `meta.secret_commitment` against the REAL OpenMLS `export_epoch_secret`!
        // Blocks a rogue insider from publishing a bogus commitment that would brick future joins.
        let stepped_sec = mls::export_epoch_secret(provider, group)?;
        if compute_secret_commitment(&stepped_sec, group_id, meta.epoch) != meta.secret_commitment {
            anyhow::bail!(
                "OpenMLS epoch {} secret_commitment mismatch in epoch_meta.json (rogue insider forged commitment!)",
                meta.epoch
            );
        }
        save_local_secret(paths, storage_key, group_id, meta.epoch, &stepped_sec);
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
    if compute_secret_commitment(&live_secret, group_id, local_epoch) != local_meta.secret_commitment {
        anyhow::bail!(
            "local OpenMLS epoch {} secret_commitment mismatch in epoch_meta.json",
            local_epoch
        );
    }
    let archive = unwrap_key_ladder(root, paths, storage_key, &chain, local_epoch, live_secret, group_id)?;
    Ok((archive, tip_epoch))
}

/// Lock-protected, crash-safe `sync_and_resolve_archive` wrapper shared by `filter` and `sync`.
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
        let archive = unwrap_key_ladder(&paths.root, paths, storage_key, &chain, group.epoch().as_u64(), secret, group_id)?;
        let _ = lock_file.unlock();
        return Ok((provider, group, identity, archive));
    }

    match sync_and_resolve_archive(&paths.root, paths, storage_key, &provider, &mut group, group_id, genesis) {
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
                    let archive = unwrap_key_ladder(&paths.root, paths, storage_key, &chain, group.epoch().as_u64(), secret, group_id)?;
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

/// Snapshot current `refs/mlsgit/collab/*` tip OIDs (preferring the fast-forward descendant between
/// local and freshly fetched `refs/remotes/origin/mlsgit/collab/*` so stale local refs never shadow remote!).
pub fn snapshot_collab_checkpoints(root: &Path) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(out) = git::git_run(
        root,
        &[
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            "refs/remotes/origin/mlsgit/collab/",
            "refs/mlsgit/collab/",
        ],
    ) {
        for line in out.lines().map(str::trim).filter(|s| !s.is_empty()) {
            let Some((refname, oid)) = line.split_once(' ') else { continue };
            let canonical = refname
                .strip_prefix("refs/remotes/origin/mlsgit/collab/")
                .map(|s| format!("refs/mlsgit/collab/{}", s))
                .unwrap_or_else(|| refname.to_string());
            if let Some(existing) = map.get(&canonical).cloned() {
                if git::git_run(root, &["merge-base", "--is-ancestor", &existing, oid]).is_ok() {
                    map.insert(canonical, oid.to_string());
                }
            } else {
                map.insert(canonical, oid.to_string());
            }
        }
    }
    map
}

/// Snapshot all active VERIFIED branch tips (`refs/heads/*` and `refs/remotes/origin/*`, excluding `welcome/*`)
/// so open PR / feature branches remain mergeable after `mlsgit update`/`remove` WITHOUT checkpointing
/// unverified/unsigned server-injected branches!
pub fn snapshot_branch_checkpoints(root: &Path) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(out) = git::git_run(
        root,
        &[
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            "refs/heads/",
            "refs/remotes/origin/",
        ],
    ) {
        for line in out.lines().map(str::trim).filter(|s| !s.is_empty()) {
            let Some((refname, oid)) = line.split_once(' ') else { continue };
            let name = refname
                .strip_prefix("refs/remotes/origin/")
                .or_else(|| refname.strip_prefix("refs/heads/"))
                .unwrap_or(refname);
            if name == "HEAD" || name.starts_with("welcome/") {
                continue;
            }
            // Only checkpoint branches whose tip carries a valid `CommitSeal` armor (skip unsigned server branches).
            let has_seal = git::cat_file_commit(root, oid)
                .ok()
                .and_then(|b| mlsgit_tcb::seal::parse_git_commit(&b).ok())
                .and_then(|p| p.gpgsig)
                .and_then(|a| mlsgit_tcb::seal::CommitSeal::from_pgp_armor(&a).ok())
                .is_some();
            if !has_seal {
                continue;
            }
            if let Some(existing) = map.get(name).cloned() {
                if git::git_run(root, &["merge-base", "--is-ancestor", &existing, oid]).is_ok() {
                    map.insert(name.to_string(), oid.to_string());
                }
            } else {
                map.insert(name.to_string(), oid.to_string());
            }
        }
    }
    map
}

/// Return ALL signed checkpoint OIDs (`main_checkpoint` + `branch_checkpoints`) recorded when
/// `(author_id, retired_sig_key)` was removed or rotated.
pub fn checkpoints_for_retired_key(
    chain: &[(String, EpochMeta)],
    target_epoch: u64,
    author_id: &str,
    retired_sig_key: Option<&[u8]>,
) -> Vec<String> {
    let collect = |m: &EpochMeta| -> Vec<String> {
        let mut out = Vec::new();
        if let Some(ref cp) = m.main_checkpoint {
            out.push(cp.clone());
        }
        for oid in m.branch_checkpoints.values() {
            if !out.contains(oid) {
                out.push(oid.clone());
            }
        }
        out
    };
    for (_, meta) in chain {
        if meta.epoch <= target_epoch {
            continue;
        }
        let still_same_key = meta.roster.iter().any(|r| {
            r.member_id == author_id
                && retired_sig_key.is_none_or(|k| r.signature_key.as_slice() == k)
        });
        if !still_same_key {
            let cps = collect(meta);
            if !cps.is_empty() {
                return cps;
            }
        }
    }
    chain
        .iter()
        .find_map(|(_, m)| {
            if m.epoch > target_epoch {
                let cps = collect(m);
                (!cps.is_empty()).then_some(cps)
            } else {
                None
            }
        })
        .unwrap_or_default()
}

/// Build raw per-epoch `CollabCheckpointStep` data from `refs/mlsgit/epoch` so Lean-verified
/// `mlsgit_tcb::protocol::verify_unbox_decision` performs the fail-closed retirement & checkpoint walk directly!
pub fn collect_collab_checkpoint_steps(
    root: &Path,
    group_id: &[u8],
    expected_genesis_oid: Option<&str>,
    sender_id: &str,
    retired_sig_key: &[u8],
    raw_envelope: &[u8],
) -> anyhow::Result<Vec<crate::protocol::CollabCheckpointStep>> {
    let tip = latest_epoch_ref(root)
        .ok_or_else(|| anyhow::anyhow!("missing refs/mlsgit/epoch for collab_checkpoint verification"))?;
    let chain = verify_epoch_chain(root, &tip, group_id, expected_genesis_oid)?;
    let collab_ref = format!("refs/mlsgit/collab/{}", sender_id);
    let needle = std::str::from_utf8(raw_envelope).unwrap_or("").trim();
    let mut out = Vec::with_capacity(chain.len());
    for (_, m) in &chain {
        let key_still_live = m
            .roster
            .iter()
            .any(|r| r.member_id == sender_id && r.signature_key.as_slice() == retired_sig_key);
        let (has_collab_checkpoint, envelope_in_checkpoint) = match m.collab_checkpoints.get(&collab_ref) {
            Some(cp_oid) => {
                let present = git::show_rev_blob(root, cp_oid, "events.jsonl")
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .is_some_and(|t| t.lines().any(|l| l.trim() == needle));
                (true, present)
            }
            None => (false, false),
        };
        out.push(crate::protocol::CollabCheckpointStep {
            epoch: m.epoch,
            key_still_live,
            has_collab_checkpoint,
            envelope_in_checkpoint,
        });
    }
    Ok(out)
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
