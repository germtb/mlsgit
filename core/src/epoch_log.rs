//! Decoupled MLS control plane stored on a strictly linear orphan ref (`refs/mlsgit/epoch`).
//!
//! Each commit `C_E` (parent = `C_{E-1}`) carries:
//!   - `epoch_meta.json`: signed metadata (`prev_meta_hash`, `prev_epoch_authenticator`, `epoch_authenticator`,
//!                        `secret_commitment`, `author_id`, `roster`, `checkpoints`)
//!   - `commit.mls`     : OpenMLS Commit bytes transitioning `E-1 -> E` (`E > 0`)
//!   - `prev_key.enc`   : `epoch_secret[E-1]` wrapped under `epoch_secret[E]` (`E > 0`)
//!   - `welcome.mls`    : HPKE-encrypted OpenMLS Welcome (on `welcome` / recovery epochs)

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
use crate::keychain::StorageKey;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

pub const EPOCH_REF: &str = "refs/mlsgit/epoch";
pub const REMOTE_EPOCH_REF: &str = "refs/remotes/origin/mlsgit/epoch";

fn sha256_32(data: &[u8]) -> [u8; 32] {
    hash_meta_bytes(data).try_into().unwrap_or([0u8; 32])
}

fn to_arr_32(bytes: &[u8]) -> [u8; 32] {
    if bytes.len() == 32 {
        bytes.try_into().unwrap_or([0u8; 32])
    } else {
        sha256_32(bytes)
    }
}

/// Fetch `refs/mlsgit/epoch` from `origin` (strictly fast-forward — NO `+` force-fetch).
/// Returns `true` ONLY when `git fetch` genuinely succeeded (callers MUST NOT treat a failed
/// fetch as fresh remote state during crash-backup recovery!).
pub fn fetch_epoch_ref(root: &Path) -> bool {
    if !crate::ops::has_origin(root) {
        return false;
    }
    match git::git_run(
        root,
        &[
            "fetch",
            "--no-write-fetch-head",
            "--prune",
            "origin",
            &format!("{}:{}", EPOCH_REF, REMOTE_EPOCH_REF),
        ],
    ) {
        Ok(_) => true,
        Err(e) => {
            let msg = e.to_string();
            if !msg.contains("couldn't find remote ref") {
                eprintln!("mlsgit warning: failed to fetch {} from origin: {}", EPOCH_REF, msg);
            }
            false
        }
    }
}

pub fn resolve_ref(root: &Path, ref_name: &str) -> Option<String> {
    git::git_run(root, &["rev-parse", "--verify", "--quiet", ref_name])
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn read_epoch_meta(root: &Path, rev: &str) -> anyhow::Result<EpochMeta> {
    Ok(serde_json::from_slice(&git::show_rev_blob(root, rev, "epoch_meta.json")?)?)
}

pub fn latest_epoch_ref(root: &Path) -> Option<String> {
    match (resolve_ref(root, EPOCH_REF), resolve_ref(root, REMOTE_EPOCH_REF)) {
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

pub fn latest_epoch_number(root: &Path) -> u64 {
    latest_epoch_ref(root)
        .and_then(|r| read_epoch_meta(root, &r).ok())
        .map(|m| m.epoch)
        .unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
pub fn write_epoch_commit(
    root: &Path,
    parent_oid: Option<&str>,
    meta: &EpochMeta,
    commit_mls: Option<&[u8]>,
    welcome_mls: Option<&[u8]>,
    prev_key_enc: Option<&[u8]>,
) -> anyhow::Result<String> {
    let mut tree_lines = vec![format!(
        "100644 blob {}\tepoch_meta.json",
        git::hash_object_write(root, &serde_json::to_vec(meta)?)?
    )];
    for (name, data) in [
        ("commit.mls", commit_mls),
        ("welcome.mls", welcome_mls),
        ("prev_key.enc", prev_key_enc),
    ] {
        if let Some(bytes) = data {
            tree_lines.push(format!("100644 blob {}\t{}", git::hash_object_write(root, bytes)?, name));
        }
    }
    tree_lines.sort();
    let tree_oid = git::git_run_stdin(root, &["mktree"], format!("{}\n", tree_lines.join("\n")).as_bytes())?
        .trim()
        .to_string();

    let msg = format!("mlsgit: epoch {}", meta.epoch);
    let mut args = vec!["-c", "commit.gpgsign=false", "commit-tree", &tree_oid];
    if let Some(p) = parent_oid {
        args.extend(["-p", p]);
    }
    args.extend(["-m", &msg]);
    let commit_oid = git::git_run(root, &args)?.trim().to_string();
    match parent_oid {
        Some(old) => git::git_run(root, &["update-ref", EPOCH_REF, &commit_oid, old])?,
        None => git::git_run(root, &["update-ref", EPOCH_REF, &commit_oid])?,
    };
    Ok(commit_oid)
}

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
    let chain_before = parent_oid
        .and_then(|p| verify_epoch_chain(root, p, group_id, None).ok())
        .unwrap_or_default();
    let prev_epoch = chain_before.last().map(|(_, m)| m.epoch).unwrap_or(0);
    let prev_roster = chain_before.last().map(|(_, m)| m.roster.as_slice()).unwrap_or(&[]);
    let welcome_bytes = welcome_mls.map(|(_, b)| b);
    let mut meta = EpochMeta {
        v: PROTOCOL_VERSION,
        group_id: B64.encode(group_id),
        epoch,
        prev_meta_hash,
        prev_epoch_authenticator: prev_auth.to_vec(),
        epoch_authenticator: auth.to_vec(),
        secret_commitment: compute_secret_commitment(epoch_secret, group_id, epoch),
        author_id: author_id.to_string(),
        roster,
        welcomed_member_id: welcome_mls.map(|(m, _)| m.to_string()),
        checkpoints: snapshot_checkpoints(root, group_id, &chain_before, prev_epoch, prev_roster),
        sig: Vec::new(),
    };
    let payload = meta.signing_payload_for_blobs(
        group_id,
        commit_mls.unwrap_or(&[]),
        welcome_bytes.unwrap_or(&[]),
        prev_key_enc.unwrap_or(&[]),
    );
    meta.sig = mls::sign_bytes(keys, &payload)?;
    write_epoch_commit(root, parent_oid, &meta, commit_mls, welcome_bytes, prev_key_enc)
}

/// Walk and cryptographically verify the linear control-plane chain `C_0 .. C_E` at `tip_rev`
/// using Lean-verified `mlsgit_tcb::protocol::verify_epoch_chain_decision` over real 32-byte hashes.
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
                    "epoch_meta.json" | "commit.mls" | "welcome.mls" | "prev_key.enc"
                )
        });
        let meta_raw = git::show_rev_blob(root, oid, "epoch_meta.json")?;
        let meta: EpochMeta = serde_json::from_slice(&meta_raw)?;
        if meta.v != PROTOCOL_VERSION || meta.group_id != expected_gid_b64 {
            anyhow::bail!("epoch_meta.json version or group_id mismatch on {}", &oid[..8]);
        }
        if meta.secret_commitment.len() != 32 {
            anyhow::bail!("epoch {} on refs/mlsgit/epoch is missing 32-byte secret_commitment", meta.epoch);
        }
        // Reject duplicate `member_id` via Lean-verified `validate_roster_unique` (prevents key shadowing!).
        let id_hashes: Vec<[u8; 32]> = meta
            .roster
            .iter()
            .map(|m| sha256_32(m.member_id.as_bytes()))
            .collect();
        if !crate::protocol::validate_roster_unique(&id_hashes) {
            anyhow::bail!(
                "duplicate member_id in refs/mlsgit/epoch roster at epoch {}",
                meta.epoch
            );
        }
        // Pass-5 Bug #2 fix: enforce exact fixed subject `mlsgit: epoch <N>` on `refs/mlsgit/epoch`
        // (blocks smuggling arbitrary plaintext in epoch commit messages past pre-push & remote helper!).
        let raw_commit = git::cat_file_commit(root, oid)?;
        let commit_msg = raw_commit
            .windows(2)
            .position(|w| w == b"\n\n")
            .and_then(|pos| std::str::from_utf8(&raw_commit[pos + 2..]).ok())
            .unwrap_or("")
            .trim();
        let expected_msg = format!("mlsgit: epoch {}", meta.epoch);
        if commit_msg != expected_msg {
            anyhow::bail!(
                "unexpected commit message on refs/mlsgit/epoch commit {} (expected '{}')",
                &oid[..8.min(oid.len())],
                expected_msg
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

        let parents = if idx == 0 { Vec::new() } else { git::commit_parents(root, oid)? };
        let (has_single_parent, parent_oid_hash) = if parents.len() == 1 {
            (true, sha256_32(parents[0].as_bytes()))
        } else {
            (false, [0u8; 32])
        };

        let roster_src = if idx == 0 { &meta.roster } else { &chain[idx - 1].1.roster };
        let signer_key = roster_src
            .iter()
            .find(|m| m.member_id == meta.author_id)
            .map(|m| m.signature_key.clone());

        let payload = meta.signing_payload_for_blobs(
            expected_group_id,
            &commit_mls,
            &welcome_mls,
            &prev_key_enc,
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

    if let Err(code) = crate::protocol::verify_epoch_chain_decision(&steps, pinned_gen.is_some(), &pinned_genesis_hash) {
        let msg = match code {
            1 => "refs/mlsgit/epoch is empty",
            2 => "unexpected entry inside refs/mlsgit/epoch commit",
            3 => "non-sequential epoch on refs/mlsgit/epoch",
            4 => "refs/mlsgit/epoch genesis mismatch against pinned genesis_oid (possible history rewrite!)",
            5 => "genesis epoch 0 must have empty prev hashes",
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

/// Verify `chain[epoch]` was genuinely signed by `(sender_id, sender_sig_key)` (transitive join anti-hijack).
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
    let payload = meta.signing_payload_for_blobs(group_id, &commit_mls, &welcome_mls, &prev_key_enc);
    verify_ed25519(sender_sig_key, &payload, &meta.sig)
}

// --- Verifiable Backward Key Ladder (`prev_key.enc`) ---

pub fn unwrap_key_ladder_counted(
    root: &Path,
    chain: &[(String, EpochMeta)],
    local_epoch: u64,
    live_secret: Vec<u8>,
    group_id: &[u8],
) -> anyhow::Result<(EpochKeyArchive, usize)> {
    if (local_epoch as usize) >= chain.len() {
        anyhow::bail!(
            "MLS epoch {} exceeds refs/mlsgit/epoch chain length {}",
            local_epoch,
            chain.len()
        );
    }
    let mut archive = EpochKeyArchive::with_secret(local_epoch, live_secret.clone());
    for (_, m) in chain.iter().take((local_epoch as usize) + 1) {
        archive.insert_roster(m.epoch, m.roster.clone());
    }
    let mut cur_secret = live_secret;
    let mut rungs = Vec::with_capacity(local_epoch as usize);
    let mut candidates = Vec::with_capacity(local_epoch as usize);

    for e in (1..=local_epoch as usize).rev() {
        let (oid_e, meta_e) = &chain[e];
        let (_, meta_prev) = &chain[e - 1];
        let unwrapped = git::show_rev_blob(root, oid_e, "prev_key.enc").ok().and_then(|blob| {
            unwrap_prev_epoch_secret(&blob, group_id, meta_e.epoch, &meta_prev.epoch_authenticator, &cur_secret).ok()
        });
        let has_commitment = !meta_prev.secret_commitment.is_empty();
        let expected_commitment = to_arr_32(&meta_prev.secret_commitment);
        let (decrypt_ok, computed_commitment) = match &unwrapped {
            Some(s) => (true, to_arr_32(&compute_secret_commitment(s, group_id, meta_prev.epoch))),
            None => (false, [0u8; 32]),
        };
        let chosen = if decrypt_ok && (!has_commitment || computed_commitment == expected_commitment) {
            unwrapped
        } else {
            None
        };
        if let Some(ref s) = chosen { cur_secret = s.clone(); }
        rungs.push(crate::protocol::LadderRungData {
            decrypt_ok, has_commitment, computed_commitment, expected_commitment,
        });
        candidates.push((meta_prev.epoch, chosen));
    }

    let accepted = crate::protocol::unwrap_ladder_decision(&rungs);
    for (ep, sec) in candidates.iter().take(accepted) {
        if let Some(s) = sec { archive.insert(*ep, s.clone()); }
    }
    if accepted < rungs.len() {
        eprintln!(
            "mlsgit warning: poisoned prev_key.enc at epoch {}; stopping unwrap (live epoch {} remains operational)",
            local_epoch - (accepted as u64),
            local_epoch
        );
    }
    Ok((archive, accepted))
}

const SECRETS_JOURNAL_MAGIC: &[u8; 5] = b"MLSK1";
const SECRETS_JOURNAL_AAD: &[u8] = b"mlsgit-epoch-secrets-v1";

fn secrets_journal_path(paths: &MlsGitPaths) -> std::path::PathBuf {
    paths.state_dir().join("epoch_secrets.enc")
}

/// Load the local append-only AES-256-GCM-SIV epoch-secret journal (`epoch_secrets.enc`).
pub fn load_epoch_secrets_journal(
    paths: &MlsGitPaths,
    sk: &StorageKey,
) -> std::collections::BTreeMap<u64, Vec<u8>> {
    let p = secrets_journal_path(paths);
    let Ok(raw) = std::fs::read(&p) else {
        return std::collections::BTreeMap::new();
    };
    if raw.len() < 5 + 12 + 16 || &raw[..5] != SECRETS_JOURNAL_MAGIC {
        return std::collections::BTreeMap::new();
    }
    let Ok(pt) = crate::aead::aead_siv_decrypt(sk, &raw[5..17], &raw[17..], SECRETS_JOURNAL_AAD)
    else {
        return std::collections::BTreeMap::new();
    };
    let Ok(encoded): Result<std::collections::BTreeMap<u64, String>, _> =
        serde_json::from_slice(&pt)
    else {
        return std::collections::BTreeMap::new();
    };
    let mut out = std::collections::BTreeMap::new();
    for (ep, b64) in encoded {
        if let Ok(bytes) = B64.decode(b64.trim()) {
            out.insert(ep, bytes);
        }
    }
    out
}

/// Monotonically merge and atomically persist `(epoch -> secret)` into `epoch_secrets.enc`.
/// Never removes previously persisted epochs (enforces Decryption Monotonicity `S_before ⊆ S_after`).
pub fn persist_epoch_secrets_journal(
    paths: &MlsGitPaths,
    sk: &StorageKey,
    additions: &std::collections::BTreeMap<u64, Vec<u8>>,
) -> anyhow::Result<()> {
    if additions.is_empty() {
        return Ok(());
    }
    let mut merged = load_epoch_secrets_journal(paths, sk);
    let before_len = merged.len();
    for (&ep, sec) in additions {
        merged.entry(ep).or_insert_with(|| sec.clone());
    }
    if merged.len() == before_len && secrets_journal_path(paths).exists() {
        return Ok(());
    }
    let encoded: std::collections::BTreeMap<u64, String> =
        merged.iter().map(|(&ep, s)| (ep, B64.encode(s))).collect();
    let json = serde_json::to_vec(&encoded)?;
    let (nonce, ct) = crate::aead::aead_siv_encrypt(sk, &json, SECRETS_JOURNAL_AAD)?;
    let mut buf = Vec::with_capacity(5 + 12 + ct.len());
    buf.extend_from_slice(SECRETS_JOURNAL_MAGIC);
    buf.extend_from_slice(&nonce);
    buf.extend_from_slice(&ct);
    crate::paths::write_file_0600(&secrets_journal_path(paths), &buf)
}

/// Merge commitment-verified cached journal secrets with the unwrapped ladder using the Lean-verified
/// `merge_decryptable_epochs` decision so no poisoned `prev_key.enc` can shrink historical decryption.
fn merge_archive_with_journal(
    paths: &MlsGitPaths,
    sk: &StorageKey,
    chain: &[(String, EpochMeta)],
    group_id: &[u8],
    local_epoch: u64,
    archive: &mut EpochKeyArchive,
) -> anyhow::Result<()> {
    let journal = load_epoch_secrets_journal(paths, sk);
    let len = (local_epoch as usize) + 1;
    let mut known_before = vec![false; len];
    let mut newly_unwrapped = vec![false; len];
    let mut verified_cached: std::collections::BTreeMap<u64, Vec<u8>> =
        std::collections::BTreeMap::new();

    for e in 0..len {
        let ep = e as u64;
        if archive.get(ep).is_some() {
            newly_unwrapped[e] = true;
        }
        if let Some(sec) = journal.get(&ep) {
            let commit_ok = chain.get(e).is_some_and(|(_, m)| {
                m.secret_commitment.is_empty()
                    || compute_secret_commitment(sec, group_id, ep) == m.secret_commitment
            });
            if commit_ok {
                known_before[e] = true;
                verified_cached.insert(ep, sec.clone());
            }
        }
    }

    let merged_mask = crate::protocol::merge_decryptable_epochs(&known_before, &newly_unwrapped);
    let mut to_persist = std::collections::BTreeMap::new();
    for (e, &keep) in merged_mask.iter().enumerate() {
        if !keep {
            continue;
        }
        let ep = e as u64;
        if let Some(s) = archive.get(ep) {
            to_persist.insert(ep, s.to_vec());
        } else if let Some(s) = verified_cached.get(&ep) {
            archive.insert(ep, s.clone());
            to_persist.insert(ep, s.clone());
        }
    }
    persist_epoch_secrets_journal(paths, sk, &to_persist)
}

pub fn sync_and_resolve_archive(
    root: &Path,
    paths: &MlsGitPaths,
    sk: &StorageKey,
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    group_id: &[u8],
    expected_genesis_oid: Option<&str>,
) -> anyhow::Result<(EpochKeyArchive, u64)> {
    let tip = latest_epoch_ref(root)
        .ok_or_else(|| anyhow::anyhow!("missing control plane ref `{}` (run `mlsgit sync` or `mlsgit init`)", EPOCH_REF))?;
    if let Some(local_oid) = resolve_ref(root, EPOCH_REF) {
        if local_oid != tip && git::git_run(root, &["merge-base", "--is-ancestor", &local_oid, &tip]).is_err() {
            anyhow::bail!("refs/mlsgit/epoch history rewrite detected: remote tip is NOT a fast-forward descendant of local verified ref");
        }
    }
    let chain = verify_epoch_chain(root, &tip, group_id, expected_genesis_oid)?;
    let tip_epoch = chain.last().map(|(_, m)| m.epoch).unwrap_or(0);
    let cur = group.epoch().as_u64();
    if tip_epoch < cur {
        anyhow::bail!("epoch rollback detected: remote epoch {}, local epoch {}", tip_epoch, cur);
    }

    let check_live = |group: &MlsGroup, meta: &EpochMeta, sec: &[u8]| -> anyhow::Result<()> {
        let mut live_roster = crate::ops::snapshot_roster(group)?;
        live_roster.sort();
        let mut meta_roster = meta.roster.clone();
        meta_roster.sort();
        if meta.epoch_authenticator != mls::tree_hash(group) || meta_roster != live_roster {
            anyhow::bail!("OpenMLS state at epoch {} diverged from signed epoch_meta.json", meta.epoch);
        }
        if compute_secret_commitment(sec, group_id, meta.epoch) != meta.secret_commitment {
            anyhow::bail!("OpenMLS epoch {} secret_commitment mismatch in epoch_meta.json", meta.epoch);
        }
        Ok(())
    };

    // Decryption Monotonicity guard: BEFORE OpenMLS advances past `cur` (destroying `epoch_secret[cur]`),
    // unwrap and persist `0..=cur` into our append-only `epoch_secrets.enc` journal (failing closed on
    // disk/write error so OpenMLS NEVER destroys a secret that wasn't safely persisted first!).
    if tip_epoch > cur {
        let cur_sec = mls::export_epoch_secret(provider, group)?;
        let (mut pre_archive, _) =
            unwrap_key_ladder_counted(root, &chain, cur, cur_sec, group_id)?;
        merge_archive_with_journal(paths, sk, &chain, group_id, cur, &mut pre_archive)?;
    }

    for (oid, meta) in &chain {
        if meta.epoch <= cur { continue; }
        let commit_bytes = git::show_rev_blob(root, oid, "commit.mls")?;
        mls::process_commit(provider, group, &commit_bytes)?;
        let stepped_sec = mls::export_epoch_secret(provider, group)?;
        check_live(group, meta, &stepped_sec)?;
    }
    if group.epoch().as_u64() > cur {
        provider.flush()?;
    }

    let local_epoch = group.epoch().as_u64();
    let (local_oid, local_meta) = chain
        .get(local_epoch as usize)
        .ok_or_else(|| anyhow::anyhow!("local MLS epoch {} not found on refs/mlsgit/epoch", local_epoch))?;
    let live_secret = mls::export_epoch_secret(provider, group)?;
    check_live(group, local_meta, &live_secret)?;
    let _ = git::git_run(root, &["update-ref", EPOCH_REF, local_oid]);
    let (mut archive, _) = unwrap_key_ladder_counted(root, &chain, local_epoch, live_secret, group_id)?;
    merge_archive_with_journal(paths, sk, &chain, group_id, local_epoch, &mut archive)?;
    Ok((archive, tip_epoch))
}

fn evicted_archive(
    paths: &MlsGitPaths,
    sk: &StorageKey,
    provider: &SqliteProvider,
    group: &MlsGroup,
    group_id: &[u8],
    genesis: Option<&str>,
) -> anyhow::Result<EpochKeyArchive> {
    let tip = latest_epoch_ref(&paths.root).ok_or_else(|| anyhow::anyhow!("missing refs/mlsgit/epoch"))?;
    let chain = verify_epoch_chain(&paths.root, &tip, group_id, genesis)?;
    let secret = mls::export_epoch_secret(provider, group)?;
    let local_epoch = group.epoch().as_u64();
    let (mut archive, _) = unwrap_key_ladder_counted(&paths.root, &chain, local_epoch, secret, group_id)?;
    let _ = merge_archive_with_journal(paths, sk, &chain, group_id, local_epoch, &mut archive);
    Ok(archive)
}

/// Crash- and network-partition-atomic recovery (caller MUST hold `sync.lock`):
/// If `mls.sqlite.bak` remains from an interrupted or indeterminate `advance_epoch` push,
/// reconcile against `refs/remotes/origin/mlsgit/epoch` (if remote diverged without our local commit,
/// or if local SQLite is ahead of `refs/mlsgit/epoch`, cleanly restore the pre-advance backup + parent ref;
/// if remote already contains our local commit, simply clean up the `.bak` files!).
pub fn recover_crashed_epoch_backup(
    paths: &MlsGitPaths,
    storage_key: &StorageKey,
    group_id: &[u8],
    genesis: Option<&str>,
) {
    recover_crashed_epoch_backup_inner(paths, storage_key, group_id, genesis, false);
}

/// Online variant called by `mlsgit sync` right after a fresh `git fetch` succeeded: if `remote_oid`
/// is STILL strictly behind `local_oid`, our indeterminate push NEVER reached `origin`, so roll back
/// cleanly to break the liveness deadlock!
pub fn recover_crashed_epoch_backup_online(
    paths: &MlsGitPaths,
    storage_key: &StorageKey,
    group_id: &[u8],
    genesis: Option<&str>,
) {
    let Ok(lock_file) = OpenOptions::new().create(true).read(true).write(true).open(paths.sync_lock()) else {
        return;
    };
    if lock_file.lock().is_ok() {
        recover_crashed_epoch_backup_inner(paths, storage_key, group_id, genesis, true);
        let _ = lock_file.unlock();
    }
}

/// Atomically copy `src` to `dst` with `0600` permissions via temp-file + `sync_all` + `rename`
/// so a mid-copy crash can NEVER leave a partial `.bak` or corrupt `mls.sqlite` on disk.
pub fn atomic_copy_0600(src: &Path, dst: &Path) -> anyhow::Result<()> {
    let data = std::fs::read(src)?;
    crate::paths::write_file_0600(dst, &data)
}

fn recover_crashed_epoch_backup_inner(
    paths: &MlsGitPaths,
    storage_key: &StorageKey,
    group_id: &[u8],
    genesis: Option<&str>,
    remote_freshly_fetched: bool,
) {
    let sync_bak = paths.state_dir().join("mls.sqlite.sync.bak");
    if sync_bak.exists() {
        let _ = atomic_copy_0600(&sync_bak, &paths.mls_sqlite());
        let _ = std::fs::remove_file(&sync_bak);
    }

    let bak = paths.state_dir().join("mls.sqlite.bak");
    if !bak.exists() {
        return;
    }
    let id_bak = paths.state_dir().join("identity.toml.bak");
    let oid_bak = paths.state_dir().join("epoch.parent.bak");
    let owner_bak = paths.state_dir().join("epoch.owner.bak");
    // 2D defense: if another local clone/worktree created `mls.sqlite.bak`, NEVER roll back
    // using this clone's potentially stale `refs/mlsgit/epoch` (prevents OwnPrivateMessage bricking!).
    if let Ok(owner) = std::fs::read_to_string(&owner_bak) {
        let this_git_dir = std::fs::canonicalize(paths.git_dir())
            .unwrap_or_else(|_| paths.git_dir().to_path_buf())
            .to_string_lossy()
            .into_owned();
        if !owner.trim().is_empty() && owner.trim() != this_git_dir {
            return;
        }
    }

    let local_oid = resolve_ref(&paths.root, EPOCH_REF);
    let remote_oid = resolve_ref(&paths.root, REMOTE_EPOCH_REF);
    // Fail-safe on transient open error: NEVER assume `db_ahead = true` (rolling back an accepted
    // commit on transient I/O error would delete our post-commit leaf key -> OwnPrivateMessage lockout!).
    let db_ahead = SqliteProvider::open(&paths.mls_sqlite(), storage_key)
        .and_then(|p| mls::load_group(&p, group_id))
        .map(|g| g.epoch().as_u64() > latest_epoch_number(&paths.root))
        .unwrap_or(false);
    let decision = match (local_oid.as_deref(), remote_oid.as_deref()) {
        (Some(l), Some(r)) if l != r => {
            let local_in_remote =
                git::git_run(&paths.root, &["merge-base", "--is-ancestor", l, r]).is_ok();
            let remote_in_local =
                git::git_run(&paths.root, &["merge-base", "--is-ancestor", r, l]).is_ok();
            let remote_authentic = if !local_in_remote && !remote_in_local {
                verify_epoch_chain(&paths.root, r, group_id, genesis).is_ok()
            } else {
                false
            };
            crate::policy::decide_recovery_action(
                db_ahead,
                true,
                local_in_remote,
                remote_in_local,
                remote_authentic,
                remote_freshly_fetched,
            )
        }
        (Some(_), None) => crate::policy::decide_recovery_action(
            db_ahead,
            true,
            false,
            true,
            false,
            remote_freshly_fetched,
        ),
        _ => crate::policy::decide_recovery_action(
            db_ahead,
            false,
            false,
            false,
            false,
            remote_freshly_fetched,
        ),
    };

    match decision {
        crate::policy::RecoveryDecision::RollbackAndClear => {
            let _ = atomic_copy_0600(&bak, &paths.mls_sqlite());
            if id_bak.exists() {
                let _ = atomic_copy_0600(&id_bak, &paths.identity_toml());
            }
            if let Ok(old_oid) = std::fs::read_to_string(&oid_bak) {
                let o = old_oid.trim();
                if !o.is_empty() {
                    let _ = git::git_run(&paths.root, &["update-ref", EPOCH_REF, o]);
                }
            }
        }
        crate::policy::RecoveryDecision::KeepIndeterminate => {
            return;
        }
        crate::policy::RecoveryDecision::CommitAndClear => {}
    }
    if let Ok(meta) = std::fs::metadata(&bak) {
        let _ = std::fs::write(&bak, vec![0u8; meta.len() as usize]);
    }
    let _ = std::fs::remove_file(&bak);
    let _ = std::fs::remove_file(&id_bak);
    let _ = std::fs::remove_file(&oid_bak);
    let _ = std::fs::remove_file(&owner_bak);
}

/// Single unified transaction guard for epoch-advancing mutations (`mls.sqlite.bak` +
/// `identity.toml.bak` + `epoch.parent.bak` + `epoch.owner.bak`). Paired with `recover_crashed_epoch_backup_inner`.
pub struct EpochTx {
    root: std::path::PathBuf,
    db_path: std::path::PathBuf,
    bak_path: std::path::PathBuf,
    id_path: std::path::PathBuf,
    id_bak_path: std::path::PathBuf,
    oid_bak_path: std::path::PathBuf,
    owner_bak_path: std::path::PathBuf,
    old_epoch_oid: String,
    committed: bool,
}

impl EpochTx {
    pub fn begin(root: &Path, paths: &MlsGitPaths, old_epoch_oid: &str) -> anyhow::Result<Self> {
        let db_path = paths.mls_sqlite();
        let bak_path = paths.state_dir().join("mls.sqlite.bak");
        let id_path = paths.identity_toml();
        let id_bak_path = paths.state_dir().join("identity.toml.bak");
        let oid_bak_path = paths.state_dir().join("epoch.parent.bak");
        let owner_bak_path = paths.state_dir().join("epoch.owner.bak");
        if bak_path.exists() {
            anyhow::bail!(
                "a previous epoch push outcome is still unresolved (recovery backup exists); run `mlsgit sync` once online before advancing another epoch"
            );
        }
        let owner_git_dir = std::fs::canonicalize(paths.git_dir())
            .unwrap_or_else(|_| paths.git_dir().to_path_buf())
            .to_string_lossy()
            .into_owned();
        atomic_copy_0600(&db_path, &bak_path)?;
        atomic_copy_0600(&id_path, &id_bak_path)?;
        crate::paths::write_file_0600(&oid_bak_path, old_epoch_oid.as_bytes())?;
        crate::paths::write_file_0600(&owner_bak_path, owner_git_dir.as_bytes())?;
        Ok(Self {
            root: root.to_path_buf(),
            db_path,
            bak_path,
            id_path,
            id_bak_path,
            oid_bak_path,
            owner_bak_path,
            old_epoch_oid: old_epoch_oid.to_string(),
            committed: false,
        })
    }

    pub fn commit(mut self) {
        self.committed = true;
        if let Ok(meta) = std::fs::metadata(&self.bak_path) {
            let _ = std::fs::write(&self.bak_path, vec![0u8; meta.len() as usize]);
        }
        let _ = std::fs::remove_file(&self.bak_path);
        let _ = std::fs::remove_file(&self.id_bak_path);
        let _ = std::fs::remove_file(&self.oid_bak_path);
        let _ = std::fs::remove_file(&self.owner_bak_path);
    }

    pub fn disarm_keep_backups(mut self) {
        self.committed = true;
    }

    fn restore(&mut self) {
        self.committed = true;
        let _ = atomic_copy_0600(&self.bak_path, &self.db_path);
        let _ = std::fs::remove_file(&self.bak_path);
        let _ = atomic_copy_0600(&self.id_bak_path, &self.id_path);
        let _ = std::fs::remove_file(&self.id_bak_path);
        let _ = std::fs::remove_file(&self.oid_bak_path);
        let _ = std::fs::remove_file(&self.owner_bak_path);
        let _ = git::git_run(&self.root, &["update-ref", EPOCH_REF, &self.old_epoch_oid]);
    }

    pub fn rollback(mut self) {
        self.restore();
    }
}

impl Drop for EpochTx {
    fn drop(&mut self) {
        if !self.committed {
            self.restore();
        }
    }
}

/// Run a closure against `mls.sqlite` under a crash-safe `mls.sqlite.sync.bak` snapshot.
pub fn with_sync_backup<T>(
    paths: &MlsGitPaths,
    f: impl FnOnce() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let sync_bak = paths.state_dir().join("mls.sqlite.sync.bak");
    atomic_copy_0600(&paths.mls_sqlite(), &sync_bak)?;
    match f() {
        Ok(val) => {
            let _ = std::fs::remove_file(&sync_bak);
            Ok(val)
        }
        Err(err) => {
            let _ = atomic_copy_0600(&sync_bak, &paths.mls_sqlite());
            let _ = std::fs::remove_file(&sync_bak);
            Err(err)
        }
    }
}

/// Stash a post-commit DB snapshot (`mls.sqlite.pending.<epoch>.<oid>`) when a push fails while
/// remote still shows our parent epoch — defeats hostile-server `OwnPrivateMessage` bricking if
/// the server secretly retained our packfile and publishes `<oid>` later!
pub fn save_pending_own_commit_db(
    paths: &MlsGitPaths,
    epoch: u64,
    commit_oid: &str,
    new_public_key: Option<&[u8]>,
) -> anyhow::Result<()> {
    let pending_db = paths
        .state_dir()
        .join(format!("mls.sqlite.pending.{}.{}", epoch, commit_oid));
    atomic_copy_0600(&paths.mls_sqlite(), &pending_db)?;
    if let Some(pk) = new_public_key {
        let pending_pk = paths
            .state_dir()
            .join(format!("pubkey.pending.{}.{}", epoch, commit_oid));
        crate::paths::write_file_0600(&pending_pk, B64.encode(pk).as_bytes())?;
    }
    Ok(())
}

/// If the verified `refs/mlsgit/epoch` chain contains a stashed `mls.sqlite.pending.<epoch>.<oid>`
/// for our next epoch (`cur + 1`), restore that exact post-commit DB snapshot so our own delayed
/// commit never triggers OpenMLS `OwnPrivateMessage` bricking.
pub fn try_restore_pending_own_commit_db(
    paths: &MlsGitPaths,
    storage_key: &StorageKey,
    group_id: &[u8],
    genesis: Option<&str>,
) {
    let Some(tip) = latest_epoch_ref(&paths.root) else { return };
    let Ok(chain) = verify_epoch_chain(&paths.root, &tip, group_id, genesis) else { return };
    let cur_epoch = match SqliteProvider::open(&paths.mls_sqlite(), storage_key)
        .and_then(|p| mls::load_group(&p, group_id))
    {
        Ok(g) => g.epoch().as_u64(),
        Err(_) => return,
    };
    let next_ep = cur_epoch + 1;
    let next_oid = chain.get(next_ep as usize).map(|(oid, _)| oid.as_str());
    if let Some(oid) = next_oid {
        let pending_db = paths
            .state_dir()
            .join(format!("mls.sqlite.pending.{}.{}", next_ep, oid));
        if pending_db.exists() && atomic_copy_0600(&pending_db, &paths.mls_sqlite()).is_ok() {
            let pending_pk = paths
                .state_dir()
                .join(format!("pubkey.pending.{}.{}", next_ep, oid));
            if let Ok(pk_b64) = std::fs::read_to_string(&pending_pk) {
                if let Ok(mut id) = LocalIdentity::read(&paths.identity_toml()) {
                    id.public_key = pk_b64.trim().to_string();
                    let _ = id.write(&paths.identity_toml());
                }
                let _ = std::fs::remove_file(&pending_pk);
            }
            let _ = std::fs::remove_file(&pending_db);
        }
    }
}

/// Remove obsolete `mls.sqlite.pending.<ep>.<oid>` snapshots ONLY once local MLS epoch >= `<ep>`
/// (never deletes a still-possible future pending commit while remote is stalled at `<ep - 1>`!).
fn cleanup_pending_own_commit_dbs(paths: &MlsGitPaths, local_epoch: u64) {
    let Ok(entries) = std::fs::read_dir(paths.state_dir()) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        let rest = s
            .strip_prefix("mls.sqlite.pending.")
            .or_else(|| s.strip_prefix("pubkey.pending."));
        let Some(rest) = rest else { continue };
        let Some((ep_str, _)) = rest.split_once('.') else { continue };
        let Ok(ep) = ep_str.parse::<u64>() else { continue };
        if ep > local_epoch {
            continue;
        }
        let p = entry.path();
        if s.starts_with("mls.sqlite.pending.") {
            if let Ok(meta) = std::fs::metadata(&p) {
                let _ = std::fs::write(&p, vec![0u8; meta.len() as usize]);
            }
        }
        let _ = std::fs::remove_file(&p);
    }
}

/// Lock-protected, crash-safe sync helper shared by `filter`, `sync`, and `advance_epoch`.
pub fn sync_locked(
    paths: &MlsGitPaths,
    storage_key: &StorageKey,
    group_id: &[u8],
    genesis: Option<&str>,
    allow_evicted_fallback: bool,
) -> anyhow::Result<(SqliteProvider, MlsGroup, LocalIdentity, EpochKeyArchive)> {
    let lock_file = OpenOptions::new().create(true).read(true).write(true).open(paths.sync_lock())?;
    lock_file.lock()?;
    recover_crashed_epoch_backup(paths, storage_key, group_id, genesis);
    try_restore_pending_own_commit_db(paths, storage_key, group_id, genesis);

    let mut identity = LocalIdentity::read(&paths.identity_toml())?;
    let sync_bak = paths.state_dir().join("mls.sqlite.sync.bak");
    atomic_copy_0600(&paths.mls_sqlite(), &sync_bak)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), storage_key)?;
    let mut group = mls::load_group(&provider, group_id)?;

    if identity.evicted_at_epoch.is_some() && allow_evicted_fallback {
        let _ = std::fs::remove_file(&sync_bak);
        let archive = evicted_archive(paths, storage_key, &provider, &group, group_id, genesis)?;
        let _ = lock_file.unlock();
        return Ok((provider, group, identity, archive));
    }

    match sync_and_resolve_archive(&paths.root, paths, storage_key, &provider, &mut group, group_id, genesis) {
        Ok((archive, _)) => {
            let _ = std::fs::remove_file(&sync_bak);
            cleanup_pending_own_commit_dbs(paths, group.epoch().as_u64());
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
                    let archive = evicted_archive(paths, storage_key, &provider, &group, group_id, genesis)?;
                    let _ = lock_file.unlock();
                    return Ok((provider, group, identity, archive));
                }
            } else {
                drop(group);
                drop(provider);
                let _ = atomic_copy_0600(&sync_bak, &paths.mls_sqlite());
                let _ = std::fs::remove_file(&sync_bak);
            }
            let _ = lock_file.unlock();
            Err(err)
        }
    }
}

// --- Signed Branch Checkpoints (`EpochMeta.checkpoints`) ---

/// Shared fast-forward ref snapshotter (prefers remote-tracking descendant over stale local ref).
fn snapshot_refs_ff(
    root: &Path,
    prefixes: &[&str],
    canonicalize: impl Fn(&str, &str) -> Option<String>,
) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    let mut args = vec!["for-each-ref", "--format=%(refname) %(objectname)"];
    args.extend_from_slice(prefixes);
    if let Ok(out) = git::git_run(root, &args) {
        for line in out.lines().map(str::trim).filter(|s| !s.is_empty()) {
            let Some((refname, oid)) = line.split_once(' ') else { continue };
            let Some(key) = canonicalize(refname, oid) else { continue };
            if let Some(existing) = map.get(&key).cloned() {
                if git::git_run(root, &["merge-base", "--is-ancestor", &existing, oid]).is_ok() {
                    map.insert(key, oid.to_string());
                }
            } else {
                map.insert(key, oid.to_string());
            }
        }
    }
    map
}

/// Enforce that `candidate_oid` on `canonical_ref` (e.g. `"refs/heads/main"`) descends from
/// EVERY historical signed `EpochMeta.checkpoints[canonical_ref]` in the authenticated `refs/mlsgit/epoch`
/// chain — prevents a lagging member's epoch advance from ever downgrading an earlier checkpoint!
pub fn verify_ref_against_signed_checkpoints(
    root: &Path,
    chain: &[(String, EpochMeta)],
    canonical_ref: &str,
    candidate_oid: &str,
) -> anyhow::Result<()> {
    crate::policy::verify_ref_checkpoints_monotonic(chain, canonical_ref, candidate_oid, |anc, desc| {
        git::git_run(root, &["merge-base", "--is-ancestor", anc, desc]).is_ok()
    })
    .map_err(|(failed_ep, chk_oid)| {
        anyhow::anyhow!(
            "rollback blocked on '{}': candidate {} is NOT a descendant of signed epoch-{} checkpoint {}",
            canonical_ref,
            &candidate_oid[..8.min(candidate_oid.len())],
            failed_ep,
            &chk_oid[..8.min(chk_oid.len())]
        )
    })
}

/// Unified branch checkpoint snapshotter (Layer 2 — Break 2B defense!):
/// When `origin` exists, snapshots ONLY verified `refs/remotes/origin/*` tips (NEVER unpushed local
/// `refs/heads/*` commits that could lock out teammates!). Falls back to `refs/heads/*` only in
/// local-only repos without an `origin` remote.
pub fn snapshot_checkpoints(
    root: &Path,
    group_id: &[u8],
    chain: &[(String, EpochMeta)],
    live_epoch: u64,
    live_roster: &[ArchivedMember],
) -> BTreeMap<String, String> {
    let expected_gid = B64.encode(group_id);
    let prefixes: &[&str] = if crate::ops::has_origin(root) {
        &["refs/remotes/origin/"]
    } else {
        &["refs/heads/"]
    };
    snapshot_refs_ff(
        root,
        prefixes,
        |refname, oid| {
            let branch = refname
                .strip_prefix("refs/remotes/origin/")
                .or_else(|| refname.strip_prefix("refs/heads/"))?;
            if branch == "HEAD" || branch.starts_with("welcome/") || branch.starts_with("mlsgit/") {
                return None;
            }
            let raw = git::cat_file_commit(root, oid).ok()?;
            let parsed = mlsgit_tcb::seal::parse_git_commit(&raw).ok()?;
            let armor = parsed.gpgsig.as_deref()?;
            let seal = mlsgit_tcb::seal::CommitSeal::from_pgp_armor(armor).ok()?;
            if seal.v != PROTOCOL_VERSION || seal.group_id != expected_gid || seal.parents != parsed.parents {
                return None;
            }
            let canonical_ref = format!("refs/heads/{}", branch);
            if !chain.is_empty() {
                // Break-4 defense: NEVER sign a protected-ref (`main`/`master`) checkpoint that fails
                // to descend from all prior signed checkpoints (prevents hostile-server main stall!).
                if !crate::policy::is_monotonic_checkpoint_candidate(
                    chain,
                    &canonical_ref,
                    oid,
                    |anc, desc| git::git_run(root, &["merge-base", "--is-ancestor", anc, desc]).is_ok(),
                ) {
                    return None;
                }
                crate::ops::integrity::verify_commit_seal_sig(
                    root,
                    oid,
                    group_id,
                    &seal,
                    &parsed.unsigned_payload,
                    chain,
                    live_epoch,
                    live_roster,
                    Some(&canonical_ref),
                )
                .ok()?;
            }
            // Verify tree MerkleDAG, ciphertext headers, and parent monotonicity BEFORE signing any
            // ref OID into `EpochMeta.checkpoints` (blocks broken-tree checkpoint taint on plain HTTPS!).
            crate::ops::integrity::verify_checkpoint_tree_and_parents(root, oid, &seal, &parsed)
                .ok()?;
            Some(canonical_ref)
        },
    )
}

pub fn find_welcome_for_member(
    root: &Path,
    group_id: &[u8],
    expected_genesis_oid: Option<&str>,
    member_id: &str,
) -> anyhow::Result<(u64, Vec<u8>)> {
    let tip = latest_epoch_ref(root)
        .ok_or_else(|| anyhow::anyhow!("no refs/mlsgit/epoch found (has an existing member welcomed you?)"))?;
    let chain = verify_epoch_chain(root, &tip, group_id, expected_genesis_oid)?;
    for (oid, meta) in chain.into_iter().rev() {
        if meta.welcomed_member_id.as_deref() == Some(member_id) {
            return Ok((meta.epoch, git::show_rev_blob(root, &oid, "welcome.mls")?));
        }
    }
    anyhow::bail!("no Welcome found for '{}' on refs/mlsgit/epoch (has a member run `mlsgit welcome {}`?)", member_id, member_id)
}
