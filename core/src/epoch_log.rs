//! Decoupled MLS control plane stored on a dedicated strictly linear orphan ref (`refs/mlsgit/epoch`).
//!
//! Each commit `C_E` on `refs/mlsgit/epoch` (parent = `C_{E-1}`) carries:
//!   - `epoch_meta.json`  : signed metadata (`epoch`, `prev_epoch_authenticator`, `epoch_authenticator`,
//!                          `author_id`, `roster`, `plaintext` allowlist, optional `welcomed_member_id`)
//!   - `commit.mls`       : OpenMLS Commit bytes transitioning `E-1 -> E` (for `E > 0`)
//!   - `prev_key.enc`     : `epoch_secret[E-1]` wrapped under `epoch_secret[E]` (backward key ladder, `E > 0`)
//!   - `welcome.mls`      : HPKE-encrypted OpenMLS Welcome (atomic with Add commit on `welcome` epochs)
//!   - `recovery/<id>.enc`: encrypted Cold Recovery MLS device blob (on `backup` epochs)

use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use openmls::prelude::MlsGroup;

use crate::archive::{unwrap_prev_epoch_secret, EpochKeyArchive, EpochMeta};
use crate::config::{RepoConfig, PROTOCOL_VERSION};
use crate::crypto::verify_ed25519;
use crate::git;
use crate::mls::{self, SqliteProvider};

pub const EPOCH_REF: &str = "refs/mlsgit/epoch";
pub const REMOTE_EPOCH_REF: &str = "refs/remotes/origin/mlsgit/epoch";

/// Fetch `refs/mlsgit/epoch` from `origin` into `refs/remotes/origin/mlsgit/epoch` (if origin exists).
pub fn fetch_epoch_ref(root: &Path) {
    if crate::ops::has_origin(root) {
        let _ = git::git_run(
            root,
            &[
                "fetch",
                "--prune",
                "origin",
                &format!("+{}:{}", EPOCH_REF, REMOTE_EPOCH_REF),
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

/// Return the most advanced valid ref between `refs/remotes/origin/mlsgit/epoch` and local `refs/mlsgit/epoch`.
/// Never reads `FETCH_HEAD` or the working tree (eliminates unmerged-branch MLS state poisoning).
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

/// Read the latest verified `plaintext = [...]` allowlist from `refs/mlsgit/epoch` (for stateless `audit`).
pub fn latest_plaintext_allowlist(root: &Path) -> anyhow::Result<Vec<String>> {
    let Some(tip) = latest_epoch_ref(root) else {
        return Ok(Vec::new());
    };
    let meta = read_epoch_meta(root, &tip)?;
    RepoConfig::validate_patterns(&meta.plaintext)?;
    Ok(meta.plaintext)
}

/// Build and commit a new control-plane commit on `refs/mlsgit/epoch` using pure Git plumbing
/// (never touches working tree, index, or `HEAD`).
#[allow(clippy::too_many_arguments)]
pub fn write_epoch_commit(
    root: &Path,
    parent_oid: Option<&str>,
    meta: &EpochMeta,
    commit_mls: Option<&[u8]>,
    welcome_mls: Option<&[u8]>,
    prev_key_enc: Option<&[u8]>,
    recovery_entry: Option<(&str, &[u8])>,
) -> anyhow::Result<String> {
    let mut tree_lines = Vec::new();
    let meta_bytes = serde_json::to_vec(meta)?;
    let meta_oid = git::hash_object_write(root, &meta_bytes)?;
    tree_lines.push(format!("100644 blob {}\tepoch_meta.json", meta_oid));

    if let Some(cm) = commit_mls {
        let oid = git::hash_object_write(root, cm)?;
        tree_lines.push(format!("100644 blob {}\tcommit.mls", oid));
    }
    if let Some(wm) = welcome_mls {
        let oid = git::hash_object_write(root, wm)?;
        tree_lines.push(format!("100644 blob {}\twelcome.mls", oid));
    }
    if let Some(pk) = prev_key_enc {
        let oid = git::hash_object_write(root, pk)?;
        tree_lines.push(format!("100644 blob {}\tprev_key.enc", oid));
    }
    if let Some((rec_id, rec_blob)) = recovery_entry {
        let rec_oid = git::hash_object_write(root, rec_blob)?;
        let sub_tree_spec = format!("100644 blob {}\t{}.enc\n", rec_oid, rec_id);
        let sub_tree_oid = git::git_run_stdin(root, &["mktree"], sub_tree_spec.as_bytes())?;
        tree_lines.push(format!("040000 tree {}\trecovery", sub_tree_oid.trim()));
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

/// Walk and cryptographically verify the entire linear control-plane chain `C_0 .. C_E` at `tip_rev`.
/// Verifies sequential epochs, single-parent linearity, `prev_epoch_authenticator` chaining,
/// `plaintext` pattern safety, and Ed25519 signatures against each predecessor epoch's authenticated roster.
pub fn verify_epoch_chain(
    root: &Path,
    tip_rev: &str,
    expected_group_id: &[u8],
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

    let mut chain: Vec<(String, EpochMeta)> = Vec::with_capacity(oids.len());
    for (idx, oid) in oids.iter().enumerate() {
        let meta = read_epoch_meta(root, oid)?;
        if meta.v != PROTOCOL_VERSION || meta.group_id != expected_gid_b64 {
            anyhow::bail!("epoch_meta.json version or group_id mismatch on {}", &oid[..8]);
        }
        if meta.epoch != idx as u64 {
            anyhow::bail!("non-sequential epoch {} at chain index {}", meta.epoch, idx);
        }
        RepoConfig::validate_patterns(&meta.plaintext)?;

        let commit_mls = if idx == 0 {
            Vec::new()
        } else {
            git::show_rev_blob(root, oid, "commit.mls")?
        };
        let prev_key_enc = if idx == 0 {
            Vec::new()
        } else {
            git::show_rev_blob(root, oid, "prev_key.enc")?
        };

        let signer_key = if idx == 0 {
            if !meta.prev_epoch_authenticator.is_empty() {
                anyhow::bail!("genesis epoch 0 must have empty prev_epoch_authenticator");
            }
            meta.roster
                .iter()
                .find(|m| m.member_id == meta.author_id)
                .map(|m| m.signature_key.clone())
                .ok_or_else(|| anyhow::anyhow!("genesis epoch 0 author '{}' missing from roster", meta.author_id))?
        } else {
            let (prev_oid, prev_meta) = &chain[idx - 1];
            let parents = git::commit_parents(root, oid)?;
            if parents.as_slice() != [prev_oid.as_str()] {
                anyhow::bail!("non-linear parent on refs/mlsgit/epoch at epoch {}", idx);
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
                    anyhow::anyhow!(
                        "epoch {} author '{}' was not in epoch {} roster",
                        idx,
                        meta.author_id,
                        idx - 1
                    )
                })?
        };

        let payload = EpochMeta::signing_payload(
            expected_group_id,
            meta.epoch,
            &meta.prev_epoch_authenticator,
            &meta.epoch_authenticator,
            &meta.author_id,
            &meta.roster,
            &meta.plaintext,
            meta.welcomed_member_id.as_deref(),
            &meta.collab_checkpoints,
            &commit_mls,
            &prev_key_enc,
        );
        if !verify_ed25519(&signer_key, &payload, &meta.sig)? {
            anyhow::bail!("epoch {} signature verification FAILED on refs/mlsgit/epoch", idx);
        }

        chain.push((oid.clone(), meta));
    }
    Ok(chain)
}

/// Sync OpenMLS `group` along the verified linear `refs/mlsgit/epoch` chain (checking `epoch_authenticator`
/// and `roster` against OpenMLS at EVERY intermediate step!) and unwrap the immutable `prev_key.enc`
/// backward key ladder from `local_epoch` down to epoch 0.
pub fn sync_and_resolve_archive(
    root: &Path,
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    group_id: &[u8],
) -> anyhow::Result<(EpochKeyArchive, Vec<String>, u64)> {
    let tip = latest_epoch_ref(root).ok_or_else(|| {
        anyhow::anyhow!("missing control plane ref `{}` (run `mlsgit sync` or `mlsgit init`)", EPOCH_REF)
    })?;
    let chain = verify_epoch_chain(root, &tip, group_id)?;
    let tip_epoch = chain.last().map(|(_, m)| m.epoch).unwrap_or(0);

    // Advance OpenMLS sequentially and cross-check every intermediate epoch against OpenMLS live state.
    for (oid, meta) in &chain {
        let cur = group.epoch().as_u64();
        if meta.epoch <= cur {
            continue;
        }
        if meta.epoch != cur + 1 {
            anyhow::bail!("missing MLS commit for epoch {} on refs/mlsgit/epoch", cur + 1);
        }
        let commit_mls = git::show_rev_blob(root, oid, "commit.mls")?;
        mls::process_commit(provider, group, &commit_mls)?;

        let live_auth = mls::tree_hash(group);
        let mut live_roster = crate::ops::snapshot_roster(group)?;
        live_roster.sort();
        let mut meta_roster = meta.roster.clone();
        meta_roster.sort();
        if meta.epoch_authenticator != live_auth {
            anyhow::bail!(
                "epoch {} authenticator on refs/mlsgit/epoch does not match OpenMLS ratchet tree",
                meta.epoch
            );
        }
        if meta_roster != live_roster {
            anyhow::bail!(
                "epoch {} roster on refs/mlsgit/epoch does not match OpenMLS ratchet tree",
                meta.epoch
            );
        }
    }

    let local_epoch = group.epoch().as_u64();
    let (local_oid, local_meta) = chain
        .get(local_epoch as usize)
        .ok_or_else(|| anyhow::anyhow!("local MLS epoch {} not found on refs/mlsgit/epoch", local_epoch))?;

    // Strictly verify live OpenMLS matches C_{local_epoch}.
    let live_auth = mls::tree_hash(group);
    let mut live_roster = crate::ops::snapshot_roster(group)?;
    live_roster.sort();
    let mut meta_roster = local_meta.roster.clone();
    meta_roster.sort();
    if local_meta.epoch_authenticator != live_auth || meta_roster != live_roster {
        anyhow::bail!(
            "local OpenMLS state at epoch {} diverged from refs/mlsgit/epoch",
            local_epoch
        );
    }

    // Fast-forward local refs/mlsgit/epoch to our verified tip.
    let _ = git::git_run(root, &["update-ref", EPOCH_REF, local_oid]);

    // Unwrap the immutable backward key ladder `C_{local_epoch} -> C_0`.
    let mut cur_secret = mls::export_epoch_secret(provider, group)?;
    let mut archive = EpochKeyArchive::with_secret(local_epoch, cur_secret.clone());
    archive.insert_roster(local_epoch, local_meta.roster.clone());

    for e in (1..=local_epoch as usize).rev() {
        let (oid_e, meta_e) = &chain[e];
        let (_, meta_prev) = &chain[e - 1];
        let prev_key_enc = git::show_rev_blob(root, oid_e, "prev_key.enc")?;
        cur_secret = unwrap_prev_epoch_secret(
            &prev_key_enc,
            group_id,
            meta_e.epoch,
            &meta_prev.epoch_authenticator,
            &cur_secret,
        )?;
        archive.insert(meta_prev.epoch, cur_secret.clone());
        archive.insert_roster(meta_prev.epoch, meta_prev.roster.clone());
    }

    Ok((archive, local_meta.plaintext.clone(), tip_epoch))
}

/// Snapshot current `refs/mlsgit/collab/*` tip OIDs (for `EpochMeta.collab_checkpoints`).
pub fn snapshot_collab_checkpoints(root: &Path) -> std::collections::BTreeMap<String, String> {
    let mut map = std::collections::BTreeMap::new();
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
                    .strip_prefix("refs/remotes/origin/")
                    .map(|r| format!("refs/{}", r))
                    .unwrap_or_else(|| refname.to_string());
                map.entry(canonical).or_insert_with(|| oid.to_string());
            }
        }
    }
    map
}

/// If `sender_id` was removed after `env_epoch` and had a checkpointed `refs/mlsgit/collab/<sender_id>`
/// at their removal epoch, verify `raw_envelope` existed in that checkpoint (blocks post-removal backdating).
pub fn verify_removed_box_checkpoint(
    root: &Path,
    group_id: &[u8],
    sender_id: &str,
    env_epoch: u64,
    raw_envelope: &[u8],
) -> anyhow::Result<()> {
    let Some(tip) = latest_epoch_ref(root) else {
        return Ok(());
    };
    let chain = verify_epoch_chain(root, &tip, group_id)?;
    let removal_meta = chain.iter().find_map(|(_, m)| {
        if m.epoch > env_epoch && !m.roster.iter().any(|r| r.member_id == sender_id) {
            Some(m)
        } else {
            None
        }
    });
    let Some(rem_meta) = removal_meta else {
        return Ok(());
    };
    let collab_ref = format!("refs/mlsgit/collab/{}", sender_id);
    let Some(checkpoint_oid) = rem_meta.collab_checkpoints.get(&collab_ref) else {
        return Ok(());
    };
    let needle = std::str::from_utf8(raw_envelope).unwrap_or("").trim();
    if let Ok(blob) = git::show_rev_blob(root, checkpoint_oid, "events.jsonl") {
        if let Ok(text) = std::str::from_utf8(&blob) {
            if text.lines().any(|l| l.trim() == needle) {
                return Ok(());
            }
        }
    }
    anyhow::bail!(
        "envelope from removed member '{}' was NOT present in checkpointed {} at removal epoch {} (post-removal backdating rejected)",
        sender_id,
        collab_ref,
        rem_meta.epoch
    )
}

/// Find the atomic `welcome.mls` for `member_id` on `refs/mlsgit/epoch` (returns `(epoch, welcome_bytes)`).
pub fn find_welcome_for_member(
    root: &Path,
    group_id: &[u8],
    member_id: &str,
) -> anyhow::Result<(u64, Vec<u8>)> {
    let tip = latest_epoch_ref(root).ok_or_else(|| {
        anyhow::anyhow!("no refs/mlsgit/epoch found (has an existing member welcomed you?)")
    })?;
    let chain = verify_epoch_chain(root, &tip, group_id)?;
    for (oid, meta) in chain.into_iter().rev() {
        if meta.welcomed_member_id.as_deref() == Some(member_id) {
            let bytes = git::show_rev_blob(root, &oid, "welcome.mls")?;
            return Ok((meta.epoch, bytes));
        }
    }
    anyhow::bail!(
        "no Welcome found for '{}' on refs/mlsgit/epoch (has a member run `mlsgit welcome {}`?)",
        member_id,
        member_id
    )
}

/// Collect all encrypted `recovery/*.enc` blobs recorded along `refs/mlsgit/epoch`.
pub fn find_recovery_blobs(root: &Path, group_id: &[u8]) -> anyhow::Result<Vec<Vec<u8>>> {
    let tip = latest_epoch_ref(root).ok_or_else(|| {
        anyhow::anyhow!("no refs/mlsgit/epoch found (run `git fetch` first)")
    })?;
    let chain = verify_epoch_chain(root, &tip, group_id)?;
    let mut blobs = Vec::new();
    for (oid, _) in chain.into_iter().rev() {
        if let Ok(listing) = git::git_run(root, &["ls-tree", "-r", "-z", "--name-only", &oid, "--", "recovery"]) {
            for path in listing.split('\0').filter(|s| s.ends_with(".enc")) {
                if let Ok(b) = git::show_rev_blob(root, &oid, path) {
                    blobs.push(b);
                }
            }
        }
    }
    Ok(blobs)
}
