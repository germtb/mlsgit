use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};

use crate::config::{LocalIdentity, RepoConfig, PROTOCOL_VERSION};
use crate::crypto::{
    compute_leaf_with_mode, compute_merkle_root, parse_git_commit, seal_payload_v2, verify_ed25519,
    CommitSeal, LeafKind,
};
use crate::delta;
use crate::epoch_log;
use crate::filter::{self, FilterContext};
use crate::git;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

enum TreeValidation<'a> {
    /// Authenticated AEAD decryption check (used by `sign_commit` and `verify`).
    Full(&'a FilterContext),
    /// Stateless ciphertext structure check (no keys needed — used by CI/server `audit`).
    Stateless,
}

/// Shared tree validator & domain-separated SHA-256 MerkleDAG builder for `sign`, `verify`, and `audit`.
/// Every content file MUST be encrypted (only strict hardcoded metadata files are unencrypted).
/// When `max_block_epoch` is `Some(ep)`, every encrypted block's epoch MUST satisfy `block.epoch <= ep`
/// (prevents sealing future-epoch file blocks inside a backdated commit seal!).
fn inspect_tree(
    root: &Path,
    tree_oid: &str,
    mode: TreeValidation<'_>,
    max_block_epoch: Option<u64>,
) -> anyhow::Result<(String, usize)> {
    // Bug #1 fix: strict UTF-8 tree enumeration + read every blob directly by its exact Git OID
    // (eliminates lossy-UTF-8 filename aliasing attacks!).
    let entries = git::ls_tree_entries_with_oid(root, tree_oid)?;
    let mut leaves = Vec::new();
    let mut content_count = 0usize;

    for (file_mode, blob_oid, path) in &entries {
        if !git::is_regular_file_mode(file_mode) {
            anyhow::bail!(
                "forbidden non-regular git entry '{}' (mode {}); symlinks and submodules are not permitted",
                path,
                file_mode
            );
        }
        if is_forbidden_private_path(path) {
            anyhow::bail!("forbidden private mlsgit file '{}'", path);
        }
        if path.starts_with(".mlsgit/") && !is_allowed_mlsgit_path(path) {
            anyhow::bail!(
                "forbidden unencrypted file '{}' inside .mlsgit/ (only tracked mlsgit metadata is permitted)",
                path
            );
        }
        if git::is_content_file(path) {
            let blob = git::cat_file_blob(root, blob_oid)?;
            match mode {
                TreeValidation::Full(ctx) => {
                    filter::validate_ciphertext(ctx, path, &blob).map_err(|e| {
                        let err_str = e.to_string();
                        if err_str.contains("ciphertext path mismatch") {
                            anyhow::anyhow!(
                                "mlsgit blocked commit: renamed file '{}' is still encrypted under its old path ({})\n\
                                 To re-encrypt under the new path, run:\n\
                                   git rm --cached -f -- '{}' && git add -- '{}'",
                                path, err_str, path, path
                            )
                        } else {
                            anyhow::anyhow!(
                                "mlsgit blocked plaintext commit: '{}' is not encrypted ({})\n\
                                 Enforced at commit signing (even with --no-verify).\n\
                                 To fix: ensure .gitattributes has `* filter=mlsgit`, then re-stage:\n\
                                   git restore --staged -- '{}' && git add -- '{}'",
                                path, err_str, path, path
                            )
                        }
                    })?;
                }
                TreeValidation::Stateless => {
                    delta::validate_ciphertext_structure(&blob, path).map_err(|e| {
                        anyhow::anyhow!("unencrypted or invalid content file '{}': {}", path, e)
                    })?;
                }
            }
            if let Some(max_ep) = max_block_epoch {
                for b_ep in delta::block_epochs(&blob)? {
                    if b_ep > max_ep {
                        anyhow::bail!(
                            "file '{}' contains block encrypted at epoch {} > commit seal epoch {}",
                            path,
                            b_ep,
                            max_ep
                        );
                    }
                }
            }
            leaves.push(compute_leaf_with_mode(LeafKind::File, file_mode, path, &blob));
            content_count += 1;
        } else if git::is_merkle_meta_file(path) {
            let blob = git::cat_file_blob(root, blob_oid)?;
            leaves.push(compute_leaf_with_mode(LeafKind::Meta, file_mode, path, &blob));
        }
    }

    let root_hash = compute_merkle_root(leaves);
    if root_hash.is_empty() {
        anyhow::bail!("empty tree: nothing to seal or verify");
    }
    Ok((root_hash, content_count))
}

/// Shared Ed25519 CommitSeal signature & checkpoint verifier used by `verify_revision`, `audit`, and `mlsgit log`.
/// Delegates the authorization decision to the Lean-verified `mlsgit_tcb::protocol::verify_commit_decision`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_commit_seal_sig(
    root: &Path,
    rev: &str,
    group_id: &[u8],
    seal: &CommitSeal,
    unsigned_payload: &[u8],
    epoch_chain: &[(String, crate::archive::EpochMeta)],
    live_epoch: u64,
    live_roster: &[crate::archive::ArchivedMember],
) -> anyhow::Result<String> {
    let payload = seal_payload_v2(
        seal.v,
        group_id,
        seal.epoch,
        &seal.author_id,
        &seal.parents,
        seal.file_count,
        &seal.root_hash,
        unsigned_payload,
    );
    let sig_bytes = seal.signature_bytes()?;
    let live_member = live_roster.iter().find(|m| m.member_id == seal.author_id);
    let hist_member = epoch_chain
        .iter()
        .find(|(_, m)| m.epoch == seal.epoch)
        .and_then(|(_, m)| m.roster.iter().find(|r| r.member_id == seal.author_id));

    // Live key can only authorize `seal.epoch` if that EXACT key was the author's key at `seal.epoch`
    // (blocks a rotated key from backdating a new commit to claim an older pre-rotation `seal.epoch`!).
    let live_key_matches_seal_epoch = match (live_member, hist_member) {
        (Some(m), Some(hm)) => m.signature_key == hm.signature_key,
        (Some(_), None) => seal.epoch == live_epoch && epoch_chain.is_empty(),
        _ => false,
    };
    let live_sig_ok = match live_member {
        Some(m) if live_key_matches_seal_epoch => verify_ed25519(&m.signature_key, &payload, &sig_bytes)?,
        _ => false,
    };
    let hist_sig_ok = match hist_member {
        Some(hm) => verify_ed25519(&hm.signature_key, &payload, &sig_bytes)?,
        None => false,
    };
    let retired_key = hist_member.map(|hm| hm.signature_key.as_slice());
    let is_ancestor_of_checkpoint = epoch_log::checkpoints_for_retired_key(
        epoch_chain,
        seal.epoch,
        &seal.author_id,
        retired_key,
    )
    .iter()
    .any(|cp| git::git_run(root, &["merge-base", "--is-ancestor", rev, cp]).is_ok());

    let author_in_seal_epoch_roster = hist_member.is_some();
    match crate::protocol::verify_commit_decision(
        seal.epoch,
        live_epoch,
        author_in_seal_epoch_roster,
        live_sig_ok,
        hist_sig_ok,
        is_ancestor_of_checkpoint,
    ) {
        Ok(crate::protocol::CommitAuth::ActiveLiveKey) => {
            Ok(live_member.map(|m| m.name.clone()).unwrap_or_default())
        }
        Ok(crate::protocol::CommitAuth::CheckpointedHistoricalKey) => {
            Ok(hist_member.map(|m| m.name.clone()).unwrap_or_default())
        }
        Err(3) => {
            anyhow::bail!(
                "commit {} author '{}' was NOT a member at claimed epoch {} (pre-join epoch backdating rejected)",
                rev,
                seal.author_id,
                seal.epoch
            );
        }
        Err(_) => {
            if seal.epoch < live_epoch && !is_ancestor_of_checkpoint && (live_member.is_none() || hist_sig_ok) {
                anyhow::bail!(
                    "commit {} author '{}' used a removed or retired key and commit is NOT an ancestor of the signed main_checkpoint on refs/mlsgit/epoch (epoch {}) — rejecting potential post-removal/post-PCS forgery!",
                    rev,
                    seal.author_id,
                    seal.epoch
                );
            }
            if live_member.is_none() && hist_member.is_none() {
                anyhow::bail!(
                    "commit {} author '{}' is not an active member in the MLS roster (epoch {})",
                    rev,
                    seal.author_id,
                    seal.epoch
                );
            }
            anyhow::bail!("Ed25519 signature verification FAILED on {}", rev)
        }
    }
}

fn is_forbidden_private_path(path: &str) -> bool {
    path.ends_with("mls.sqlite")
        || path.ends_with("identity.toml")
        || path == ".mlsgit/group/state.b64"
}

/// Strict whitelist for tracked paths under `.mlsgit/` on code branches.
fn is_allowed_mlsgit_path(path: &str) -> bool {
    matches!(
        path,
        ".mlsgit/.gitattributes" | ".mlsgit/README.md" | ".mlsgit/config.toml"
    )
}

/// True iff `rev` or any of its ancestors ever contained `.mlsgit/config.toml` (detects single-parent
/// `C_1 -> C_bridge (stripped config) -> C_2` attacks — Break 2b!).
fn ever_had_mlsgit_config(root: &Path, rev: &str) -> bool {
    git::show_rev_blob(root, rev, ".mlsgit/config.toml").is_ok()
        || git::git_run(root, &["log", "-1", "--format=%H", rev, "--", ".mlsgit/config.toml"])
            .is_ok_and(|s| !s.trim().is_empty())
}

/// Shared parent-epoch monotonicity & anti-`C_bridge` check (used by BOTH `verify_revision` and `audit`).
fn verify_parents_monotonic(
    root: &Path,
    rev: &str,
    seal_epoch: u64,
    parents: &[String],
) -> anyhow::Result<()> {
    for parent_sha in parents {
        let p_raw = git::cat_file_commit(root, parent_sha)?;
        let p_parsed = parse_git_commit(&p_raw)?;
        match p_parsed.gpgsig.as_deref() {
            Some(p_armor) => {
                let p_seal = CommitSeal::from_pgp_armor(p_armor).map_err(|e| {
                    anyhow::anyhow!(
                        "parent commit {} has invalid mlsgit seal: {}",
                        &parent_sha[..8.min(parent_sha.len())],
                        e
                    )
                })?;
                if seal_epoch < p_seal.epoch {
                    anyhow::bail!(
                        "commit {} claims stale epoch {} behind parent {} epoch {} (backdated forgery)",
                        rev,
                        seal_epoch,
                        &parent_sha[..8.min(parent_sha.len())],
                        p_seal.epoch
                    );
                }
            }
            None if parents.len() > 1 || ever_had_mlsgit_config(root, parent_sha) => {
                anyhow::bail!(
                    "parent commit {} is an unsigned commit after mlsgit init (possible C_bridge ancestry/merge bypass)",
                    &parent_sha[..8.min(parent_sha.len())]
                );
            }
            None => {} // Legitimate pre-mlsgit migrated ancestor before `mlsgit init`.
        }
    }
    Ok(())
}
/// and verifying sealed parent commits so forged server branches cannot be laundered.
pub fn sign_commit(root: &Path, commit_payload: &[u8]) -> anyhow::Result<String> {
    let sess = super::RepoSession::open(root)?;
    let paths = &sess.paths;
    let config = &sess.config;
    let group_id = &sess.group_id;
    let identity = &sess.identity;

    let parsed = parse_git_commit(commit_payload)?;
    for parent in &parsed.parents {
        let parent_has_config = git::show_rev_blob(root, parent, ".mlsgit/config.toml").is_ok();
        if !parent_has_config && (parsed.parents.len() > 1 || ever_had_mlsgit_config(root, parent)) {
            anyhow::bail!(
                "refusing to sign commit with unsigned parent {} lacking .mlsgit/config.toml (C_bridge ciphertext laundering rejected)",
                &parent[..8.min(parent.len())]
            );
        }
        if parent_has_config {
            verify_revision(root, parent, false, false).map_err(|e| {
                anyhow::anyhow!(
                    "refusing to sign commit on top of unverified parent {}: {}",
                    &parent[..8.min(parent.len())],
                    e
                )
            })?;
        }
    }

    let ctx = filter::load_context(paths)?;
    if paths.state_dir().join("mls.sqlite.bak").exists() {
        anyhow::bail!(
            "refusing to sign commit while a previous epoch push is unresolved (mls.sqlite.bak exists); run `mlsgit sync` once online first"
        );
    }
    let (root_hash, content_count) =
        inspect_tree(root, &parsed.tree, TreeValidation::Full(&ctx), Some(ctx.epoch))?;

    let provider = SqliteProvider::open(&paths.mls_sqlite(), &sess.storage_key)?;
    let keys = mls::load_signing_keys(&provider, &identity.public_key_bytes()?)?;

    let sign_chain = epoch_log::latest_epoch_ref(root)
        .and_then(|tip| epoch_log::verify_epoch_chain(root, &tip, group_id, sess.genesis()).ok())
        .unwrap_or_default();
    validate_commit_message(
        &parsed.unsigned_payload,
        &config.group_id,
        group_id,
        Some(&identity.member_id),
        Some(&identity.public_key_bytes()?),
        Some(ctx.epoch),
        &sign_chain,
        Some(&ctx),
        parsed.parents.len() > 1,
    )?;

    let payload = seal_payload_v2(
        PROTOCOL_VERSION,
        group_id,
        ctx.epoch,
        &identity.member_id,
        &parsed.parents,
        content_count,
        &root_hash,
        &parsed.unsigned_payload,
    );
    let sig = mls::sign_bytes(&keys, &payload)?;

    CommitSeal {
        v: PROTOCOL_VERSION,
        group_id: config.group_id.clone(),
        epoch: ctx.epoch,
        author_id: identity.member_id.clone(),
        parents: parsed.parents,
        file_count: content_count,
        root_hash,
        sig: B64.encode(&sig),
    }
    .to_pgp_armor()
}

/// Verify HEAD's embedded `gpgsig` CommitSeal fail-closed against the authenticated OpenMLS roster.
pub fn verify(root: &Path) -> anyhow::Result<()> {
    verify_revision(root, "HEAD", true, false)
}

/// Verify a specific commit's `gpgsig` seal, MerkleDAG, ciphertext blobs, parents, rollback, and signer.
pub fn verify_revision(root: &Path, rev: &str, verbose: bool, json: bool) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let local_group_id = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!("local identity group_id does not match .mlsgit/config.toml");
    }

    let ctx = filter::load_context(&paths)?;
    let parsed = parse_git_commit(&git::cat_file_commit(root, rev)?)?;
    let armor = parsed
        .gpgsig
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("commit {} is missing mlsgit signature (gpgsig)", rev))?;
    let seal = CommitSeal::from_pgp_armor(armor)?;

    if seal.v != PROTOCOL_VERSION {
        anyhow::bail!("unsupported mlsgit seal version: {}", seal.v);
    }
    if let Some(ev_ep) = ctx.evicted_at {
        if seal.epoch >= ev_ep {
            return Err(mls::EvictedError(ev_ep).into());
        }
    }
    if seal.epoch > ctx.epoch {
        anyhow::bail!(
            "commit {} claims future epoch {} (local MLS state is at epoch {}; run `mlsgit sync`)",
            rev,
            seal.epoch,
            ctx.epoch
        );
    }
    let main_branch = git::get_main_branch(root).ok();
    let on_main = main_branch
        .as_deref()
        .is_some_and(|m| git::get_current_branch(root).ok().as_deref() == Some(m));
    let is_remote_main = main_branch
        .as_deref()
        .is_some_and(|m| rev == format!("origin/{}", m));
    let is_main_tip = (rev == "HEAD" && on_main) || is_remote_main;

    let (pin_max_epoch, pin_main_oid) = paths.read_verified_main();
    if is_main_tip {
        if seal.epoch < pin_max_epoch {
            anyhow::bail!(
                "epoch rollback detected: {} is signed at epoch {}, local checkout already verified epoch {}",
                rev,
                seal.epoch,
                pin_max_epoch
            );
        }
        // §2B + 2F fix: fail CLOSED against per-checkout `<git_dir>/mlsgit/verified_main`
        // (isolated per clone/worktree so two local checkouts never break each other!).
        if !pin_main_oid.is_empty() {
            let rev_oid = git::git_run(root, &["rev-parse", "--verify", rev])
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if !rev_oid.is_empty() && rev_oid != pin_main_oid {
                if git::git_run(root, &["cat-file", "-e", &pin_main_oid]).is_err() {
                    anyhow::bail!(
                        "within-epoch rollback or history wipe detected on {}: previously verified main commit {} is missing from remote history!",
                        rev,
                        &pin_main_oid[..8.min(pin_main_oid.len())]
                    );
                }
                if git::git_run(
                    root,
                    &["merge-base", "--is-ancestor", &pin_main_oid, &rev_oid],
                )
                .is_err()
                {
                    anyhow::bail!(
                        "within-epoch rollback detected on {}: {} is NOT a descendant of last verified main commit {}",
                        rev,
                        &rev_oid[..8.min(rev_oid.len())],
                        &pin_main_oid[..8.min(pin_main_oid.len())]
                    );
                }
            }
        }
    }
    if seal.group_id != config.group_id {
        anyhow::bail!("seal group_id mismatch: commit={}, local={}", seal.group_id, config.group_id);
    }
    if seal.parents != parsed.parents {
        anyhow::bail!("seal parents mismatch on {}", rev);
    }

    verify_parents_monotonic(root, rev, seal.epoch, &parsed.parents)?;

    // Verify CommitSeal Ed25519 signature against live OpenMLS roster (or signed `main_checkpoint`
    // historical roster) via shared `verify_commit_seal_sig`.
    let storage_key = crate::keychain::resolve_storage_key(&identity)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let group = mls::load_group(&provider, &local_group_id)?;
    let genesis = identity.verify_against_config(&config)?;
    let epoch_chain = epoch_log::latest_epoch_ref(root)
        .and_then(|tip| epoch_log::verify_epoch_chain(root, &tip, &local_group_id, genesis).ok())
        .unwrap_or_default();
    let live_roster = super::snapshot_roster(&group)?;
    let signer_name = verify_commit_seal_sig(
        root,
        rev,
        &local_group_id,
        &seal,
        &parsed.unsigned_payload,
        &epoch_chain,
        group.epoch().as_u64(),
        &live_roster,
    )?;
    let signer_key = epoch_chain
        .iter()
        .find(|(_, m)| m.epoch == seal.epoch)
        .and_then(|(_, m)| m.roster.iter().find(|r| r.member_id == seal.author_id))
        .map(|r| r.signature_key.as_slice());
    validate_commit_message(
        &parsed.unsigned_payload,
        &config.group_id,
        &local_group_id,
        Some(&seal.author_id),
        signer_key,
        Some(seal.epoch),
        &epoch_chain,
        Some(&ctx),
        parsed.parents.len() > 1,
    )?;

    let (computed_root, content_count) =
        inspect_tree(root, &parsed.tree, TreeValidation::Full(&ctx), Some(seal.epoch))?;
    if computed_root != seal.root_hash || content_count != seal.file_count {
        anyhow::bail!(
            "Merkle mismatch on {}: computed=({}, {}), seal=({}, {})",
            rev,
            computed_root,
            content_count,
            seal.root_hash,
            seal.file_count
        );
    }

    if rev == "HEAD" && on_main {
        let head_oid = git::head_commit(root);
        let new_ep = pin_max_epoch.max(seal.epoch);
        let new_oid = if head_oid.is_empty() { pin_main_oid.as_str() } else { head_oid.as_str() };
        if new_ep != pin_max_epoch || new_oid != pin_main_oid {
            let _ = paths.write_verified_main(new_ep, new_oid);
        }
    }
    if json {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "rev": rev,
                "author_id": seal.author_id,
                "author_name": signer_name,
                "epoch": seal.epoch,
                "files": seal.file_count,
                "merkle_root": seal.root_hash,
            })
        );
    } else if verbose {
        println!("Verification OK ({})", rev);
        println!("  Author:      {} ({})", signer_name, seal.author_id);
        println!("  Epoch:       {}", seal.epoch);
        println!("  Files:       {}", seal.file_count);
        println!("  Merkle root: {}", seal.root_hash);
    }
    Ok(())
}

/// Exact match for Git's default auto-generated merge subjects (forbids arbitrary trailing plaintext!).
fn is_exact_git_auto_merge(msg: &str) -> bool {
    if msg.contains('\n') {
        return false;
    }
    let valid_quoted_branch = |rest: &str| -> bool {
        let Some((branch, tail)) = rest.split_once('\'') else { return false };
        if branch.is_empty() {
            return false;
        }
        tail.is_empty()
            || tail
                .strip_prefix(" into ")
                .is_some_and(|b| !b.is_empty() && !b.contains(char::is_whitespace))
    };
    if let Some(r) = msg.strip_prefix("Merge branch '") {
        return valid_quoted_branch(r);
    }
    if let Some(r) = msg.strip_prefix("Merge remote-tracking branch '") {
        return valid_quoted_branch(r);
    }
    if let Some(r) = msg.strip_prefix("Merge tag '") {
        return valid_quoted_branch(r);
    }
    if let Some(r) = msg.strip_prefix("Merge pull request #") {
        if let Some((num, rest)) = r.split_once(" from ") {
            return !num.is_empty()
                && num.bytes().all(|b| b.is_ascii_digit())
                && !rest.is_empty()
                && !rest.contains(char::is_whitespace);
        }
    }
    false
}

/// Cryptographically validate a commit's message (`mlsgit:box:` Ed25519 signature + optional AEAD tag,
/// cryptographically verified `Revert "mlsgit:box:..."`, or exact multi-parent Git auto-merge subject).
#[allow(clippy::too_many_arguments)]
fn validate_commit_message(
    unsigned_payload: &[u8],
    expected_group_id_b64: &str,
    expected_group_id_bytes: &[u8],
    expected_sender_id: Option<&str>,
    expected_sender_sig_key: Option<&[u8]>,
    expected_seal_epoch: Option<u64>,
    epoch_chain: &[(String, crate::archive::EpochMeta)],
    ctx: Option<&FilterContext>,
    is_merge_commit: bool,
) -> anyhow::Result<()> {
    let check_crypto = |env: &crate::box_env::BoxEnvelope, explicit_key: Option<&[u8]>| -> anyhow::Result<()> {
        let lookup_key = explicit_key.or_else(|| {
            epoch_chain
                .iter()
                .find(|(_, m)| m.epoch == env.epoch)
                .and_then(|(_, m)| m.roster.iter().find(|r| r.member_id == env.sender_id))
                .map(|r| r.signature_key.as_slice())
        });
        let sig_key = lookup_key.ok_or_else(|| {
            anyhow::anyhow!(
                "commit message box sender '{}' not found in authenticated roster at epoch {}",
                env.sender_id,
                env.epoch
            )
        })?;
        if !crate::box_env::verify_envelope_sig(env, expected_group_id_bytes, sig_key)? {
            anyhow::bail!("mlsgit blocked commit message with invalid box Ed25519 signature");
        }
        if let Some(c) = ctx {
            let sec = if env.epoch == c.epoch {
                Some(c.epoch_secret.as_slice())
            } else {
                c.archive.get(env.epoch)
            };
            let s = sec.ok_or_else(|| {
                anyhow::anyhow!("missing epoch {} secret to authenticate commit message AEAD", env.epoch)
            })?;
            crate::box_env::decrypt_envelope(env, expected_group_id_bytes, s).map_err(|e| {
                anyhow::anyhow!("mlsgit blocked commit message failing AEAD authentication: {}", e)
            })?;
        }
        Ok(())
    };

    if let Some(msg_pos) = unsigned_payload.windows(2).position(|w| w == b"\n\n") {
        let msg = std::str::from_utf8(&unsigned_payload[msg_pos + 2..])
            .unwrap_or("")
            .trim();
        let is_git_auto_merge = is_merge_commit && is_exact_git_auto_merge(msg);
        if let Some(env_raw) = msg.strip_prefix(super::hooks::COMMIT_MSG_PREFIX) {
            let env = crate::box_env::validate_structure(
                env_raw.trim().as_bytes(),
                PROTOCOL_VERSION,
                expected_group_id_b64,
                expected_sender_id,
            )
            .map_err(|e| {
                anyhow::anyhow!("mlsgit blocked commit with invalid encrypted commit message: {}", e)
            })?;
            if env.context != super::hooks::COMMIT_MSG_CONTEXT || env.prev.is_some() {
                anyhow::bail!("mlsgit blocked commit message with invalid box context or prev field");
            }
            if let Some(seal_ep) = expected_seal_epoch {
                if env.epoch != seal_ep {
                    anyhow::bail!(
                        "mlsgit blocked commit message with epoch {} != commit seal epoch {}",
                        env.epoch,
                        seal_ep
                    );
                }
            }
            check_crypto(&env, expected_sender_sig_key)?;
        } else if let Some(rest) = msg.strip_prefix(&format!("Revert \"{}", super::hooks::COMMIT_MSG_PREFIX)) {
            let (first_line, tail) = rest.split_once('\n').unwrap_or((rest, ""));
            let Some(inner_env) = first_line.trim_end().strip_suffix('"') else {
                anyhow::bail!("mlsgit blocked malformed Revert commit message");
            };
            let env = crate::box_env::validate_structure(
                inner_env.trim().as_bytes(),
                PROTOCOL_VERSION,
                expected_group_id_b64,
                None,
            )?;
            if env.context != super::hooks::COMMIT_MSG_CONTEXT || env.prev.is_some() {
                anyhow::bail!("mlsgit blocked Revert commit message with invalid box context or prev field");
            }
            // Bug #2 fix: verify REAL Ed25519 signature + AEAD tag on the reverted `box` envelope too!
            check_crypto(&env, None)?;
            let tail_trim = tail.trim();
            let valid_tail = tail_trim.is_empty()
                || tail_trim
                    .strip_prefix("This reverts commit ")
                    .and_then(|s| s.strip_suffix('.'))
                    .is_some_and(|sha| mlsgit_tcb::seal::is_valid_git_oid_bytes(sha.as_bytes()));
            if !valid_tail {
                anyhow::bail!("mlsgit blocked plaintext content appended to Revert commit message");
            }
        } else if !is_git_auto_merge {
            anyhow::bail!(
                "mlsgit blocked plaintext commit message (run `git commit` without `--no-verify` so the commit-msg hook encrypts it)"
            );
        }
    }
    Ok(())
}

/// Single source of truth for verifying a range of commits across `pre_push`, `sync`,
/// and `git-remote-mlsgit` (eliminates duplicate range loops & sibling bypass bugs!).
/// - Rejects stripped-config `C_bridge` commits (only skips legitimate pre-`mlsgit init`
///   ancestors that NEVER had `.mlsgit/config.toml`; when `require_init_ancestor` is true,
///   also verifies the skipped commit is an ancestor of an initialized commit).
/// - Calls `verify_revision(root, sha, false, false)` on every mlsgit commit.
/// - When `min_new_commit_epoch` is `Some(req_ep)`, rejects any brand-new commit not already
///   on `origin/*` whose `CommitSeal.epoch < req_ep` (stale-epoch push guard!).
pub fn verify_commit_range(
    root: &Path,
    shas: &[String],
    require_init_ancestor: bool,
    min_new_commit_epoch: Option<u64>,
    label: &str,
) -> anyhow::Result<()> {
    for sha in shas {
        let short = &sha[..8.min(sha.len())];
        if git::show_rev_blob(root, sha, ".mlsgit/config.toml").is_err() {
            let ever_had = ever_had_mlsgit_config(root, sha);
            let allowed_pre_init = !ever_had
                && (!require_init_ancestor
                    || git::git_run(root, &["log", "-1", "--format=%H", "--", ".mlsgit/config.toml"])
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                        .is_some_and(|init_sha| {
                            git::git_run(root, &["merge-base", "--is-ancestor", sha, init_sha.trim()]).is_ok()
                        }));
            if allowed_pre_init {
                continue;
            }
            anyhow::bail!(
                "{} blocked commit {}: missing .mlsgit/config.toml (stripped config or orphan plaintext branch)",
                label,
                short
            );
        }
        verify_revision(root, sha, false, false)
            .map_err(|e| anyhow::anyhow!("{} blocked commit {}: {}", label, short, e))?;
        if let Some(req_ep) = min_new_commit_epoch {
            let already_on_origin = git::git_run(root, &["branch", "-r", "--contains", sha])
                .is_ok_and(|out| out.lines().any(|l| l.trim().starts_with("origin/")));
            if !already_on_origin {
                if let Ok(raw) = git::cat_file_commit(root, sha) {
                    if let Ok(parsed) = parse_git_commit(&raw) {
                        if let Some(armor) = parsed.gpgsig.as_deref() {
                            if let Ok(seal) = CommitSeal::from_pgp_armor(armor) {
                                if seal.epoch < req_ep {
                                    anyhow::bail!(
                                        "{} blocked commit {}: encrypted at stale epoch {} < current epoch {} (removed members could read it); re-encrypt/rebase after `mlsgit sync` before pushing",
                                        label,
                                        short,
                                        seal.epoch,
                                        req_ep
                                    );
                                }
                            }
                        }
                    }
                }
                // 2A defense: even if a commit was rebased/amended after `mlsgit sync` (bumping `seal.epoch`),
                // Git reuses old blob OIDs without re-running `clean`. Verify EVERY content file added or
                // modified by this commit has its latest ciphertext block encrypted at epoch >= req_ep!
                if let Ok(changed) = git::git_run(
                    root,
                    &["diff-tree", "--no-commit-id", "--name-only", "-r", "--diff-filter=AM", "--root", sha],
                ) {
                    for fpath in changed.lines().map(str::trim).filter(|p| !p.is_empty() && git::is_content_file(p)) {
                        if let Ok(blob) = git::show_rev_blob(root, sha, fpath) {
                            let latest_b_ep = delta::block_epochs(&blob)?
                                .into_iter()
                                .last()
                                .unwrap_or(0);
                            if latest_b_ep < req_ep {
                                anyhow::bail!(
                                    "{} blocked commit {}: modified file '{}' is still encrypted at stale epoch {} < current epoch {} (rebased/amended blob reuse — removed members could read it!)\n\
                                     Re-encrypt before pushing: git rm --cached -f -- '{}' && git add -- '{}' && git commit --amend --no-edit",
                                    label,
                                    short,
                                    fpath,
                                    latest_b_ep,
                                    req_ep,
                                    fpath,
                                    fpath
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Single source of truth for enforcing signed `EpochMeta.checkpoints[canonical_ref]` ancestry
/// across `join_phase2`, `sync`, `git-remote-mlsgit`, and `audit`.
/// Enforces strict fast-forward anti-rollback on protected/append-only refs (`refs/heads/main`,
/// `refs/heads/master`, `refs/mlsgit/collab/*`) while allowing developers to freely rebase feature branches!
pub fn verify_branch_against_checkpoints(
    root: &Path,
    canonical_ref: &str,
    candidate_oid: &str,
) -> anyhow::Result<()> {
    let is_protected_ref = canonical_ref == "refs/heads/main"
        || canonical_ref == "refs/heads/master"
        || canonical_ref.starts_with("refs/mlsgit/collab/");
    if candidate_oid.is_empty() || !is_protected_ref {
        return Ok(());
    }
    let Ok(sess) = super::RepoSession::open(root) else {
        return Ok(());
    };
    let Some(ep_tip) = epoch_log::latest_epoch_ref(root) else {
        return Ok(());
    };
    let ep_chain = epoch_log::verify_epoch_chain(root, &ep_tip, &sess.group_id, sess.genesis())?;
    epoch_log::verify_ref_against_signed_checkpoints(root, &ep_chain, canonical_ref, candidate_oid)
}

/// Stateless audit for CI / bare Git servers (no private keys needed).
pub fn audit(root: &Path, rev_or_range: &str, full_history: bool) -> anyhow::Result<usize> {
    audit_with_pins(root, rev_or_range, full_history, None, None)
}

/// Stateless audit with optional external CI trust anchors (`--expect-group-id`, `--expect-genesis`).
pub fn audit_with_pins(
    root: &Path,
    rev_or_range: &str,
    full_history: bool,
    expect_group_id: Option<&str>,
    expect_genesis: Option<&str>,
) -> anyhow::Result<usize> {
    let shas: Vec<String> = if rev_or_range.contains("..") || full_history {
        git::git_run(root, &["rev-list", rev_or_range])
            .map_err(|_| {
                anyhow::anyhow!(
                    "revision '{}' not found (repository or branch may have no commits yet)",
                    rev_or_range
                )
            })?
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect()
    } else {
        vec![git::git_run(root, &["rev-parse", "--verify", rev_or_range])
            .map_err(|_| {
                anyhow::anyhow!(
                    "revision '{}' not found (repository or branch may have no commits yet)",
                    rev_or_range
                )
            })?
            .trim()
            .to_string()]
    };

    if shas.is_empty() {
        println!("Audit OK (0 commits in range)");
        return Ok(0);
    }

    let cfg_blob = git::show_rev_blob(root, &shas[0], ".mlsgit/config.toml")
        .map_err(|_| anyhow::anyhow!("audit failed: missing .mlsgit/config.toml on {}", &shas[0][..8.min(shas[0].len())]))?;
    let cfg = RepoConfig::parse_bytes(&cfg_blob)?;
    if let Some(exp_gid) = expect_group_id.filter(|s| !s.is_empty()) {
        if cfg.group_id != exp_gid {
            anyhow::bail!(
                "audit failed: .mlsgit/config.toml group_id '{}' does not match --expect-group-id '{}'",
                cfg.group_id,
                exp_gid
            );
        }
    }
    let pinned_genesis = match expect_genesis.filter(|s| !s.is_empty()) {
        Some(exp_gen) => {
            if !cfg.genesis_oid.is_empty() && cfg.genesis_oid != exp_gen {
                anyhow::bail!(
                    "audit failed: .mlsgit/config.toml genesis_oid '{}' does not match --expect-genesis '{}'",
                    cfg.genesis_oid,
                    exp_gen
                );
            }
            exp_gen
        }
        None => {
            if cfg.genesis_oid.is_empty() {
                anyhow::bail!(
                    "audit failed: .mlsgit/config.toml is missing required genesis_oid (refusing unpinned control plane)"
                );
            }
            cfg.genesis_oid.as_str()
        }
    };
    let gid = cfg.group_id_bytes()?;
    let epoch_chain = match epoch_log::latest_epoch_ref(root) {
        Some(tip) => epoch_log::verify_epoch_chain(root, &tip, &gid, Some(pinned_genesis))?,
        None => {
            anyhow::bail!(
                "audit failed: missing refs/mlsgit/epoch (fetch it in CI with: git fetch origin refs/mlsgit/epoch:refs/mlsgit/epoch)"
            );
        }
    };
    // 2D defense: when auditing `main`/`master` (or `HEAD` checked out on `main`/`master`),
    // enforce signed `EpochMeta.checkpoints["refs/heads/<main>"]` anti-rollback!
    if !rev_or_range.contains("..") {
        let main_ref = git::get_main_branch(root).unwrap_or_else(|_| "main".to_string());
        let is_main_rev = rev_or_range == main_ref
            || rev_or_range == format!("refs/heads/{}", main_ref)
            || rev_or_range == format!("origin/{}", main_ref)
            || (rev_or_range == "HEAD"
                && git::get_current_branch(root).ok().as_deref() == Some(main_ref.as_str()));
        if is_main_rev {
            epoch_log::verify_ref_against_signed_checkpoints(
                root,
                &epoch_chain,
                &format!("refs/heads/{}", main_ref),
                &shas[0],
            )
            .map_err(|e| anyhow::anyhow!("audit failed: {}", e))?;
        }
    }
    let latest_epoch = epoch_chain.last().map(|(_, m)| m.epoch).unwrap_or(0);
    let latest_roster = epoch_chain.last().map(|(_, m)| m.roster.as_slice()).unwrap_or(&[]);

    for sha in &shas {
        let short = &sha[..8.min(sha.len())];
        let parsed = parse_git_commit(&git::cat_file_commit(root, sha)?)
            .map_err(|e| anyhow::anyhow!("audit failed on {}: {}", short, e))?;
        let armor = parsed.gpgsig.as_deref().ok_or_else(|| {
            anyhow::anyhow!("audit failed on {}: missing mlsgit signature (gpgsig)", short)
        })?;
        let seal = CommitSeal::from_pgp_armor(armor)
            .map_err(|e| anyhow::anyhow!("audit failed on {}: invalid gpgsig ({})", short, e))?;
        if seal.v != PROTOCOL_VERSION {
            anyhow::bail!("audit failed on {}: unsupported seal version {}", short, seal.v);
        }
        if seal.group_id != cfg.group_id {
            anyhow::bail!(
                "audit failed on {}: seal group_id mismatch (commit={}, repo={})",
                short,
                seal.group_id,
                cfg.group_id
            );
        }
        if seal.parents != parsed.parents {
            anyhow::bail!("audit failed on {}: seal parents mismatch", short);
        }
        if seal.signature_bytes()?.len() != 64 {
            anyhow::bail!("audit failed on {}: invalid Ed25519 signature length", short);
        }
        verify_parents_monotonic(root, sha, seal.epoch, &parsed.parents)
            .map_err(|e| anyhow::anyhow!("audit failed on {}: {}", short, e))?;
        if !epoch_chain.is_empty() {
            verify_commit_seal_sig(
                root,
                sha,
                &gid,
                &seal,
                &parsed.unsigned_payload,
                &epoch_chain,
                latest_epoch,
                latest_roster,
            )
            .map_err(|e| anyhow::anyhow!("audit failed on {}: {}", short, e))?;
        }
        let audit_signer_key = epoch_chain
            .iter()
            .find(|(_, m)| m.epoch == seal.epoch)
            .and_then(|(_, m)| m.roster.iter().find(|r| r.member_id == seal.author_id))
            .map(|r| r.signature_key.as_slice());
        validate_commit_message(
            &parsed.unsigned_payload,
            &cfg.group_id,
            &gid,
            Some(&seal.author_id),
            audit_signer_key,
            Some(seal.epoch),
            &epoch_chain,
            None,
            parsed.parents.len() > 1,
        )
        .map_err(|e| anyhow::anyhow!("audit failed on {}: {}", short, e))?;
        let (computed_root, content_count) =
            inspect_tree(root, &parsed.tree, TreeValidation::Stateless, Some(seal.epoch))
                .map_err(|e| anyhow::anyhow!("audit failed on {}: {}", short, e))?;
        if computed_root != seal.root_hash || content_count != seal.file_count {
            anyhow::bail!(
                "audit failed on {}: Merkle mismatch computed=({}, {}), seal=({}, {})",
                short,
                computed_root,
                content_count,
                seal.root_hash,
                seal.file_count
            );
        }
    }

    println!(
        "Audit OK ({} commit(s) in range checked — all content encrypted, valid Ed25519 seals & Merkle roots; control plane verified)",
        shas.len()
    );
    Ok(shas.len())
}
