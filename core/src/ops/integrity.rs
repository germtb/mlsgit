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
    target_ref: Option<&str>,
) -> anyhow::Result<String> {
    verify_commit_seal_sig_inner(
        root,
        rev,
        group_id,
        seal,
        unsigned_payload,
        epoch_chain,
        live_epoch,
        live_roster,
        target_ref,
        None,
    )
    .map(|(name, _)| name)
}

#[allow(clippy::too_many_arguments)]
fn verify_commit_seal_sig_inner(
    root: &Path,
    rev: &str,
    group_id: &[u8],
    seal: &CommitSeal,
    unsigned_payload: &[u8],
    epoch_chain: &[(String, crate::archive::EpochMeta)],
    live_epoch: u64,
    live_roster: &[crate::archive::ArchivedMember],
    target_ref: Option<&str>,
    live_endorsement_tip: Option<&str>,
) -> anyhow::Result<(String, crate::protocol::CommitAuth)> {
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
    // Cross-ref race recovery: if an active LIVE member explicitly signed a descendant commit `tip`
    // (`CommitAuth::ActiveLiveKey`) whose parent chain includes interior ancestor `rev`, `rev` is
    // cryptographically endorsed by that active live member even if `rev` raced an earlier checkpoint!
    let endorsed_by_live_tip = live_endorsement_tip.is_some_and(|tip| {
        tip != rev && git::git_run(root, &["merge-base", "--is-ancestor", rev, tip]).is_ok()
    });
    let is_ancestor_of_checkpoint = endorsed_by_live_tip
        || crate::policy::select_retired_key_checkpoints(
            epoch_chain,
            seal.epoch,
            &seal.author_id,
            retired_key,
            target_ref,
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
        Ok(auth @ crate::protocol::CommitAuth::ActiveLiveKey) => {
            Ok((live_member.map(|m| m.name.clone()).unwrap_or_default(), auth))
        }
        Ok(auth @ crate::protocol::CommitAuth::CheckpointedHistoricalKey) => {
            Ok((hist_member.map(|m| m.name.clone()).unwrap_or_default(), auth))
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
fn commit_message_body(unsigned_payload: &[u8]) -> Option<&str> {
    unsigned_payload
        .windows(2)
        .position(|w| w == b"\n\n")
        .and_then(|pos| std::str::from_utf8(&unsigned_payload[pos + 2..]).ok())
        .map(str::trim)
}

/// Validate that a commit message is either a strict `mlsgit:box:<valid BoxEnvelope JSON>` (returning
/// `Ok(Some(epoch))`) or Git's exact 2-line `Revert "mlsgit:box:<valid BoxEnvelope JSON>"\n\nThis reverts commit <hex>.`
/// boilerplate (returning `Ok(None)`). Rejects plaintext, malformed JSON, unknown fields, wrong group_id/context, and trailing plaintext!
fn validate_encrypted_commit_message(
    body: &str,
    expected_group_id: &str,
    auth_ctx: Option<(&[u8], u64, &[(String, crate::archive::EpochMeta)])>,
) -> Result<Option<u64>, &'static str> {
    if let Some(raw_env) = body.strip_prefix(super::hooks::COMMIT_MSG_PREFIX) {
        let env = crate::box_env::validate_structure(
            raw_env.trim().as_bytes(),
            PROTOCOL_VERSION,
            expected_group_id,
            None,
        )
        .map_err(|_| "malformed or invalid mlsgit:box commit message envelope")?;
        if env.context != super::hooks::COMMIT_MSG_CONTEXT {
            return Err("invalid mlsgit:box commit message context");
        }
        if let Some((group_id, seal_epoch, chain)) = auth_ctx {
            if env.epoch > seal_epoch {
                return Err("commit message box envelope epoch exceeds commit seal epoch");
            }
            let Some((_, ep_meta)) = chain.get(env.epoch as usize) else {
                return Err("commit message box envelope epoch not found on refs/mlsgit/epoch");
            };
            let Some(sender) = ep_meta.roster.iter().find(|m| m.member_id == env.sender_id) else {
                return Err("commit message box sender not in MLS roster at envelope epoch");
            };
            if !crate::box_env::verify_envelope_sig(&env, group_id, &sender.signature_key)
                .unwrap_or(false)
            {
                return Err("commit message box Ed25519 signature verification failed");
            }
        }
        return Ok(Some(env.epoch));
    }
    if let Some(rest) = body.strip_prefix("Revert \"mlsgit:box:") {
        let mut lines = rest.lines();
        let Some(first) = lines.next().and_then(|l| l.strip_suffix('"')) else {
            return Err("malformed Revert mlsgit:box subject");
        };
        let env = crate::box_env::validate_structure(
            first.trim().as_bytes(),
            PROTOCOL_VERSION,
            expected_group_id,
            None,
        )
        .map_err(|_| "malformed or invalid Revert mlsgit:box envelope")?;
        if env.context != super::hooks::COMMIT_MSG_CONTEXT {
            return Err("invalid Revert mlsgit:box context");
        }
        // Allow ONLY Git's standard `This reverts commit <sha>.` trailer (zero trailing secret plaintext!).
        for line in lines {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            let valid_trailer = t
                .strip_prefix("This reverts commit ")
                .and_then(|s| s.strip_suffix('.'))
                .is_some_and(|hex| {
                    (hex.len() == 40 || hex.len() == 64)
                        && hex.bytes().all(|b| b.is_ascii_hexdigit())
                });
            if !valid_trailer {
                return Err("plaintext text after Revert mlsgit:box header is not permitted");
            }
        }
        return Ok(None);
    }
    Err("plaintext commit message")
}

/// Snapshot verified branch checkpoints (`refs/heads/*`) using Layer-3 `CommitSeal` + `MerkleDAG`
/// validation (called by `ops::mod::advance_epoch` so Layer-2 `epoch_log` stays decoupled from Layer 3!).
pub fn snapshot_verified_checkpoints(
    root: &Path,
    parent_epoch_oid: Option<&str>,
    group_id: &[u8],
) -> std::collections::BTreeMap<String, String> {
    let chain_before = match parent_epoch_oid {
        Some(p) => match epoch_log::verify_epoch_chain(root, p, group_id, None) {
            Ok(c) if !c.is_empty() => c,
            // Fail closed: never sign checkpoints against an unverified or broken control-plane chain!
            _ => return std::collections::BTreeMap::new(),
        },
        None => Vec::new(),
    };
    let prev_epoch = chain_before.last().map(|(_, m)| m.epoch).unwrap_or(0);
    let prev_roster = chain_before.last().map(|(_, m)| m.roster.as_slice()).unwrap_or(&[]);
    let expected_gid = B64.encode(group_id);
    let pinned_main_oid = {
        let s = MlsGitPaths::with_group_id(root, group_id).read_verified_main().1;
        if s.is_empty() { None } else { Some(s) }
    };
    epoch_log::snapshot_checkpoints_with(root, &chain_before, |canonical_ref, oid| {
        // Bound protected-ref checkpoint candidates by local `verified_main` so a hostile host
        // cannot trick `advance_epoch` (force-fetch) into signing an active member's unmerged
        // feature branch onto `refs/heads/main`!
        if crate::policy::is_protected_branch_ref(canonical_ref) {
            if let Some(ref pinned) = pinned_main_oid {
                if git::git_run(root, &["merge-base", "--is-ancestor", pinned, oid]).is_err() {
                    return false;
                }
            }
        }
        let Ok(raw) = git::cat_file_commit(root, oid) else { return false };
        let Ok(parsed) = parse_git_commit(&raw) else { return false };
        let Some(armor) = parsed.gpgsig.as_deref() else { return false };
        let Ok(seal) = CommitSeal::from_pgp_armor(armor) else { return false };
        if seal.v != PROTOCOL_VERSION
            || seal.group_id != expected_gid
            || seal.parents != parsed.parents
        {
            return false;
        }
        if !chain_before.is_empty()
            && verify_commit_seal_sig(
                root,
                oid,
                group_id,
                &seal,
                &parsed.unsigned_payload,
                &chain_before,
                prev_epoch,
                prev_roster,
                Some(canonical_ref),
            )
            .is_err()
        {
            return false;
        }
        verify_checkpoint_tree_and_parents(root, oid, &seal, &parsed).is_ok()
    })
}

/// Shared commit verifier used by BOTH stateful `verify_revision_loaded` and stateless `audit_with_pins`
/// so `verify` and `audit` can NEVER drift on seal, parent, MerkleDAG, or commit-message checks!
#[allow(clippy::too_many_arguments)]
fn verify_commit_seal_tree_and_msg(
    root: &Path,
    rev: &str,
    expected_group_id_b64: &str,
    group_id: &[u8],
    parsed: &mlsgit_tcb::seal::ParsedCommit,
    seal: &CommitSeal,
    epoch_chain: &[(String, crate::archive::EpochMeta)],
    live_epoch: u64,
    live_roster: &[crate::archive::ArchivedMember],
    target_ref: Option<&str>,
    live_endorsement_tip: Option<&str>,
    tree_mode: TreeValidation<'_>,
) -> anyhow::Result<(String, crate::protocol::CommitAuth)> {
    if seal.v != PROTOCOL_VERSION {
        anyhow::bail!("unsupported mlsgit seal version: {}", seal.v);
    }
    if seal.group_id != expected_group_id_b64 {
        anyhow::bail!("seal group_id mismatch: commit={}, local={}", seal.group_id, expected_group_id_b64);
    }
    if seal.parents != parsed.parents {
        anyhow::bail!("seal parents mismatch on {}", rev);
    }
    if seal.signature_bytes()?.len() != 64 {
        anyhow::bail!("invalid Ed25519 signature length on {}", rev);
    }
    verify_parents_monotonic(root, rev, seal.epoch, &parsed.parents)?;
    if epoch_chain.is_empty() {
        anyhow::bail!("cannot verify CommitSeal on {}: verified refs/mlsgit/epoch chain is empty", rev);
    }
    let (signer_name, auth) = verify_commit_seal_sig_inner(
        root,
        rev,
        group_id,
        seal,
        &parsed.unsigned_payload,
        epoch_chain,
        live_epoch,
        live_roster,
        target_ref,
        live_endorsement_tip,
    )?;
    let (computed_root, content_count) =
        inspect_tree(root, &parsed.tree, tree_mode, Some(seal.epoch))?;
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
    let msg_body = commit_message_body(&parsed.unsigned_payload).unwrap_or("");
    if let Err(reason) = validate_encrypted_commit_message(
        msg_body,
        expected_group_id_b64,
        Some((group_id, seal.epoch, epoch_chain)),
    ) {
        anyhow::bail!("commit {} failed commit-message check: {}", rev, reason);
    }
    Ok((signer_name, auth))
}

/// Verify tree MerkleDAG, ciphertext structure, and parent epoch monotonicity for a candidate
/// checkpoint commit in `epoch_log::snapshot_checkpoints` (prevents signing a broken tree on plain HTTPS!).
pub(crate) fn verify_checkpoint_tree_and_parents(
    root: &Path,
    oid: &str,
    seal: &CommitSeal,
    parsed: &mlsgit_tcb::seal::ParsedCommit,
) -> anyhow::Result<()> {
    verify_parents_monotonic(root, oid, seal.epoch, &parsed.parents)?;
    let (computed_root, content_count) =
        inspect_tree(root, &parsed.tree, TreeValidation::Stateless, Some(seal.epoch))?;
    if computed_root != seal.root_hash || content_count != seal.file_count {
        anyhow::bail!(
            "checkpoint candidate {} Merkle mismatch: computed=({}, {}), seal=({}, {})",
            &oid[..8.min(oid.len())],
            computed_root,
            content_count,
            seal.root_hash,
            seal.file_count
        );
    }
    Ok(())
}

/// Sign a Git commit payload (invoked via `gpg.program`), enforcing file & commit-message airlocks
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

    let msg_body = commit_message_body(&parsed.unsigned_payload).unwrap_or("");
    let sign_chain = epoch_log::latest_epoch_ref(root)
        .and_then(|tip| epoch_log::verify_epoch_chain(root, &tip, group_id, sess.genesis()).ok());
    let sign_auth_ctx = sign_chain.as_deref().map(|c| (group_id.as_slice(), ctx.epoch, c));
    if let Err(reason) = validate_encrypted_commit_message(msg_body, &config.group_id, sign_auth_ctx) {
        anyhow::bail!(
            "refusing to sign commit ({}; did you pass --no-verify or override core.hooksPath?).\nDrop --no-verify so mlsgit's commit-msg hook encrypts it, or if you must skip other hooks:\n  git commit --no-verify -m \"mlsgit:box:$(printf 'your message' | mlsgit box --context mlsgit-commit-msg-v1)\"",
            reason
        );
    }

    let provider = SqliteProvider::open(&paths.mls_sqlite(), &sess.storage_key)?;
    let keys = mls::load_signing_keys(&provider, &identity.public_key_bytes()?)?;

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

struct LoadedVerifyState {
    paths: MlsGitPaths,
    config: RepoConfig,
    local_group_id: Vec<u8>,
    identity: LocalIdentity,
    ctx: FilterContext,
    epoch_chain: Vec<(String, crate::archive::EpochMeta)>,
    live_epoch: u64,
    live_roster: Vec<crate::archive::ArchivedMember>,
}

impl LoadedVerifyState {
    fn load(root: &Path) -> anyhow::Result<Self> {
        let sess = super::RepoSession::open(root)?;
        let ctx = filter::load_context(&sess.paths)?;
        let provider = SqliteProvider::open(&sess.paths.mls_sqlite(), &sess.storage_key)?;
        let group = mls::load_group(&provider, &sess.group_id)?;
        let live_epoch = group.epoch().as_u64();
        let live_roster = super::snapshot_roster(&group)?;
        let ep_tip = epoch_log::latest_epoch_ref(root)
            .ok_or_else(|| anyhow::anyhow!("missing control-plane ref refs/mlsgit/epoch"))?;
        let epoch_chain =
            epoch_log::verify_epoch_chain(root, &ep_tip, &sess.group_id, sess.genesis())?;
        Ok(Self {
            paths: sess.paths,
            config: sess.config,
            local_group_id: sess.group_id,
            identity: sess.identity,
            ctx,
            epoch_chain,
            live_epoch,
            live_roster,
        })
    }
}

/// Verify a specific commit's `gpgsig` seal, MerkleDAG, ciphertext blobs, parents, rollback, and signer.
pub fn verify_revision(root: &Path, rev: &str, verbose: bool, json: bool) -> anyhow::Result<()> {
    verify_revision_for_ref(root, rev, None, verbose, json)
}

/// Verify a commit with an explicit `explicit_target_ref` (e.g. `Some("refs/heads/main")` from
/// `git-remote-mlsgit` / `sync` / `join`) so Break-3 retired-key checkpoint scoping is ALWAYS enforced
/// even when verifying staging refs or raw commit SHAs!
pub fn verify_revision_for_ref(
    root: &Path,
    rev: &str,
    explicit_target_ref: Option<&str>,
    verbose: bool,
    json: bool,
) -> anyhow::Result<()> {
    let loaded = LoadedVerifyState::load(root)?;
    verify_revision_loaded(root, &loaded, rev, explicit_target_ref, None, verbose, json).map(|_| ())
}

fn verify_revision_loaded(
    root: &Path,
    st: &LoadedVerifyState,
    rev: &str,
    explicit_target_ref: Option<&str>,
    live_endorsement_tip: Option<&str>,
    verbose: bool,
    json: bool,
) -> anyhow::Result<crate::protocol::CommitAuth> {
    let paths = &st.paths;
    let config = &st.config;
    let local_group_id = &st.local_group_id;
    let identity = &st.identity;
    let ctx = &st.ctx;
    let parsed = parse_git_commit(&git::cat_file_commit(root, rev)?)?;
    let armor = parsed
        .gpgsig
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("commit {} is missing mlsgit signature (gpgsig)", rev))?;
    let seal = CommitSeal::from_pgp_armor(armor)?;

    // Validate `rev:.mlsgit/config.toml` directly from the target commit (NOT just working tree)
    // so pre-checkout verification catches tampered config/genesis/ciphersuite BEFORE checkout!
    let rev_cfg_blob = git::show_rev_blob(root, rev, ".mlsgit/config.toml")
        .map_err(|_| anyhow::anyhow!("commit {} is missing .mlsgit/config.toml", rev))?;
    let rev_cfg = RepoConfig::parse_bytes(&rev_cfg_blob)?;
    identity.verify_against_config(&rev_cfg)?;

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
    let target_ref_owned = explicit_target_ref.map(ToString::to_string).or_else(|| {
        if is_main_tip {
            main_branch.as_deref().map(|m| format!("refs/heads/{}", m))
        } else {
            None
        }
    });
    let (signer_name, auth) = verify_commit_seal_tree_and_msg(
        root,
        rev,
        &config.group_id,
        local_group_id,
        &parsed,
        &seal,
        &st.epoch_chain,
        st.live_epoch,
        &st.live_roster,
        target_ref_owned.as_deref(),
        live_endorsement_tip,
        TreeValidation::Full(ctx),
    )?;

    // Only persist `verified_main` for commits ALREADY on `origin/<main>` (or in local-only repos
    // without an `origin/<main>`) — NEVER pin an unpushed local commit on `main`, or `git-remote-mlsgit`
    // would falsely report a rollback when fetching/pushing against the older `origin/main`!
    if is_main_tip {
        let target_oid = git::git_run(root, &["rev-parse", "--verify", rev])
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let remote_main_ref = main_branch.as_deref().map(|m| format!("refs/remotes/origin/{}", m));
        let remote_main_oid = remote_main_ref
            .as_deref()
            .and_then(|r| epoch_log::resolve_ref(root, r));
        let safe_to_pin = !target_oid.is_empty()
            && match remote_main_oid.as_deref() {
                Some(rm) => {
                    is_remote_main
                        || target_oid == rm
                        || git::git_run(root, &["merge-base", "--is-ancestor", &target_oid, rm]).is_ok()
                }
                None => !super::has_origin(root),
            };
        if safe_to_pin {
            let new_ep = pin_max_epoch.max(seal.epoch);
            if new_ep != pin_max_epoch || target_oid != pin_main_oid {
                let _ = paths.write_verified_main(new_ep, &target_oid);
            }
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
    Ok(auth)
}

/// Single source of truth for verifying a range of commits across `pre_push`, `sync`,
/// and `git-remote-mlsgit` (eliminates duplicate range loops & sibling bypass bugs!).
/// - Rejects stripped-config `C_bridge` commits and orphan plaintext branches (only skips
///   legitimate pre-`mlsgit init` ancestors that NEVER had `.mlsgit/config.toml`; when
///   `pushed_tip` is `Some(tip)`, also verifies `sha != tip` and `tip` itself has `.mlsgit/config.toml`!).
/// - Calls `verify_revision(root, sha, false, false)` on every mlsgit commit.
/// - When `min_new_commit_epoch` is `Some(req_ep)`, rejects any brand-new commit not already
///   on `origin/*` whose `CommitSeal.epoch < req_ep` OR whose added/modified content blobs
///   (including merge commits via `-m`) have latest block epoch `< req_ep`.
pub fn verify_commit_range(
    root: &Path,
    shas: &[String],
    pushed_tip: Option<&str>,
    target_ref: Option<&str>,
    min_new_commit_epoch: Option<u64>,
    label: &str,
) -> anyhow::Result<()> {
    // Load FilterContext + verified `refs/mlsgit/epoch` chain ONCE per range (eliminates O(N*E) re-walks!).
    let mut loaded_cache: Option<LoadedVerifyState> = None;
    // Verify the TIP commit FIRST (never with live endorsement) so if an active LIVE member signed
    // the tip (`CommitAuth::ActiveLiveKey`), its SHA can cryptographically endorse interior historical
    // ancestors (solving the M0/M1 cross-ref checkpoint race without weakening tip verification!).
    let tip_sha_opt: Option<&str> = pushed_tip.or_else(|| shas.last().map(String::as_str));
    let mut live_endorsed_tip: Option<String> = None;
    if let Some(tip) = tip_sha_opt {
        if git::show_rev_blob(root, tip, ".mlsgit/config.toml").is_ok() {
            let st = match loaded_cache.as_ref() {
                Some(s) => s,
                None => {
                    loaded_cache = Some(LoadedVerifyState::load(root)?);
                    loaded_cache.as_ref().unwrap()
                }
            };
            let short = &tip[..8.min(tip.len())];
            let auth = verify_revision_loaded(root, st, tip, target_ref, None, false, false)
                .map_err(|e| anyhow::anyhow!("{} blocked commit {}: {}", label, short, e))?;
            if auth == crate::protocol::CommitAuth::ActiveLiveKey {
                live_endorsed_tip = Some(tip.to_string());
            }
        }
    }
    for sha in shas {
        let short = &sha[..8.min(sha.len())];
        if git::show_rev_blob(root, sha, ".mlsgit/config.toml").is_err() {
            let ever_had = ever_had_mlsgit_config(root, sha);
            let allowed_pre_init = !ever_had
                && match pushed_tip {
                    Some(tip) => {
                        sha.as_str() != tip
                            && git::show_rev_blob(root, tip, ".mlsgit/config.toml").is_ok()
                    }
                    None => true,
                };
            if allowed_pre_init {
                continue;
            }
            anyhow::bail!(
                "{} blocked commit {}: missing .mlsgit/config.toml (stripped config or orphan plaintext branch)",
                label,
                short
            );
        }
        let st = match loaded_cache.as_ref() {
            Some(s) => s,
            None => {
                loaded_cache = Some(LoadedVerifyState::load(root)?);
                loaded_cache.as_ref().unwrap()
            }
        };
        let is_range_tip = tip_sha_opt.is_some_and(|tip| tip == sha);
        if !is_range_tip {
            verify_revision_loaded(
                root,
                st,
                sha,
                None,
                live_endorsed_tip.as_deref(),
                false,
                false,
            )
            .map_err(|e| anyhow::anyhow!("{} blocked commit {}: {}", label, short, e))?;
        }
        if let Some(req_ep) = min_new_commit_epoch {
            let already_on_origin = git::git_run(root, &["branch", "-r", "--contains", sha])
                .is_ok_and(|out| out.lines().any(|l| l.trim().starts_with("origin/")));
            if !already_on_origin {
                let raw = git::cat_file_commit(root, sha)?;
                let parsed = parse_git_commit(&raw)?;
                let seal_ep = parsed
                    .gpgsig
                    .as_deref()
                    .and_then(|a| CommitSeal::from_pgp_armor(a).ok())
                    .map(|s| s.epoch)
                    .unwrap_or(0);
                let msg_body = commit_message_body(&parsed.unsigned_payload).unwrap_or("");
                let msg_ep_opt = validate_encrypted_commit_message(msg_body, &st.config.group_id, None).map_err(|reason| {
                    anyhow::anyhow!(
                        "{} blocked commit {}: {} (re-commit without --no-verify so the mlsgit commit-msg hook encrypts it)",
                        label,
                        short,
                        reason
                    )
                })?;
                // Exact boundary ancestor(s) of `sha` already reachable from `origin/*` via `--boundary`
                // (lines prefixed with `'-'` are the exact remote ancestors — zero union/timestamp bugs!).
                let origin_bases: Vec<String> = git::git_run(
                    root,
                    &["rev-list", "--boundary", sha, "--not", "--remotes=origin"],
                )?
                .lines()
                .filter_map(|l| l.trim().strip_prefix('-'))
                .filter(|oid| !oid.is_empty())
                .map(ToString::to_string)
                .collect();
                let mut changed_files: Vec<(String, Vec<u64>)> = Vec::new();
                let changed = git::git_run(
                    root,
                    &["diff-tree", "-z", "-m", "--no-commit-id", "--name-only", "-r", "--diff-filter=AM", "--root", sha],
                )?;
                let mut seen_paths = std::collections::HashSet::new();
                for fpath in changed.split('\0').filter(|p| !p.is_empty() && git::is_content_file(p)) {
                    if !seen_paths.insert(fpath) {
                        continue;
                    }
                    let blob = git::show_rev_blob(root, sha, fpath)?;
                    let blob_str = std::str::from_utf8(&blob)
                        .map_err(|_| anyhow::anyhow!("{} blocked commit {}: non-UTF8 ciphertext in '{}'", label, short, fpath))?;
                    let cur_raw: Vec<&str> = blob_str
                        .split(mlsgit_tcb::DELTA_SEPARATOR)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    let all_epochs = delta::block_epochs(&blob)?;
                    let parent_blobs: Vec<String> = origin_bases
                        .iter()
                        .filter_map(|p| git::show_rev_blob(root, p, fpath).ok())
                        .filter_map(|b| String::from_utf8(b).ok())
                        .collect();
                    let parent_raw: Vec<Vec<&str>> = parent_blobs
                        .iter()
                        .map(|s| {
                            s.split(mlsgit_tcb::DELTA_SEPARATOR)
                                .map(str::trim)
                                .filter(|part| !part.is_empty())
                                .collect()
                        })
                        .collect();
                    let new_epochs = crate::policy::uninherited_block_epochs(&cur_raw, &all_epochs, &parent_raw);
                    if !new_epochs.is_empty() {
                        changed_files.push((fpath.to_string(), new_epochs));
                    }
                }
                if let Err(err) = crate::policy::validate_outgoing_commit_freshness(
                    req_ep,
                    seal_ep,
                    msg_ep_opt,
                    &changed_files,
                ) {
                    match err {
                        crate::policy::OutgoingFreshnessError::StaleSeal { seal_epoch, required_epoch } => {
                            anyhow::bail!(
                                "{} blocked commit {}: encrypted at stale epoch {} < current epoch {} (removed members could read it); re-encrypt/rebase after `mlsgit sync` before pushing",
                                label, short, seal_epoch, required_epoch
                            );
                        }
                        crate::policy::OutgoingFreshnessError::StaleCommitMessage { msg_epoch, required_epoch } => {
                            anyhow::bail!(
                                "{} blocked commit {}: encrypted commit message is still at stale epoch {} < current epoch {} (rebased message reuse — removed members could read it!); re-encrypt via `git commit --amend` before pushing",
                                label, short, msg_epoch, required_epoch
                            );
                        }
                        crate::policy::OutgoingFreshnessError::StaleBlobBlock { file_path, block_epoch, required_epoch } => {
                            anyhow::bail!(
                                "{} blocked commit {}: modified file '{}' contains block encrypted at stale epoch {} < current epoch {} (unpushed base or rebased/amended/merged blob reuse — removed members could read it!)\n\
                                 Re-encrypt before pushing: git rm --cached -f -- '{}' && git add -- '{}' && git commit --amend --no-edit",
                                label, short, file_path, block_epoch, required_epoch, file_path, file_path
                            );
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
/// Enforces strict fast-forward anti-rollback on protected refs (`refs/heads/main`,
/// `refs/heads/master`) while allowing developers to freely rebase feature branches!
pub fn verify_branch_against_checkpoints(
    root: &Path,
    canonical_ref: &str,
    candidate_oid: &str,
) -> anyhow::Result<()> {
    let is_protected_ref = canonical_ref == "refs/heads/main"
        || canonical_ref == "refs/heads/master";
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
    if expect_group_id.is_none() || expect_genesis.is_none() {
        eprintln!(
            "mlsgit warning: auditing without both --expect-group-id and --expect-genesis trusts .mlsgit/config.toml from the repository (pin both in CI to block full-repo replacement)"
        );
    }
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
            if cfg.genesis_oid != exp_gen {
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
    // enforce signed `EpochMeta.checkpoints["refs/heads/<main>"]` anti-rollback AND scope
    // retired-key checkpoints strictly to `refs/heads/<main>` (Break-3 defense!).
    let main_ref = git::get_main_branch(root).unwrap_or_else(|_| "main".to_string());
    let is_main_rev = !rev_or_range.contains("..")
        && (rev_or_range == main_ref
            || rev_or_range == format!("refs/heads/{}", main_ref)
            || rev_or_range == format!("origin/{}", main_ref)
            || (rev_or_range == "HEAD"
                && git::get_current_branch(root).ok().as_deref() == Some(main_ref.as_str())));
    let audit_target_ref = if is_main_rev {
        let canonical = format!("refs/heads/{}", main_ref);
        epoch_log::verify_ref_against_signed_checkpoints(root, &epoch_chain, &canonical, &shas[0])
            .map_err(|e| anyhow::anyhow!("audit failed: {}", e))?;
        Some(canonical)
    } else {
        None
    };
    let latest_epoch = epoch_chain.last().map(|(_, m)| m.epoch).unwrap_or(0);
    let latest_roster = epoch_chain.last().map(|(_, m)| m.roster.as_slice()).unwrap_or(&[]);

    let mut audit_live_tip: Option<&str> = None;
    for sha in &shas {
        let short = &sha[..8.min(sha.len())];
        // Validate `.mlsgit/config.toml` on EVERY commit in the audited range (not just `shas[0]`)!
        let sha_cfg_blob = git::show_rev_blob(root, sha, ".mlsgit/config.toml")
            .map_err(|_| anyhow::anyhow!("audit failed on {}: missing .mlsgit/config.toml", short))?;
        let sha_cfg = RepoConfig::parse_bytes(&sha_cfg_blob)
            .map_err(|e| anyhow::anyhow!("audit failed on {}: invalid .mlsgit/config.toml ({})", short, e))?;
        if sha_cfg.group_id != cfg.group_id {
            anyhow::bail!(
                "audit failed on {}: .mlsgit/config.toml group_id mismatch (commit={}, repo={})",
                short, sha_cfg.group_id, cfg.group_id
            );
        }
        if sha_cfg.genesis_oid != pinned_genesis {
            anyhow::bail!(
                "audit failed on {}: .mlsgit/config.toml genesis_oid mismatch (commit='{}', pinned='{}')",
                short, sha_cfg.genesis_oid, pinned_genesis
            );
        }
        let parsed = parse_git_commit(&git::cat_file_commit(root, sha)?)
            .map_err(|e| anyhow::anyhow!("audit failed on {}: {}", short, e))?;
        let armor = parsed.gpgsig.as_deref().ok_or_else(|| {
            anyhow::anyhow!("audit failed on {}: missing mlsgit signature (gpgsig)", short)
        })?;
        let seal = CommitSeal::from_pgp_armor(armor)
            .map_err(|e| anyhow::anyhow!("audit failed on {}: invalid gpgsig ({})", short, e))?;
        let is_tip = sha == &shas[0];
        let commit_target = if is_tip {
            audit_target_ref.as_deref()
        } else {
            None
        };
        let (_, auth) = verify_commit_seal_tree_and_msg(
            root,
            sha,
            &cfg.group_id,
            &gid,
            &parsed,
            &seal,
            &epoch_chain,
            latest_epoch,
            latest_roster,
            commit_target,
            if is_tip { None } else { audit_live_tip },
            TreeValidation::Stateless,
        )
        .map_err(|e| anyhow::anyhow!("audit failed on {}: {}", short, e))?;
        if is_tip && auth == crate::protocol::CommitAuth::ActiveLiveKey {
            audit_live_tip = Some(sha.as_str());
        }
    }

    println!(
        "Audit OK ({} commit(s) in range checked — all content encrypted, valid Ed25519 seals & Merkle roots; control plane verified)",
        shas.len()
    );
    Ok(shas.len())
}
