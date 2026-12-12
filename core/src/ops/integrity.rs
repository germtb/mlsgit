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
    Stateless(&'a [String]),
}

/// Shared tree validator & domain-separated SHA-256 MerkleDAG builder for `sign`, `verify`, and `audit`.
/// Plaintext allowlist is sourced EXCLUSIVELY from verified `refs/mlsgit/epoch` (never working tree).
fn inspect_tree(
    root: &Path,
    tree_oid: &str,
    mode: TreeValidation<'_>,
) -> anyhow::Result<(String, usize)> {
    let entries = git::ls_tree_entries(root, tree_oid)?;
    let plaintext_patterns: &[String] = match mode {
        TreeValidation::Full(ctx) => &ctx.plaintext,
        TreeValidation::Stateless(pats) => pats,
    };
    let mut leaves = Vec::new();
    let mut content_count = 0usize;

    for (file_mode, path) in &entries {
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
        if git::is_content_file(path) && !RepoConfig::matches_any_pattern(plaintext_patterns, path) {
            let blob = git::show_rev_blob(root, tree_oid, path)?;
            match mode {
                TreeValidation::Full(ctx) => {
                    filter::validate_ciphertext(ctx, path, &blob).map_err(|e| {
                        let err_str = e.to_string();
                        if err_str.contains("ciphertext path mismatch") {
                            anyhow::anyhow!(
                                "mlsgit blocked commit: renamed file '{}' is still encrypted under its old path ({})\n\
                                 To re-encrypt under the new path, run:\n\
                                   git rm --cached -f -- '{}' && git add -- '{}'",
                                path,
                                err_str,
                                path,
                                path
                            )
                        } else {
                            anyhow::anyhow!(
                                "mlsgit blocked plaintext commit: '{}' is not encrypted ({})\n\
                                 Enforced at commit signing (even with --no-verify).\n\
                                 To fix: ensure .gitattributes has `* filter=mlsgit`, then re-stage:\n\
                                   git restore --staged -- '{}' && git add -- '{}'",
                                path,
                                err_str,
                                path,
                                path
                            )
                        }
                    })?;
                }
                TreeValidation::Stateless(_) => {
                    delta::validate_ciphertext_structure(&blob, path).map_err(|e| {
                        anyhow::anyhow!("unencrypted or invalid content file '{}': {}", path, e)
                    })?;
                }
            }
            leaves.push(compute_leaf_with_mode(LeafKind::File, file_mode, path, &blob));
            content_count += 1;
        } else if git::is_merkle_meta_file(path)
            || RepoConfig::matches_any_pattern(plaintext_patterns, path)
        {
            let blob = git::show_rev_blob(root, tree_oid, path)?;
            leaves.push(compute_leaf_with_mode(LeafKind::Meta, file_mode, path, &blob));
        }
    }

    let root_hash = compute_merkle_root(leaves);
    if root_hash.is_empty() {
        anyhow::bail!("empty tree: nothing to seal or verify");
    }
    Ok((root_hash, content_count))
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

/// Sign a Git commit payload (invoked via `gpg.program`), blocking plaintext/symlinks/private files
/// and verifying sealed parent commits so forged server branches cannot be laundered.
pub fn sign_commit(root: &Path, commit_payload: &[u8]) -> anyhow::Result<String> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!("local identity group_id does not match .mlsgit/config.toml");
    }

    let parsed = parse_git_commit(commit_payload)?;
    for parent in &parsed.parents {
        if git::show_rev_blob(root, parent, ".mlsgit/config.toml").is_ok() {
            verify_revision(root, parent, false, false).map_err(|e| {
                anyhow::anyhow!(
                    "refusing to sign commit on top of unverified parent {}: {}",
                    &parent[..8.min(parent.len())],
                    e
                )
            })?;
        }
    }

    let ctx = filter::load_context(&paths)?;
    let (root_hash, content_count) = inspect_tree(root, &parsed.tree, TreeValidation::Full(&ctx))?;

    // Enforce encrypted commit messages (catches `git commit --no-verify -m "plaintext"`).
    if let Some(msg_pos) = parsed.unsigned_payload.windows(2).position(|w| w == b"\n\n") {
        let msg = std::str::from_utf8(&parsed.unsigned_payload[msg_pos + 2..])
            .unwrap_or("")
            .trim();
        let is_git_auto_merge = msg.starts_with("Merge branch '")
            || msg.starts_with("Merge remote-tracking branch '")
            || msg.starts_with("Merge pull request #")
            || msg.starts_with("Merge tag '");
        if let Some(env) = msg.strip_prefix(super::hooks::COMMIT_MSG_PREFIX) {
            super::session::validate_box_envelope_for_sender(
                env.trim().as_bytes(),
                &config.group_id,
                Some(&identity.member_id),
            )
            .map_err(|e| {
                anyhow::anyhow!("mlsgit blocked commit with invalid encrypted commit message: {}", e)
            })?;
        } else if !is_git_auto_merge
            && !msg.starts_with(&format!("Revert \"{}", super::hooks::COMMIT_MSG_PREFIX))
        {
            anyhow::bail!(
                "mlsgit blocked plaintext commit message (run `git commit` without `--no-verify` so the commit-msg hook encrypts it)"
            );
        }
    }

    let storage_key = crate::keychain::resolve_storage_key(&identity)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let keys = mls::load_signing_keys(&provider, &identity.public_key_bytes()?)?;

    let payload = seal_payload_v2(
        PROTOCOL_VERSION,
        &group_id,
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
        group_id: config.group_id,
        epoch: ctx.epoch,
        author_id: identity.member_id,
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
    let mut identity = LocalIdentity::read(&paths.identity_toml())?;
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

    if rev == "HEAD" && on_main && seal.epoch < identity.max_verified_epoch {
        anyhow::bail!(
            "epoch rollback detected: HEAD is signed at epoch {}, local state already verified epoch {}",
            seal.epoch,
            identity.max_verified_epoch
        );
    }
    if seal.group_id != config.group_id {
        anyhow::bail!("seal group_id mismatch: commit={}, local={}", seal.group_id, config.group_id);
    }
    if seal.parents != parsed.parents {
        anyhow::bail!("seal parents mismatch on {}", rev);
    }

    // Enforce monotonic non-decreasing epochs AND reject unsigned mlsgit parent commits (`C_bridge` bypass).
    for parent_sha in &parsed.parents {
        let p_raw = git::cat_file_commit(root, parent_sha)?;
        let p_parsed = parse_git_commit(&p_raw)?;
        let parent_has_mlsgit = git::show_rev_blob(root, parent_sha, ".mlsgit/config.toml").is_ok();
        match p_parsed.gpgsig.as_deref() {
            Some(p_armor) => {
                let p_seal = CommitSeal::from_pgp_armor(p_armor).map_err(|e| {
                    anyhow::anyhow!(
                        "parent commit {} has invalid mlsgit seal: {}",
                        &parent_sha[..8.min(parent_sha.len())],
                        e
                    )
                })?;
                if seal.epoch < p_seal.epoch {
                    anyhow::bail!(
                        "commit {} claims stale epoch {} behind parent {} epoch {} (backdated forgery)",
                        rev,
                        seal.epoch,
                        &parent_sha[..8.min(parent_sha.len())],
                        p_seal.epoch
                    );
                }
            }
            None if parent_has_mlsgit => {
                anyhow::bail!(
                    "parent commit {} is an unsigned mlsgit commit (possible C_bridge ancestry bypass)",
                    &parent_sha[..8.min(parent_sha.len())]
                );
            }
            None => {} // Legitimate pre-mlsgit migrated ancestor before `mlsgit init`.
        }
    }

    // Look up signer strictly in the authenticated OpenMLS roster:
    // - Current-epoch commits MUST be signed by a CURRENT active member.
    // - Historical commits (`seal.epoch < current_epoch`) may ONLY verify against `seal.epoch`'s archived
    //   roster if `rev` is an ancestor of the signed `main_checkpoint` recorded on `refs/mlsgit/epoch`
    //   (blocks removed members forging fast-forward commits onto `main` right after `mlsgit remove`!).
    let storage_key = crate::keychain::resolve_storage_key(&identity)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let group = mls::load_group(&provider, &local_group_id)?;
    let genesis = Some(config.genesis_oid.as_str()).filter(|s| !s.is_empty());
    let epoch_chain = epoch_log::latest_epoch_ref(root)
        .and_then(|tip| epoch_log::verify_epoch_chain(root, &tip, &local_group_id, genesis).ok())
        .unwrap_or_default();
    let is_ancestor_of = |tip: &str| git::git_run(root, &["merge-base", "--is-ancestor", rev, tip]).is_ok();
    let is_checkpointed_historical = seal.epoch < group.epoch().as_u64()
        && epoch_log::main_checkpoint_for_historical_epoch(&epoch_chain, seal.epoch, &seal.author_id)
            .is_some_and(|cp| is_ancestor_of(&cp));
    // Also allow active members who rotated keys via `mlsgit update` to verify their own older commits
    // on branches/history, while strictly blocking REMOVED members outside `main_checkpoint`.
    let active_roster = mls::roster(&group)?;
    let is_active = active_roster.iter().any(|m| m.member_id == seal.author_id);
    let (signer_name, signer_sig_key) = if let Some(m) = active_roster.iter().find(|m| m.member_id == seal.author_id) {
        // Active member: prefer archived key at `seal.epoch` if they rotated since then, else current key.
        if seal.epoch < group.epoch().as_u64() {
            super::lookup_member_at_epoch(&group, &ctx.archive, seal.epoch, &seal.author_id)?
                .map(|(n, k, _)| (n, k))
                .or_else(|| Some((m.name.clone(), m.signature_key.clone())))
        } else {
            Some((m.name.clone(), m.signature_key.clone()))
        }
    } else if is_checkpointed_historical {
        super::lookup_member_at_epoch(&group, &ctx.archive, seal.epoch, &seal.author_id)?
            .map(|(n, k, _)| (n, k))
    } else {
        None
    }
    .ok_or_else(|| {
        if !is_active && seal.epoch < group.epoch().as_u64() {
            anyhow::anyhow!(
                "commit {} author '{}' was removed and commit is NOT an ancestor of the signed main_checkpoint on refs/mlsgit/epoch (epoch {}) — rejecting potential post-removal forgery!",
                rev,
                seal.author_id,
                seal.epoch
            )
        } else {
            anyhow::anyhow!(
                "commit {} author '{}' is not an active member in the MLS roster (epoch {})",
                rev,
                seal.author_id,
                seal.epoch
            )
        }
    })?;

    let (computed_root, content_count) =
        inspect_tree(root, &parsed.tree, TreeValidation::Full(&ctx))?;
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

    let payload = seal_payload_v2(
        seal.v,
        &local_group_id,
        seal.epoch,
        &seal.author_id,
        &seal.parents,
        seal.file_count,
        &seal.root_hash,
        &parsed.unsigned_payload,
    );
    if !verify_ed25519(&signer_sig_key, &payload, &seal.signature_bytes()?)? {
        anyhow::bail!("Ed25519 signature verification FAILED on {}", rev);
    }

    if rev == "HEAD" && on_main && seal.epoch > identity.max_verified_epoch {
        identity.max_verified_epoch = seal.epoch;
        let _ = identity.write(&paths.identity_toml());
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

/// Stateless audit for CI / bare Git servers (no private keys needed).
/// Validates `refs/mlsgit/epoch` signatures/chain and verifies all content blobs + Merkle roots.
pub fn audit(root: &Path, rev_or_range: &str, full_history: bool) -> anyhow::Result<usize> {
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

    // Verify `refs/mlsgit/epoch` control-plane signature chain + pinned `genesis_oid` and extract
    // authenticated public Ed25519 rosters + plaintext allowlist (zero private keys needed!).
    let cfg_blob = git::show_rev_blob(root, &shas[0], ".mlsgit/config.toml")
        .map_err(|_| anyhow::anyhow!("audit failed: missing .mlsgit/config.toml on {}", &shas[0][..8.min(shas[0].len())]))?;
    let cfg = RepoConfig::parse_bytes(&cfg_blob)?;
    let gid = cfg.group_id_bytes()?;
    let genesis = Some(cfg.genesis_oid.as_str()).filter(|s| !s.is_empty());
    let epoch_chain = match epoch_log::latest_epoch_ref(root) {
        Some(tip) => epoch_log::verify_epoch_chain(root, &tip, &gid, genesis)?,
        None if genesis.is_some() => {
            anyhow::bail!(
                "audit failed: missing refs/mlsgit/epoch (fetch it in CI with: git fetch origin refs/mlsgit/epoch:refs/mlsgit/epoch)"
            );
        }
        None => Vec::new(),
    };
    let plaintext = epoch_chain
        .last()
        .map(|(_, m)| m.plaintext.clone())
        .unwrap_or_default();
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
        let sig_bytes = seal.signature_bytes()?;
        if sig_bytes.len() != 64 {
            anyhow::bail!("audit failed on {}: invalid Ed25519 signature length", short);
        }
        // Stateless real Ed25519 CommitSeal verification against authenticated `refs/mlsgit/epoch` roster!
        if !epoch_chain.is_empty() {
            let payload = seal_payload_v2(
                seal.v,
                &gid,
                seal.epoch,
                &seal.author_id,
                &seal.parents,
                seal.file_count,
                &seal.root_hash,
                &parsed.unsigned_payload,
            );
            let mut sig_ok = false;
            if let Some(m) = latest_roster.iter().find(|m| m.member_id == seal.author_id) {
                sig_ok = verify_ed25519(&m.signature_key, &payload, &sig_bytes)?;
                if !sig_ok && seal.epoch < latest_epoch {
                    if let Some((_, em)) = epoch_chain.iter().find(|(_, m)| m.epoch == seal.epoch) {
                        if let Some(hm) = em.roster.iter().find(|m| m.member_id == seal.author_id) {
                            sig_ok = verify_ed25519(&hm.signature_key, &payload, &sig_bytes)?;
                        }
                    }
                }
            } else if seal.epoch < latest_epoch {
                let is_checkpointed = epoch_log::main_checkpoint_for_historical_epoch(
                    &epoch_chain,
                    seal.epoch,
                    &seal.author_id,
                )
                .is_some_and(|cp| {
                    git::git_run(root, &["merge-base", "--is-ancestor", sha, &cp]).is_ok()
                });
                if is_checkpointed {
                    if let Some((_, em)) = epoch_chain.iter().find(|(_, m)| m.epoch == seal.epoch) {
                        if let Some(hm) = em.roster.iter().find(|m| m.member_id == seal.author_id) {
                            sig_ok = verify_ed25519(&hm.signature_key, &payload, &sig_bytes)?;
                        }
                    }
                }
            }
            if !sig_ok {
                anyhow::bail!(
                    "audit failed on {}: CommitSeal Ed25519 signature invalid or uncheckpointed historical signer '{}' at epoch {}",
                    short,
                    seal.author_id,
                    seal.epoch
                );
            }
        }
        let (computed_root, content_count) =
            inspect_tree(root, &parsed.tree, TreeValidation::Stateless(&plaintext))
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
