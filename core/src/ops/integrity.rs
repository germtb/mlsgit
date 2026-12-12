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
        if let Some(env) = msg.strip_prefix(super::hooks::COMMIT_MSG_PREFIX) {
            super::session::validate_box_envelope(env.trim().as_bytes(), &config.group_id).map_err(|e| {
                anyhow::anyhow!("mlsgit blocked commit with invalid encrypted commit message: {}", e)
            })?;
        } else if !msg.starts_with("Merge ")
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

    // Enforce monotonic non-decreasing epochs along commit ancestry (kills backdated fast-forward forgeries
    // like revoked Bob signing an epoch-1 child on top of an epoch-2 commit on main).
    for parent_sha in &parsed.parents {
        if let Ok(p_raw) = git::cat_file_commit(root, parent_sha) {
            if let Ok(p_parsed) = parse_git_commit(&p_raw) {
                if let Some(p_armor) = p_parsed.gpgsig.as_deref() {
                    if let Ok(p_seal) = CommitSeal::from_pgp_armor(p_armor) {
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
                }
            }
        }
    }

    // Look up signer strictly in the authenticated OpenMLS roster:
    // - Unmerged remote tips (`origin/main`, `FETCH_HEAD`, PR branches) MUST be signed by a CURRENT active member.
    // - Historical commits strictly inside local `HEAD` / `<main>` ancestry (including `main` HEAD when
    //   a subsequent `remove` advanced `refs/mlsgit/epoch` without a new code commit on `main`) verify
    //   against the immutable verified roster from `refs/mlsgit/epoch` at `seal.epoch`.
    let storage_key = crate::keychain::resolve_storage_key(&identity)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let group = mls::load_group(&provider, &local_group_id)?;
    let is_ancestor_of = |tip: &str| git::git_run(root, &["merge-base", "--is-ancestor", rev, tip]).is_ok();
    let in_trusted_history = (rev == "HEAD" && on_main)
        || (rev != "HEAD" && is_ancestor_of("HEAD"))
        || (!on_main && main_branch.as_deref().is_some_and(is_ancestor_of));
    let is_historical_ancestor = seal.epoch < group.epoch().as_u64() && in_trusted_history;
    let (signer_name, signer_sig_key) = if is_historical_ancestor {
        super::lookup_member_at_epoch(&group, &ctx.archive, seal.epoch, &seal.author_id)?
            .map(|(n, k, _)| (n, k))
    } else {
        mls::roster(&group)?
            .into_iter()
            .find(|m| m.member_id == seal.author_id)
            .map(|m| (m.name, m.signature_key))
    }
    .ok_or_else(|| {
        anyhow::anyhow!(
            "commit {} author '{}' is not an active member in the MLS roster (epoch {})",
            rev,
            seal.author_id,
            seal.epoch
        )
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

    // Verify `refs/mlsgit/epoch` control-plane signature chain if present, and read verified plaintext allowlist.
    let plaintext = epoch_log::latest_plaintext_allowlist(root)?;
    if let Some(tip) = epoch_log::latest_epoch_ref(root) {
        if let Ok(cfg_blob) = git::show_rev_blob(root, &shas[0], ".mlsgit/config.toml") {
            if let Ok(cfg) = RepoConfig::parse_bytes(&cfg_blob) {
                if let Ok(gid) = cfg.group_id_bytes() {
                    epoch_log::verify_epoch_chain(root, &tip, &gid)?;
                }
            }
        }
    }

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
        if seal.parents != parsed.parents {
            anyhow::bail!("audit failed on {}: seal parents mismatch", short);
        }
        if seal.signature_bytes()?.len() != 64 {
            anyhow::bail!("audit failed on {}: invalid Ed25519 signature length", short);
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
        "Audit OK ({} commit(s) in range checked — all content encrypted, valid seals & Merkle roots; control plane verified)",
        shas.len()
    );
    Ok(shas.len())
}
