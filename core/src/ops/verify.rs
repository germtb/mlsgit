use std::path::Path;

use crate::config::{LocalIdentity, RepoConfig, PROTOCOL_VERSION};
use crate::crypto::{
    compute_leaf, compute_merkle_root, parse_git_commit, seal_payload, verify_ed25519, CommitSeal,
    LeafKind,
};
use crate::filter;
use crate::git;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

/// Verify HEAD's embedded `gpgsig` CommitSeal fail-closed against the authenticated OpenMLS roster.
pub fn verify(root: &Path) -> anyhow::Result<()> {
    verify_revision(root, "HEAD", true)
}

/// Verify a specific commit's `gpgsig` seal, SHA-256 MerkleDAG, ciphertext blobs, parents, and signer.
pub fn verify_revision(root: &Path, rev: &str, verbose: bool) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let local_group_id = config.group_id_bytes()?;
    let mut identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!("local identity group_id does not match .mlsgit/config.toml");
    }

    // Ensure MLS state is synced before checking roster & ciphertext.
    let ctx = filter::load_context(&paths)?;

    let raw_commit = git::cat_file_commit(root, rev)?;
    let parsed = parse_git_commit(&raw_commit)?;
    let armor = parsed
        .gpgsig
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("commit {} is missing mlsgit signature (gpgsig)", rev))?;
    let seal = CommitSeal::from_pgp_armor(armor)?;

    if seal.v != PROTOCOL_VERSION {
        anyhow::bail!("unsupported mlsgit seal version: {}", seal.v);
    }
    if let Some(evicted_ep) = ctx.evicted_at {
        if seal.epoch >= evicted_ep {
            return Err(mls::EvictedError(evicted_ep).into());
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
    // Enforce monotonic epoch progression on HEAD to detect server rollback attacks.
    if rev == "HEAD" && seal.epoch < identity.max_verified_epoch {
        anyhow::bail!(
            "epoch rollback detected: HEAD is signed at epoch {}, but local state already verified epoch {}",
            seal.epoch,
            identity.max_verified_epoch
        );
    }
    if seal.group_id != config.group_id {
        anyhow::bail!(
            "seal group_id mismatch: commit={}, local={}",
            seal.group_id,
            config.group_id
        );
    }
    if seal.parents != parsed.parents {
        anyhow::bail!(
            "seal parents mismatch: seal={:?}, commit={:?}",
            seal.parents,
            parsed.parents
        );
    }

    // Look up signer strictly in the authenticated OpenMLS roster (zero fallbacks).
    let storage_key = crate::keychain::resolve_storage_key(&paths, &identity)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let group = mls::load_group(&provider, &local_group_id)?;
    let roster = mls::roster(&group)?;
    let signer = roster
        .iter()
        .find(|m| m.member_id == seal.author_id)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "commit {} author '{}' is not an active member in the MLS roster",
                rev,
                seal.author_id
            )
        })?;

    // Recompute domain-separated SHA-256 MerkleDAG and verify every content blob is valid ciphertext.
    let tree_entries = git::ls_tree_entries(root, &parsed.tree)?;
    let mut leaves = Vec::new();
    let mut content_count = 0usize;
    for (mode, path) in &tree_entries {
        if !git::is_regular_file_mode(mode) {
            anyhow::bail!(
                "commit {} contains forbidden non-regular git entry '{}' (mode {})",
                rev,
                path,
                mode
            );
        }
        if super::sign::is_forbidden_private_path(path) {
            anyhow::bail!("commit {} contains forbidden private file '{}'", rev, path);
        }
        if git::is_content_file(path) {
            let blob = git::show_rev_blob(root, &parsed.tree, path)?;
            filter::validate_ciphertext(&ctx, path, &blob).map_err(|e| {
                anyhow::anyhow!(
                    "commit {} contains unencrypted/invalid content file '{}': {}",
                    rev,
                    path,
                    e
                )
            })?;
            leaves.push(compute_leaf(LeafKind::File, path, &blob));
            content_count += 1;
        } else if git::is_merkle_meta_file(path) {
            let blob = git::show_rev_blob(root, &parsed.tree, path)?;
            leaves.push(compute_leaf(LeafKind::Meta, path, &blob));
        }
    }

    let computed_root = compute_merkle_root(leaves);
    if computed_root != seal.root_hash {
        anyhow::bail!(
            "Merkle root MISMATCH on {}: computed={}, seal={}",
            rev,
            computed_root,
            seal.root_hash
        );
    }
    if content_count != seal.file_count {
        anyhow::bail!(
            "Merkle file_count mismatch on {}: computed={}, seal={}",
            rev,
            content_count,
            seal.file_count
        );
    }

    let payload = seal_payload(
        &local_group_id,
        seal.epoch,
        &seal.author_id,
        &seal.parents,
        &seal.root_hash,
        &parsed.unsigned_payload,
    );
    let sig_bytes = seal.signature_bytes()?;
    if !verify_ed25519(&signer.signature_key, &payload, &sig_bytes)? {
        anyhow::bail!("Ed25519 signature verification FAILED on {}", rev);
    }

    // Persist monotonic high-water mark when verifying HEAD.
    if rev == "HEAD" && seal.epoch > identity.max_verified_epoch {
        identity.max_verified_epoch = seal.epoch;
        let _ = identity.write(&paths.identity_toml());
    }

    if verbose {
        println!("Verification OK ({})", rev);
        println!("  Author:      {} ({})", signer.name, signer.member_id);
        println!("  Epoch:       {}", seal.epoch);
        println!("  Files:       {}", seal.file_count);
        println!("  Merkle root: {}", seal.root_hash);
    }
    Ok(())
}
