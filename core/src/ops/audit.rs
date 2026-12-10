use std::path::Path;

use crate::config::{RepoConfig, PROTOCOL_VERSION};
use crate::crypto::{compute_leaf, compute_merkle_root, parse_git_commit, CommitSeal, LeafKind};
use crate::delta;
use crate::git;

/// Stateless audit of commits (no private keys or `.git/mlsgit/` required — safe for CI / Git servers).
///
/// Checks every commit in `rev_or_range` (e.g. `HEAD`, `origin/main..HEAD`, or `--all`) for:
///   - strict commit headers & embedded `CommitSeal` (`gpgsig`)
///   - regular file modes only (no symlinks / submodules)
///   - zero private files (`mls.sqlite`, `identity.toml`, `state.b64`)
///   - structurally valid mlsgit ciphertext on every content file (zero plaintext)
///   - exact SHA-256 `MerkleDAG` match with `CommitSeal`
pub fn audit(root: &Path, rev_or_range: &str) -> anyhow::Result<usize> {
    let shas = if rev_or_range.contains("..") {
        git::git_run(root, &["rev-list", rev_or_range])?
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect::<Vec<_>>()
    } else {
        vec![git::git_run(root, &["rev-parse", "--verify", rev_or_range])?
            .trim()
            .to_string()]
    };

    for sha in &shas {
        audit_commit(root, sha)?;
    }
    println!("Audit OK ({} commit(s) checked — zero plaintext, valid seals & Merkle roots)", shas.len());
    Ok(shas.len())
}

fn audit_commit(root: &Path, sha: &str) -> anyhow::Result<()> {
    let raw_commit = git::cat_file_commit(root, sha)?;
    let parsed = parse_git_commit(&raw_commit)?;
    let armor = parsed
        .gpgsig
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("audit failed on {}: missing mlsgit signature (gpgsig)", sha))?;
    let seal = CommitSeal::from_pgp_armor(armor)?;

    if seal.v != PROTOCOL_VERSION {
        anyhow::bail!("audit failed on {}: unsupported seal version {}", sha, seal.v);
    }

    // Read .mlsgit/config.toml directly from the commit tree (works in bare repos / CI).
    let cfg_bytes = git::show_rev_blob(root, &parsed.tree, ".mlsgit/config.toml")
        .map_err(|_| anyhow::anyhow!("audit failed on {}: missing .mlsgit/config.toml", sha))?;
    let config: RepoConfig = toml::from_str(std::str::from_utf8(&cfg_bytes)?)?;

    if seal.group_id != config.group_id {
        anyhow::bail!(
            "audit failed on {}: seal group_id mismatch ({} != {})",
            sha,
            seal.group_id,
            config.group_id
        );
    }
    if seal.parents != parsed.parents {
        anyhow::bail!("audit failed on {}: seal parents mismatch", sha);
    }

    let entries = git::ls_tree_entries(root, &parsed.tree)?;
    let mut leaves = Vec::new();
    let mut content_count = 0usize;

    for (mode, path) in &entries {
        if !git::is_regular_file_mode(mode) {
            anyhow::bail!(
                "audit failed on {}: forbidden non-regular entry '{}' (mode {})",
                sha,
                path,
                mode
            );
        }
        if super::sign::is_forbidden_private_path(path) {
            anyhow::bail!("audit failed on {}: forbidden private file '{}'", sha, path);
        }
        if git::is_content_file(path) {
            let blob = git::show_rev_blob(root, &parsed.tree, path)?;
            delta::validate_ciphertext_structure(&blob, path).map_err(|e| {
                anyhow::anyhow!(
                    "audit failed on {}: unencrypted or invalid content file '{}': {}",
                    sha,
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
            "audit failed on {}: Merkle root mismatch (computed={}, seal={})",
            sha,
            computed_root,
            seal.root_hash
        );
    }
    if content_count != seal.file_count {
        anyhow::bail!(
            "audit failed on {}: file_count mismatch (computed={}, seal={})",
            sha,
            content_count,
            seal.file_count
        );
    }
    Ok(())
}
