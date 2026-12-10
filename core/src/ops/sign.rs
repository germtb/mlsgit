use std::path::Path;

use base64::{engine::general_purpose::STANDARD as B64, Engine};

use crate::config::{LocalIdentity, RepoConfig, PROTOCOL_VERSION};
use crate::crypto::{
    compute_leaf, compute_merkle_root, parse_git_commit, seal_payload, CommitSeal, LeafKind,
};
use crate::filter;
use crate::git;
use crate::mls::{self, SqliteProvider};
use crate::paths::MlsGitPaths;

/// Sign a Git commit payload (invoked via `gpg.program`), blocking any plaintext content blobs.
pub fn sign_commit(root: &Path, commit_payload: &[u8]) -> anyhow::Result<String> {
    let paths = MlsGitPaths::new(root);
    let config = RepoConfig::read(&paths.config_toml())?;
    let group_id = config.group_id_bytes()?;
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.group_id != config.group_id {
        anyhow::bail!("local identity group_id does not match .mlsgit/config.toml");
    }

    let parsed = parse_git_commit(commit_payload)?;
    let ctx = filter::load_context(&paths)?;

    // Inspect every entry in the commit's tree: reject symlinks/submodules/plaintext and build SHA-256 MerkleDAG.
    let tree_entries = git::ls_tree_entries(root, &parsed.tree)?;
    let mut leaves = Vec::new();
    let mut content_count = 0usize;

    for (mode, path) in &tree_entries {
        if !git::is_regular_file_mode(mode) {
            anyhow::bail!(
                "refusing to commit non-regular git entry '{}' (mode {}); symlinks and submodules are not permitted",
                path,
                mode
            );
        }
        if is_forbidden_private_path(path) {
            anyhow::bail!("refusing to commit private mlsgit file '{}'", path);
        }
        if git::is_content_file(path) {
            let blob = git::show_rev_blob(root, &parsed.tree, path)?;
            // Plaintext guardrail: every content file MUST be authentic mlsgit ciphertext.
            filter::validate_ciphertext(&ctx, path, &blob).map_err(|e| {
                let err_str = e.to_string();
                if err_str.contains("ciphertext path mismatch") {
                    anyhow::anyhow!(
                        "mlsgit blocked commit: renamed file '{}' is still encrypted under its old path ({})\n\
                         To re-encrypt under the new path, run:\n\
                           git rm --cached -- '{}' && git add -- '{}'",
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
            leaves.push(compute_leaf(LeafKind::File, path, &blob));
            content_count += 1;
        } else if git::is_merkle_meta_file(path) {
            let blob = git::show_rev_blob(root, &parsed.tree, path)?;
            leaves.push(compute_leaf(LeafKind::Meta, path, &blob));
        }
    }

    let root_hash = compute_merkle_root(leaves);
    if root_hash.is_empty() {
        anyhow::bail!("empty tree: nothing to seal");
    }

    let storage_key = crate::keychain::resolve_storage_key(&paths, &identity)?;
    let provider = SqliteProvider::open(&paths.mls_sqlite(), &storage_key)?;
    let keys = mls::load_signing_keys(&provider, &identity.public_key_bytes()?)?;

    let payload = seal_payload(
        &group_id,
        ctx.epoch,
        &identity.member_id,
        &parsed.parents,
        &root_hash,
        &parsed.unsigned_payload,
    );
    let sig = mls::sign_bytes(&keys, &payload)?;

    let seal = CommitSeal {
        v: PROTOCOL_VERSION,
        group_id: config.group_id,
        epoch: ctx.epoch,
        author_id: identity.member_id,
        parents: parsed.parents,
        file_count: content_count,
        root_hash,
        sig: B64.encode(&sig),
    };
    seal.to_pgp_armor()
}

pub(crate) fn is_forbidden_private_path(path: &str) -> bool {
    path.ends_with("mls.sqlite")
        || path.ends_with("identity.toml")
        || path == ".mlsgit/group/state.b64"
}
