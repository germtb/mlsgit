use crate::crypto::merkle::{compute_file_hash, compute_merkle_root, compute_sign_payload, MerkleManifest};
use crate::crypto::signing;
use crate::git;
use crate::mls::group::MlsGroup;
use crate::paths::MlsGitPaths;
use crate::storage;

/// Compute Merkle root over all encrypted files and sign it.
pub fn seal(root: &std::path::Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);

    // Load identity
    let identity = storage::identity::read_identity(&paths.identity_toml())?;

    // Load signing key
    let signing_key_bytes = std::fs::read(paths.signing_key_bin())?;
    let signing_key = signing::signing_key_from_seed(&signing_key_bytes)?;

    // Load MLS group for epoch
    let mls_state_b64 = storage::state::read_mls_state(&paths.mls_state())?;
    let signing_key_b64 = crate::crypto::encoding::b64_encode(&signing_key_bytes, false);
    let group = MlsGroup::from_state(mls_state_b64, signing_key_b64);
    let info = group.group_info()?;

    // Derive group_id (same as init: SHA256(root)[:17])
    let group_id = derive_group_id(root);

    // Get parent commit hash
    let parent_commit = git::git_run(root, &["rev-parse", "HEAD"])
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    // Collect file hashes from git index
    let file_hashes = collect_file_hashes(root)?;
    let file_count = file_hashes.len();

    // Compute Merkle root
    let root_hash = compute_merkle_root(file_hashes);
    if root_hash.is_empty() {
        println!("No tracked files to seal.");
        return Ok(());
    }

    // Sign the full payload (group_id + member_id + parent_commit + merkle_root)
    let payload = compute_sign_payload(&group_id, &identity.member_id, &parent_commit, &root_hash);
    let signature = signing::sign(&signing_key, &payload);

    // Write manifest
    let manifest = MerkleManifest::new(
        root_hash.clone(),
        &signature,
        identity.member_id,
        info.epoch,
        file_count,
        Some(group_id),
        Some(parent_commit),
    );
    storage::merkle_io::write_merkle(&paths.merkle_toml(), &manifest)?;

    println!("Sealed {} files", file_count);
    println!("  Merkle root: {}", root_hash);
    println!("  Epoch:       {}", info.epoch);

    Ok(())
}

/// Derive group ID from repo root path: SHA256(root_path)[:17].
fn derive_group_id(root: &std::path::Path) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(root.to_string_lossy().as_bytes());
    let hex: String = hash.iter().map(|b| format!("{:02x}", b)).collect();
    format!("mlsgit-{}", &hex[..17])
}

/// Collect file hashes from the git index for Merkle tree computation.
fn collect_file_hashes(
    root: &std::path::Path,
) -> anyhow::Result<Vec<crate::crypto::merkle::FileHash>> {
    let files = git::git_ls_files(root)?;
    let mut hashes = Vec::new();
    for file in &files {
        let blob = git::git_show_blob(root, file)?;
        hashes.push(compute_file_hash(file, &blob));
    }
    Ok(hashes)
}
