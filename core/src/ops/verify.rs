use crate::crypto::encoding::b64_decode;
use crate::crypto::merkle::{compute_file_hash, compute_merkle_root, compute_sign_payload};
use crate::crypto::signing;
use crate::git;
use crate::paths::MlsGitPaths;
use crate::storage;

/// Verify the Merkle root and signature from merkle.toml.
pub fn verify(root: &std::path::Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);

    // Read manifest
    let manifest = storage::merkle_io::read_merkle(&paths.merkle_toml())?;

    // Recompute Merkle root from current git index
    let files = git::git_ls_files(root)?;
    let mut file_hashes = Vec::new();
    for file in &files {
        let blob = git::git_show_blob(root, file)?;
        file_hashes.push(compute_file_hash(file, &blob));
    }
    let computed_root = compute_merkle_root(file_hashes);

    // Compare roots
    if computed_root != manifest.root_hash {
        anyhow::bail!(
            "Merkle root MISMATCH: computed={}, manifest={}",
            computed_root,
            manifest.root_hash,
        );
    }

    // Look up the author's public key from their member TOML
    let author_member_path = paths.member_toml(&manifest.author);
    let vk = if author_member_path.exists() {
        let member_info = storage::members::read_member(&author_member_path)?;
        if let Some(ref pk_b64) = member_info.public_key {
            let pk_bytes = b64_decode(pk_b64, false)?;
            signing::verifying_key_from_bytes(&pk_bytes)?
        } else {
            // Fallback: if no public key stored, try own key (legacy)
            let signing_key_bytes = std::fs::read(paths.signing_key_bin())?;
            let sk = signing::signing_key_from_seed(&signing_key_bytes)?;
            sk.verifying_key()
        }
    } else {
        // Author not found in members, fall back to own key
        let signing_key_bytes = std::fs::read(paths.signing_key_bin())?;
        let sk = signing::signing_key_from_seed(&signing_key_bytes)?;
        sk.verifying_key()
    };

    // Verify signature — try enhanced format first, fall back to legacy
    let sig_bytes = b64_decode(&manifest.signature, false)?;
    let verified = if let (Some(ref gid), Some(ref pc)) = (&manifest.group_id, &manifest.parent_commit) {
        // Enhanced format: verify SHA256(group_id || member_id || parent_commit || merkle_root)
        let payload = compute_sign_payload(gid, &manifest.author, pc, &manifest.root_hash);
        signing::verify(&vk, &payload, &sig_bytes)?
    } else {
        // Legacy format: verify bare root_hash
        signing::verify(&vk, manifest.root_hash.as_bytes(), &sig_bytes)?
    };

    if !verified {
        anyhow::bail!("Signature verification FAILED");
    }

    println!("Verification OK");
    println!("  Merkle root: {}", manifest.root_hash);
    println!("  Author:      {}", manifest.author);
    println!("  Epoch:       {}", manifest.epoch);
    println!("  File count:  {}", manifest.file_count);

    Ok(())
}
