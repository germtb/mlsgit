//! Merkle tree implementation for integrity verification.
//!
//! We use a separate SHA-256 Merkle tree rather than relying on git's built-in
//! SHA-1 tree hashes. This is a deliberate design choice per the sgit paper's
//! recommendation:
//!
//! 1. **SHA-256 vs SHA-1**: Git historically uses SHA-1 which has known collision
//!    attacks. Our Merkle tree uses SHA-256 for stronger cryptographic guarantees.
//! 2. **Ciphertext binding**: Our leaf hashes bind file paths to their encrypted
//!    content (`SHA256(path || SHA256(ciphertext))`), ensuring an attacker cannot
//!    swap ciphertext blobs between files without detection.
//! 3. **Independence from git internals**: Git tree hashes include metadata
//!    (modes, object types) that are irrelevant to our integrity model. A custom
//!    tree gives us a clean, auditable integrity chain over exactly the data we
//!    care about.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::encoding::b64_encode;

/// A file hash entry for Merkle tree computation.
pub struct FileHash {
    pub path: String,
    pub hash: [u8; 32],
}

/// Compute a leaf hash for the Merkle tree.
/// Hash = SHA256(file_path_bytes || SHA256(ciphertext))
pub fn compute_file_hash(file_path: &str, ciphertext: &[u8]) -> FileHash {
    let content_hash = Sha256::digest(ciphertext);
    let mut hasher = Sha256::new();
    hasher.update(file_path.as_bytes());
    hasher.update(content_hash);
    FileHash {
        path: file_path.to_string(),
        hash: hasher.finalize().into(),
    }
}

/// Compute the Merkle root from a list of file hashes.
/// Returns hex-encoded root hash, or empty string for empty input.
pub fn compute_merkle_root(mut file_hashes: Vec<FileHash>) -> String {
    if file_hashes.is_empty() {
        return String::new();
    }

    // Sort by path (lexicographic, ascending)
    file_hashes.sort_by(|a, b| a.path.cmp(&b.path));

    let mut level: Vec<[u8; 32]> = file_hashes.into_iter().map(|fh| fh.hash).collect();

    while level.len() > 1 {
        // Odd nodes: duplicate last
        if level.len() % 2 != 0 {
            let last = *level.last().unwrap();
            level.push(last);
        }
        let mut next_level = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks(2) {
            let mut hasher = Sha256::new();
            hasher.update(pair[0]);
            hasher.update(pair[1]);
            next_level.push(hasher.finalize().into());
        }
        level = next_level;
    }

    hex_encode(&level[0])
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

/// The Merkle manifest stored in merkle.toml.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleManifest {
    pub root_hash: String,
    pub signature: String, // standard base64
    pub author: String,
    pub epoch: u64,
    pub file_count: usize,
    /// Group ID for binding the seal to a specific group.
    #[serde(default)]
    pub group_id: Option<String>,
    /// Parent git commit hash for version chaining.
    #[serde(default)]
    pub parent_commit: Option<String>,
}

impl MerkleManifest {
    pub fn new(
        root_hash: String,
        signature: &[u8],
        author: String,
        epoch: u64,
        file_count: usize,
        group_id: Option<String>,
        parent_commit: Option<String>,
    ) -> Self {
        Self {
            root_hash,
            signature: b64_encode(signature, false),
            author,
            epoch,
            file_count,
            group_id,
            parent_commit,
        }
    }
}

/// Compute the canonical payload to sign for seal/verify.
/// Returns SHA256(group_id || member_id || parent_commit || merkle_root).
pub fn compute_sign_payload(
    group_id: &str,
    member_id: &str,
    parent_commit: &str,
    merkle_root: &str,
) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(group_id.as_bytes());
    hasher.update(member_id.as_bytes());
    hasher.update(parent_commit.as_bytes());
    hasher.update(merkle_root.as_bytes());
    hasher.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_file_hash() {
        let fh = compute_file_hash("src/main.rs", b"encrypted content");
        assert_eq!(fh.path, "src/main.rs");
        assert_eq!(fh.hash.len(), 32);
    }

    #[test]
    fn test_merkle_root_empty() {
        assert_eq!(compute_merkle_root(vec![]), "");
    }

    #[test]
    fn test_merkle_root_single() {
        let fh = compute_file_hash("a.txt", b"data");
        let root = compute_merkle_root(vec![fh]);
        assert_eq!(root.len(), 64); // hex-encoded SHA256
    }

    #[test]
    fn test_merkle_root_deterministic() {
        let fh1 = compute_file_hash("b.txt", b"data1");
        let fh2 = compute_file_hash("a.txt", b"data2");
        let root1 = compute_merkle_root(vec![fh1, fh2]);

        let fh1 = compute_file_hash("a.txt", b"data2");
        let fh2 = compute_file_hash("b.txt", b"data1");
        let root2 = compute_merkle_root(vec![fh1, fh2]);

        // Order shouldn't matter (sorted by path)
        assert_eq!(root1, root2);
    }

    #[test]
    fn test_merkle_root_odd_count() {
        let hashes = vec![
            compute_file_hash("a.txt", b"1"),
            compute_file_hash("b.txt", b"2"),
            compute_file_hash("c.txt", b"3"),
        ];
        let root = compute_merkle_root(hashes);
        assert_eq!(root.len(), 64);
    }

    #[test]
    fn test_compute_sign_payload_deterministic() {
        let p1 = compute_sign_payload("group1", "alice", "abc123", "deadbeef");
        let p2 = compute_sign_payload("group1", "alice", "abc123", "deadbeef");
        assert_eq!(p1, p2);
        assert_eq!(p1.len(), 32); // SHA-256 output
    }

    #[test]
    fn test_compute_sign_payload_differs_on_any_field() {
        let base = compute_sign_payload("group1", "alice", "abc123", "deadbeef");
        let diff_group = compute_sign_payload("group2", "alice", "abc123", "deadbeef");
        let diff_member = compute_sign_payload("group1", "bob", "abc123", "deadbeef");
        let diff_commit = compute_sign_payload("group1", "alice", "def456", "deadbeef");
        let diff_root = compute_sign_payload("group1", "alice", "abc123", "cafebabe");
        assert_ne!(base, diff_group);
        assert_ne!(base, diff_member);
        assert_ne!(base, diff_commit);
        assert_ne!(base, diff_root);
    }
}
