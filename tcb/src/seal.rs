use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::aead::{hash_len_prefixed, hex_encode};

/// Verify an Ed25519 signature against a raw 32-byte public key.
pub fn verify_ed25519(public_key: &[u8], payload: &[u8], signature: &[u8]) -> anyhow::Result<bool> {
    let pk_arr: [u8; 32] = public_key
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected 32-byte Ed25519 public key"))?;
    let vk = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| anyhow::anyhow!("invalid Ed25519 public key: {}", e))?;
    let sig = Signature::from_slice(signature)
        .map_err(|e| anyhow::anyhow!("invalid Ed25519 signature: {}", e))?;
    Ok(vk.verify(payload, &sig).is_ok())
}

// --- Domain-separated SHA-256 MerkleDAG ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LeafKind {
    File,
    Meta,
}

impl LeafKind {
    fn tag(self) -> u8 {
        match self {
            LeafKind::File => 0x01,
            LeafKind::Meta => 0x02,
        }
    }
}

pub struct MerkleLeaf {
    pub kind: LeafKind,
    pub path: String,
    pub hash: [u8; 32],
}

/// Compute domain-separated leaf hash: SHA256(0x00 || kind_byte || lp(path) || SHA256(blob)).
pub fn compute_leaf(kind: LeafKind, path: &str, blob: &[u8]) -> MerkleLeaf {
    let content_hash = Sha256::digest(blob);
    let mut h = Sha256::new();
    h.update([0x00, kind.tag()]);
    hash_len_prefixed(&mut h, path.as_bytes());
    h.update(content_hash);
    MerkleLeaf {
        kind,
        path: path.to_string(),
        hash: h.finalize().into(),
    }
}

/// Compute domain-separated Merkle root hex string from leaves (sorted by (kind, path)).
pub fn compute_merkle_root(mut leaves: Vec<MerkleLeaf>) -> String {
    if leaves.is_empty() {
        return String::new();
    }
    leaves.sort_by(|a, b| (a.kind, &a.path).cmp(&(b.kind, &b.path)));
    let mut level: Vec<[u8; 32]> = leaves.into_iter().map(|l| l.hash).collect();

    while level.len() > 1 {
        if level.len() % 2 != 0 {
            level.push(*level.last().unwrap());
        }
        level = level
            .chunks_exact(2)
            .map(|pair| {
                let mut h = Sha256::new();
                h.update([0x01]);
                h.update(pair[0]);
                h.update(pair[1]);
                h.finalize().into()
            })
            .collect();
    }
    hex_encode(&level[0])
}

/// Signed Merkle seal embedded inside a Git commit's `gpgsig` header.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitSeal {
    pub v: u32,
    pub group_id: String,
    pub epoch: u64,
    pub author_id: String,
    pub parents: Vec<String>,
    pub file_count: usize,
    pub root_hash: String,
    pub sig: String,
}

impl CommitSeal {
    pub fn signature_bytes(&self) -> anyhow::Result<Vec<u8>> {
        Ok(B64.decode(&self.sig)?)
    }

    pub fn to_pgp_armor(&self) -> anyhow::Result<String> {
        let b64 = B64.encode(serde_json::to_vec(self)?);
        let wrapped = b64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        Ok(format!(
            "-----BEGIN PGP SIGNATURE-----\n\n{}\n-----END PGP SIGNATURE-----\n",
            wrapped
        ))
    }

    /// Strict PGP armor parser (rejects pre-header/post-footer junk).
    pub fn from_pgp_armor(armor: &str) -> anyhow::Result<Self> {
        let mut b64 = String::new();
        let mut state = 0u8;
        for line in armor.lines() {
            let trimmed = line.trim();
            match state {
                0 if trimmed == "-----BEGIN PGP SIGNATURE-----" => state = 1,
                0 if !trimmed.is_empty() => anyhow::bail!("unexpected data before signature header"),
                1 if trimmed == "-----END PGP SIGNATURE-----" => state = 2,
                1 if !trimmed.is_empty() && !trimmed.contains(':') => b64.push_str(trimmed),
                2 if !trimmed.is_empty() => anyhow::bail!("unexpected data after signature footer"),
                _ => {}
            }
        }
        if state != 2 || b64.is_empty() {
            anyhow::bail!("empty or malformed mlsgit commit signature block");
        }
        Ok(serde_json::from_slice(&B64.decode(&b64)?)?)
    }
}

pub fn is_valid_git_oid_bytes(oid: &[u8]) -> bool {
    (oid.len() == 40 || oid.len() == 64)
        && oid
            .iter()
            .all(|&b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub struct ParsedCommit {
    pub tree: String,
    pub parents: Vec<String>,
    pub gpgsig: Option<String>,
    pub unsigned_payload: Vec<u8>,
}

/// Strictly parse a raw Git commit object (rejects duplicate `tree`/`gpgsig` or malformed OIDs).
pub fn parse_git_commit(raw: &[u8]) -> anyhow::Result<ParsedCommit> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| anyhow::anyhow!("git commit object is not valid UTF-8"))?;
    let (headers_str, body_with_sep) = match text.find("\n\n") {
        Some(idx) => (&text[..idx], &text[idx..]),
        None => (text, ""),
    };

    let mut tree: Option<String> = None;
    let mut parents = Vec::new();
    let mut gpgsig_lines: Option<Vec<String>> = None;
    let mut in_gpgsig = false;
    let mut unsigned_headers = Vec::new();

    for line in headers_str.split('\n') {
        if in_gpgsig {
            if let Some(rest) = line.strip_prefix(' ') {
                gpgsig_lines.as_mut().unwrap().push(rest.to_string());
                continue;
            }
            in_gpgsig = false;
        }
        if let Some(rest) = line.strip_prefix("gpgsig ") {
            if gpgsig_lines.is_some() {
                anyhow::bail!("commit contains duplicate `gpgsig` headers");
            }
            in_gpgsig = true;
            gpgsig_lines = Some(vec![rest.to_string()]);
            continue;
        }
        if let Some(oid) = line.strip_prefix("tree ") {
            if tree.is_some() {
                anyhow::bail!("commit contains duplicate `tree` headers");
            }
            let oid = oid.trim();
            if !is_valid_git_oid_bytes(oid.as_bytes()) {
                anyhow::bail!("commit has invalid `tree` OID");
            }
            tree = Some(oid.to_string());
        } else if let Some(oid) = line.strip_prefix("parent ") {
            let oid = oid.trim();
            if !is_valid_git_oid_bytes(oid.as_bytes()) {
                anyhow::bail!("commit has invalid `parent` OID");
            }
            parents.push(oid.to_string());
        }
        unsigned_headers.push(line);
    }

    let tree = tree.ok_or_else(|| anyhow::anyhow!("git commit missing `tree` header"))?;
    let mut unsigned_payload = unsigned_headers.join("\n");
    unsigned_payload.push_str(body_with_sep);

    Ok(ParsedCommit {
        tree,
        parents,
        gpgsig: gpgsig_lines.map(|l| l.join("\n")),
        unsigned_payload: unsigned_payload.into_bytes(),
    })
}

/// Canonical length-prefixed payload signed in CommitSeal.
pub fn seal_payload(
    group_id: &[u8],
    epoch: u64,
    author_id: &str,
    parents: &[String],
    root_hash: &str,
    unsigned_commit_payload: &[u8],
) -> [u8; 32] {
    let commit_hash = Sha256::digest(unsigned_commit_payload);
    let mut h = Sha256::new();
    h.update(b"mlsgit-seal-v1");
    hash_len_prefixed(&mut h, group_id);
    h.update(epoch.to_be_bytes());
    hash_len_prefixed(&mut h, author_id.as_bytes());
    h.update((parents.len() as u64).to_be_bytes());
    for p in parents {
        hash_len_prefixed(&mut h, p.as_bytes());
    }
    hash_len_prefixed(&mut h, root_hash.as_bytes());
    h.update(commit_hash);
    h.finalize().into()
}
