use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::aead::{hash_len_prefixed, hex_encode, write_len_prefixed};

/// Strictly verify an Ed25519 signature against a raw 32-byte public key (rejects malleable signatures).
pub fn verify_ed25519(public_key: &[u8], payload: &[u8], signature: &[u8]) -> anyhow::Result<bool> {
    let pk_arr: [u8; 32] = public_key
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected 32-byte Ed25519 public key"))?;
    let vk = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| anyhow::anyhow!("invalid Ed25519 public key: {}", e))?;
    let sig = Signature::from_slice(signature)
        .map_err(|e| anyhow::anyhow!("invalid Ed25519 signature: {}", e))?;
    Ok(vk.verify_strict(payload, &sig).is_ok())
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

/// Canonical domain-separated Merkle leaf preimage: `0x00 || kind_tag || lp(path) || content_hash`.
pub fn merkle_leaf_preimage(kind: LeafKind, path: &[u8], content_hash: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 4 + path.len() + 32);
    out.push(0x00);
    out.push(kind.tag());
    write_len_prefixed(&mut out, path);
    let mut i = 0;
    while i < 32 {
        out.push(content_hash[i]);
        i += 1;
    }
    out
}

/// Canonical domain-separated Merkle internal node preimage: `0x01 || left || right`.
pub fn merkle_node_preimage(left: &[u8; 32], right: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(65);
    out.push(0x01);
    let mut i = 0;
    while i < 32 {
        out.push(left[i]);
        i += 1;
    }
    let mut j = 0;
    while j < 32 {
        out.push(right[j]);
        j += 1;
    }
    out
}

/// Compute domain-separated leaf hash: SHA256(merkle_leaf_preimage(kind, mode:path, SHA256(blob))).
pub fn compute_leaf_with_mode(kind: LeafKind, mode: &str, path: &str, blob: &[u8]) -> MerkleLeaf {
    let key = format!("{}:{}", mode, path);
    let content_hash: [u8; 32] = Sha256::digest(blob).into();
    let preimage = merkle_leaf_preimage(kind, key.as_bytes(), &content_hash);
    MerkleLeaf {
        kind,
        path: key,
        hash: Sha256::digest(&preimage).into(),
    }
}

/// Compute domain-separated leaf hash (default mode-free helper for unit tests).
pub fn compute_leaf(kind: LeafKind, path: &str, blob: &[u8]) -> MerkleLeaf {
    let content_hash: [u8; 32] = Sha256::digest(blob).into();
    let preimage = merkle_leaf_preimage(kind, path.as_bytes(), &content_hash);
    MerkleLeaf {
        kind,
        path: path.to_string(),
        hash: Sha256::digest(&preimage).into(),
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
            .map(|pair| Sha256::digest(merkle_node_preimage(&pair[0], &pair[1])).into())
            .collect();
    }
    hex_encode(&level[0])
}

/// Signed Merkle seal embedded inside a Git commit's `gpgsig` header.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

    /// Strict PGP armor parser (rejects pre-header junk, arbitrary Key: Value headers, and post-footer junk).
    pub fn from_pgp_armor(armor: &str) -> anyhow::Result<Self> {
        let mut b64 = String::new();
        let mut state = 0u8;
        for line in armor.lines() {
            let trimmed = line.trim();
            match state {
                0 if trimmed == "-----BEGIN PGP SIGNATURE-----" => state = 1,
                0 if !trimmed.is_empty() => anyhow::bail!("unexpected data before signature header"),
                1 if trimmed == "-----END PGP SIGNATURE-----" => state = 2,
                1 if trimmed.contains(':') => anyhow::bail!("unexpected armor header inside mlsgit signature"),
                1 if !trimmed.is_empty() => b64.push_str(trimmed),
                2 if !trimmed.is_empty() => anyhow::bail!("unexpected data after signature footer"),
                _ => {}
            }
        }
        if state != 2 || b64.is_empty() {
            anyhow::bail!("empty or malformed mlsgit commit signature block");
        }
        let seal: Self = serde_json::from_slice(&B64.decode(&b64)?)?;
        // Strict canonical armor & JSON check: blocks hostile-host whitespace/line-wrap/JSON
        // malleability inside `gpgsig` (which would otherwise mint M' != M with a valid CommitSeal!).
        let canonical = seal.to_pgp_armor()?;
        let canonical_no_nl = canonical.strip_suffix('\n').unwrap_or(&canonical);
        if armor != canonical && armor != canonical_no_nl {
            anyhow::bail!("non-canonical mlsgit commit signature armor (possible commit malleability)");
        }
        Ok(seal)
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

/// Find the exact index of the first `\n\n` separating Git commit headers from the commit body
/// (returns `raw.len()` if absent). Overflow-free, panic-free, and Lean-verified against body spoofing.
pub fn find_commit_body_split(raw: &[u8]) -> usize {
    let n = raw.len();
    let limit = if n > 0 { n - 1 } else { 0 };
    let mut i: usize = 0;
    let mut found: usize = n;
    let mut seen = false;
    while i < limit {
        if !seen && raw[i] == b'\n' && raw[i + 1] == b'\n' {
            found = i;
            seen = true;
        }
        i += 1;
    }
    found
}

/// Strictly parse a raw Git commit object (rejects duplicate `tree`/`gpgsig`, `gpgsig-sha256`,
/// non-canonical whitespace on OIDs, or malformed OIDs).
pub fn parse_git_commit(raw: &[u8]) -> anyhow::Result<ParsedCommit> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| anyhow::anyhow!("git commit object is not valid UTF-8"))?;
    let split_idx = find_commit_body_split(raw);
    let (headers_str, body_with_sep) = (&text[..split_idx], &text[split_idx..]);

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
        if line.starts_with("gpgsig-sha256 ") {
            anyhow::bail!("commit contains unsupported `gpgsig-sha256` header");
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
            if !is_valid_git_oid_bytes(oid.as_bytes()) {
                anyhow::bail!("commit has invalid `tree` OID");
            }
            tree = Some(oid.to_string());
        } else if let Some(oid) = line.strip_prefix("parent ") {
            if !is_valid_git_oid_bytes(oid.as_bytes()) {
                anyhow::bail!("commit has invalid `parent` OID");
            }
            parents.push(oid.to_string());
        }
        unsigned_headers.push(line);
    }

    let tree = tree.ok_or_else(|| anyhow::anyhow!("git commit missing `tree` header"))?;
    if gpgsig_lines
        .as_ref()
        .is_some_and(|l| l.last().is_some_and(String::is_empty))
    {
        anyhow::bail!("commit `gpgsig` header has trailing blank continuation line (non-canonical)");
    }
    let mut unsigned_payload = unsigned_headers.join("\n");
    unsigned_payload.push_str(body_with_sep);

    Ok(ParsedCommit {
        tree,
        parents,
        gpgsig: gpgsig_lines.map(|l| l.join("\n")),
        unsigned_payload: unsigned_payload.into_bytes(),
    })
}

/// Canonical length-prefixed payload signed in CommitSeal v2 (binds v, group_id, epoch, author_id, parents, file_count, root_hash, unsigned_commit).
pub fn seal_payload_v2(
    version: u32,
    group_id: &[u8],
    epoch: u64,
    author_id: &str,
    parents: &[String],
    file_count: usize,
    root_hash: &str,
    unsigned_commit_payload: &[u8],
) -> [u8; 32] {
    let commit_hash = Sha256::digest(unsigned_commit_payload);
    let mut h = Sha256::new();
    h.update(b"mlsgit-seal-v2");
    h.update(version.to_be_bytes());
    hash_len_prefixed(&mut h, group_id);
    h.update(epoch.to_be_bytes());
    hash_len_prefixed(&mut h, author_id.as_bytes());
    h.update((parents.len() as u64).to_be_bytes());
    for p in parents {
        hash_len_prefixed(&mut h, p.as_bytes());
    }
    h.update((file_count as u64).to_be_bytes());
    hash_len_prefixed(&mut h, root_hash.as_bytes());
    h.update(commit_hash);
    h.finalize().into()
}
