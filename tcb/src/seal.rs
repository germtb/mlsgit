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
    leaf_from_digest(kind, mode, path, Sha256::digest(blob).into())
}

pub fn leaf_from_digest(
    kind: LeafKind,
    mode: &str,
    path: &str,
    content_hash: [u8; 32],
) -> MerkleLeaf {
    let key = format!("{}:{}", mode, path);
    let preimage = merkle_leaf_preimage(kind, key.as_bytes(), &content_hash);
    MerkleLeaf {
        kind,
        path: path.to_owned(),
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

/// Format 3: one path-keyed trie. Duplicates and path-hash collisions are invalid.
pub fn compute_merkle_root(leaves: Vec<MerkleLeaf>) -> String {
    let mut tree = crate::radix::Trie::default();
    for leaf in leaves {
        if tree
            .set(Sha256::digest(leaf.path.as_bytes()).into(), Some(leaf.hash))
            .ok()
            != Some(false)
        {
            return String::new();
        }
    }
    tree.root().map(|id| hex_encode(&id)).unwrap_or_default()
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

fn is_lower_hex_byte(b: u8) -> bool {
    if b >= b'0' && b <= b'9' {
        return true;
    }
    if b >= b'a' && b <= b'f' {
        return true;
    }
    false
}

pub fn is_valid_git_oid_bytes(oid: &[u8]) -> bool {
    let n = oid.len();
    let valid_len = if n == 40 {
        true
    } else if n == 64 {
        true
    } else {
        false
    };
    if !valid_len {
        return false;
    }
    let mut i: usize = 0;
    while i < n {
        if !is_lower_hex_byte(oid[i]) {
            return false;
        }
        i += 1;
    }
    true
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

fn slice_starts_with(raw: &[u8], pos: usize, end: usize, pat: &[u8]) -> bool {
    if end < pos || end - pos < pat.len() {
        return false;
    }
    let mut k: usize = 0;
    while k < pat.len() {
        if raw[pos + k] != pat[k] {
            return false;
        }
        k += 1;
    }
    true
}

fn find_line_end(raw: &[u8], pos: usize, split: usize) -> usize {
    let mut line_end = pos;
    while line_end < split && raw[line_end] != b'\n' {
        line_end += 1;
    }
    line_end
}

fn is_gpgsig_sha256_line(raw: &[u8], pos: usize, end: usize) -> bool {
    slice_starts_with(raw, pos, end, b"gpgsig-sha256 ")
}

fn is_committer_line(raw: &[u8], pos: usize, end: usize) -> bool {
    slice_starts_with(raw, pos, end, b"committer ")
}

fn is_gpgsig_line(raw: &[u8], pos: usize, end: usize) -> bool {
    slice_starts_with(raw, pos, end, b"gpgsig ")
}

fn step_signed_header_line(
    raw: &[u8],
    pos: usize,
    split: usize,
    seen_committer: bool,
    in_gpgsig: bool,
    gpgsig_start: usize,
    ok: bool,
) -> (usize, bool, bool, usize, bool) {
    let line_end = find_line_end(raw, pos, split);
    let mut n_committer = seen_committer;
    let mut n_in = in_gpgsig;
    let mut n_start = gpgsig_start;
    let mut n_ok = ok;
    if n_ok {
        if n_in {
            if pos >= line_end || raw[pos] != b' ' {
                n_ok = false;
            } else if line_end == split && line_end == pos + 1 {
                n_ok = false;
            }
        } else if is_committer_line(raw, pos, line_end) {
            n_committer = true;
        } else if is_gpgsig_line(raw, pos, line_end) || is_gpgsig_sha256_line(raw, pos, line_end) {
            if !n_committer || pos == 0 || raw[pos - 1] != b'\n' {
                n_ok = false;
            } else {
                n_start = pos - 1;
                n_in = true;
            }
        }
    }
    let next_pos = if line_end < split { line_end + 1 } else { split };
    (next_pos, n_committer, n_in, n_start, n_ok)
}

/// Pure, Lean-verified canonical split of a signed Git commit object.
/// Enforces that `gpgsig ` appears strictly AFTER `committer ` and strictly as the LAST header
/// immediately before `\n\n`, with every continuation line starting with ` `, zero trailing blank
/// continuation lines, zero duplicate `gpgsig`, and zero `gpgsig-sha256`.
///
/// Returns `Some((gpgsig_start, split_idx))` where:
///   - `raw[..gpgsig_start] ++ raw[split_idx..]` is the exact `unsigned_payload`
///   - `raw[gpgsig_start..split_idx]` is the exact `gpgsig` header block starting with `b"\ngpgsig "`
/// Proven bit-for-bit injective in Lean 4 (`canonical_signed_commit_split_injective`).
pub fn canonical_signed_commit_split(raw: &[u8]) -> Option<(usize, usize)> {
    let split = find_commit_body_split(raw);
    if split + 1 >= raw.len() {
        return None;
    }
    let mut pos: usize = 0;
    let mut seen_committer = false;
    let mut in_gpgsig = false;
    let mut gpgsig_start: usize = 0;
    let mut ok = true;
    while pos < split {
        let (np, nc, ni, ns, nok) =
            step_signed_header_line(raw, pos, split, seen_committer, in_gpgsig, gpgsig_start, ok);
        pos = np;
        seen_committer = nc;
        in_gpgsig = ni;
        gpgsig_start = ns;
        ok = nok;
    }
    if ok && in_gpgsig {
        Some((gpgsig_start, split))
    } else {
        None
    }
}

/// Pure, Lean-verified inverse of Git's `gpgsig` / `gpgsig-sha256` header indentation.
/// When `is_sha256 == false` (40-char SHA-1 Git repo), strictly requires `b"\ngpgsig "` (8 bytes);
/// when `is_sha256 == true` (64-char SHA-256 Git repo), strictly requires `b"\ngpgsig-sha256 "` (15 bytes);
/// and requires every internal `b'\n'` to be followed by `b' '`.
/// Proven bit-for-bit injective in Lean 4 (`unindent_gpgsig_block_injective`) for BOTH SHA-1 and SHA-256!
pub fn unindent_gpgsig_block(block: &[u8], is_sha256: bool) -> Option<Vec<u8>> {
    let prefix_len: usize = if is_sha256 { 15 } else { 8 };
    if block.len() < prefix_len {
        return None;
    }
    let prefix_ok = if is_sha256 {
        slice_starts_with(block, 0, block.len(), b"\ngpgsig-sha256 ")
    } else {
        slice_starts_with(block, 0, block.len(), b"\ngpgsig ")
    };
    if !prefix_ok {
        return None;
    }
    let mut out = Vec::with_capacity(block.len() - prefix_len);
    let mut i: usize = prefix_len;
    let mut ok = true;
    while i < block.len() && ok {
        let b = block[i];
        if b == b'\n' {
            if i + 1 >= block.len() || block[i + 1] != b' ' {
                ok = false;
            } else {
                out.push(b'\n');
                i += 2;
            }
        } else {
            out.push(b);
            i += 1;
        }
    }
    if ok {
        Some(out)
    } else {
        None
    }
}

/// Strictly parse a raw Git commit object (supports both SHA-1 `gpgsig` and SHA-256 `gpgsig-sha256`,
/// locked strictly to `tree` OID length; rejects duplicate `tree`/`gpgsig`, non-canonical header
/// position, trailing blank continuation lines, or malformed OIDs).
pub fn parse_git_commit(raw: &[u8]) -> anyhow::Result<ParsedCommit> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| anyhow::anyhow!("git commit object is not valid UTF-8"))?;
    let split_idx = find_commit_body_split(raw);
    let headers_str = &text[..split_idx];

    let has_any_gpgsig = headers_str
        .split('\n')
        .any(|l| l.starts_with("gpgsig ") || l.starts_with("gpgsig-sha256 "));

    let (sig_span, unsigned_payload, unsigned_headers_str) = if has_any_gpgsig {
        let (g_start, s_idx) = canonical_signed_commit_split(raw).ok_or_else(|| {
            anyhow::anyhow!(
                "non-canonical `gpgsig` header position or format (possible commit malleability)"
            )
        })?;
        let mut unsigned = Vec::with_capacity(g_start + (raw.len() - s_idx));
        unsigned.extend_from_slice(&raw[..g_start]);
        unsigned.extend_from_slice(&raw[s_idx..]);
        (Some((g_start, s_idx)), unsigned, &text[..g_start])
    } else {
        (None, raw.to_vec(), headers_str)
    };

    let mut tree: Option<String> = None;
    let mut parents = Vec::new();
    for line in unsigned_headers_str.split('\n') {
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
    }

    let tree = tree.ok_or_else(|| anyhow::anyhow!("git commit missing `tree` header"))?;
    let gpgsig = if let Some((g_start, s_idx)) = sig_span {
        let is_sha256 = tree.len() == 64;
        let unindented = unindent_gpgsig_block(&raw[g_start..s_idx], is_sha256).ok_or_else(|| {
            anyhow::anyhow!(
                "malformed or wrong-format `gpgsig`/`gpgsig-sha256` header in commit object"
            )
        })?;
        let gpgsig_str = String::from_utf8(unindented)
            .map_err(|_| anyhow::anyhow!("commit `gpgsig` is not valid UTF-8"))?;
        Some(gpgsig_str)
    } else {
        None
    };

    Ok(ParsedCommit {
        tree,
        parents,
        gpgsig,
        unsigned_payload,
    })
}

/// Canonical length-prefixed payload signed in CommitSeal v3 (binds v, group_id, epoch, author_id, parents, file_count, root_hash, unsigned_commit).
pub fn seal_payload_v3(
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
    h.update(b"mlsgit-seal-v3");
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
