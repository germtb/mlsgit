use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const AES_KEY_SIZE: usize = 32;
pub const NONCE_SIZE: usize = 12;

/// Generate N cryptographically random bytes.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

/// Encode bytes as lowercase hex.
pub fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Generate a random 16-byte member ID as 32 lowercase hex characters.
pub fn generate_member_id() -> String {
    hex_encode(&random_bytes::<16>())
}

/// Compute a human-readable 128-bit fingerprint (grouped hex) for key material.
pub fn key_package_fingerprint(kp_bytes: &[u8]) -> String {
    short_fingerprint(kp_bytes)
}

/// Compute a human-readable 128-bit fingerprint for a member's Ed25519 signing public key.
pub fn public_key_fingerprint(pk_bytes: &[u8]) -> String {
    short_fingerprint(pk_bytes)
}

fn short_fingerprint(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let hex = hex_encode(&digest[..16]);
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(":")
}

/// Append a u32-BE length-prefixed byte slice for injective canonical framing.
pub fn write_len_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    let len: u32 = data
        .len()
        .try_into()
        .expect("framed field length exceeds u32::MAX");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
}

/// Hash a u32-BE length-prefixed byte slice for injective canonical hashing.
pub fn hash_len_prefixed(h: &mut Sha256, data: &[u8]) {
    let len: u32 = data
        .len()
        .try_into()
        .expect("hashed field length exceeds u32::MAX");
    h.update(len.to_be_bytes());
    h.update(data);
}

/// Derive a 32-byte per-file AES-256-GCM key from an MLS epoch secret.
pub fn derive_file_key(
    epoch_secret: &[u8],
    group_id: &[u8],
    file_path: &str,
    epoch: u64,
) -> [u8; AES_KEY_SIZE] {
    let hk = Hkdf::<Sha256>::new(Some(file_path.as_bytes()), epoch_secret);
    let mut info = Vec::with_capacity(19 + group_id.len() + 8);
    info.extend_from_slice(b"mlsgit-file-key");
    write_len_prefixed(&mut info, group_id);
    info.extend_from_slice(&epoch.to_be_bytes());
    let mut key = [0u8; AES_KEY_SIZE];
    hk.expand(&info, &mut key)
        .expect("HKDF expand for 32 bytes cannot fail");
    key
}

/// Derive a 32-byte key for encrypting the EpochKeyArchive at `epoch`.
pub fn derive_archive_key(
    epoch_secret: &[u8],
    group_id: &[u8],
    epoch: u64,
) -> [u8; AES_KEY_SIZE] {
    let hk = Hkdf::<Sha256>::new(Some(group_id), epoch_secret);
    let mut info = Vec::with_capacity(20 + 8);
    info.extend_from_slice(b"mlsgit-epoch-archive");
    info.extend_from_slice(&epoch.to_be_bytes());
    let mut key = [0u8; AES_KEY_SIZE];
    hk.expand(&info, &mut key)
        .expect("HKDF expand for 32 bytes cannot fail");
    key
}

/// AES-256-GCM encrypt with AAD. Returns (12-byte nonce, ciphertext+tag).
pub fn aead_encrypt(
    key: &[u8; AES_KEY_SIZE],
    plaintext: &[u8],
    aad: &[u8],
) -> anyhow::Result<([u8; NONCE_SIZE], Vec<u8>)> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| anyhow::anyhow!("AES key error: {}", e))?;
    let nonce_bytes = random_bytes::<NONCE_SIZE>();
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|e| anyhow::anyhow!("AES-GCM encrypt error: {}", e))?;
    Ok((nonce_bytes, ct))
}

/// AES-256-GCM decrypt with AAD.
pub fn aead_decrypt(
    key: &[u8; AES_KEY_SIZE],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if nonce.len() != NONCE_SIZE {
        anyhow::bail!("invalid nonce length: expected {}, got {}", NONCE_SIZE, nonce.len());
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| anyhow::anyhow!("AES key error: {}", e))?;
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad })
        .map_err(|e| anyhow::anyhow!("AES-GCM decrypt error: {}", e))
}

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

// --- Domain-separated SHA-256 Merkle Tree ---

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
    pub sig: String, // standard base64 Ed25519 signature
}

impl CommitSeal {
    pub fn signature_bytes(&self) -> anyhow::Result<Vec<u8>> {
        Ok(B64.decode(&self.sig)?)
    }

    /// Wrap JSON-encoded CommitSeal in a PGP-armored block for Git's `gpgsig` header.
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

    /// Parse a CommitSeal from an extracted `gpgsig` armored block (strict: rejects trailing junk).
    pub fn from_pgp_armor(armor: &str) -> anyhow::Result<Self> {
        let mut b64 = String::new();
        let mut state = 0u8; // 0 = before begin, 1 = in body, 2 = after end
        for line in armor.lines() {
            let trimmed = line.trim();
            match state {
                0 => {
                    if trimmed == "-----BEGIN PGP SIGNATURE-----" {
                        state = 1;
                    } else if !trimmed.is_empty() {
                        anyhow::bail!("unexpected content before PGP signature header");
                    }
                }
                1 => {
                    if trimmed == "-----END PGP SIGNATURE-----" {
                        state = 2;
                    } else if !trimmed.is_empty() && !trimmed.contains(':') {
                        b64.push_str(trimmed);
                    }
                }
                _ => {
                    if !trimmed.is_empty() {
                        anyhow::bail!("unexpected trailing data after PGP signature footer");
                    }
                }
            }
        }
        if state != 2 || b64.is_empty() {
            anyhow::bail!("empty or malformed mlsgit commit signature block");
        }
        let json = B64.decode(&b64)?;
        Ok(serde_json::from_slice(&json)?)
    }
}

pub(crate) fn is_valid_git_oid(oid: &str) -> bool {
    is_valid_git_oid_bytes(oid.as_bytes())
}

pub(crate) fn is_valid_git_oid_bytes(oid: &[u8]) -> bool {
    (oid.len() == 40 || oid.len() == 64)
        && oid
            .iter()
            .all(|&b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parsed fields of a raw Git commit object (from `git cat-file commit` or `gpg.program` stdin).
pub struct ParsedCommit {
    pub tree: String,
    pub parents: Vec<String>,
    pub gpgsig: Option<String>,
    pub unsigned_payload: Vec<u8>,
}

/// Parse a raw Git commit object strictly, rejecting duplicate `tree`/`gpgsig` or malformed OIDs.
pub fn parse_git_commit(raw: &[u8]) -> anyhow::Result<ParsedCommit> {
    parse_git_commit_checked(raw).map_err(|e| anyhow::anyhow!(e))
}

pub(crate) fn parse_git_commit_checked(raw: &[u8]) -> Result<ParsedCommit, &'static str> {
    let text = std::str::from_utf8(raw).map_err(|_| "git commit object is not valid UTF-8")?;

    // Split headers and body at the first blank line (`\n\n`).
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
            } else {
                in_gpgsig = false;
            }
        }
        if let Some(rest) = line.strip_prefix("gpgsig ") {
            if gpgsig_lines.is_some() {
                return Err("commit contains duplicate `gpgsig` headers");
            }
            in_gpgsig = true;
            gpgsig_lines = Some(vec![rest.to_string()]);
            continue;
        }
        if let Some(oid) = line.strip_prefix("tree ") {
            if tree.is_some() {
                return Err("commit contains duplicate `tree` headers");
            }
            let oid = oid.trim();
            if !is_valid_git_oid(oid) {
                return Err("commit has invalid `tree` OID");
            }
            tree = Some(oid.to_string());
        } else if let Some(oid) = line.strip_prefix("parent ") {
            let oid = oid.trim();
            if !is_valid_git_oid(oid) {
                return Err("commit has invalid `parent` OID");
            }
            parents.push(oid.to_string());
        }
        unsigned_headers.push(line);
    }

    let tree = tree.ok_or("git commit missing `tree` header")?;
    let mut unsigned_payload = unsigned_headers.join("\n");
    unsigned_payload.push_str(body_with_sep);

    let gpgsig = gpgsig_lines.map(|lines| lines.join("\n"));

    Ok(ParsedCommit {
        tree,
        parents,
        gpgsig,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_aad_prevents_tampering() {
        let key = derive_file_key(b"secret", b"gid\0with\0nulls!", "a.txt", 1);
        let (nonce, ct) = aead_encrypt(&key, b"hello", b"aad1").unwrap();
        assert_eq!(aead_decrypt(&key, &nonce, &ct, b"aad1").unwrap(), b"hello");
        assert!(aead_decrypt(&key, &nonce, &ct, b"aad2").is_err());
    }

    #[test]
    fn merkle_root_domain_separation_and_determinism() {
        let a = compute_leaf(LeafKind::File, "a.txt", b"ct1");
        let b = compute_leaf(LeafKind::Meta, ".mlsgit/config.toml", b"cfg");
        let r1 = compute_merkle_root(vec![a, b]);

        let b2 = compute_leaf(LeafKind::Meta, ".mlsgit/config.toml", b"cfg");
        let a2 = compute_leaf(LeafKind::File, "a.txt", b"ct1");
        let r2 = compute_merkle_root(vec![b2, a2]);
        assert_eq!(r1, r2);
    }

    #[test]
    fn parse_git_commit_rejects_duplicate_and_malformed_headers() {
        let oid1 = "0123456789abcdef0123456789abcdef01234567";
        let oid2 = "fedcba9876543210fedcba9876543210fedcba98";

        let dup_gpgsig = format!(
            "tree {oid1}\nauthor a <a@a> 0 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n -----END PGP SIGNATURE-----\ngpgsig -----BEGIN PGP SIGNATURE-----\n -----END PGP SIGNATURE-----\n\nmsg\n"
        );
        assert!(parse_git_commit(dup_gpgsig.as_bytes()).is_err());

        let dup_tree = format!("tree {oid1}\ntree {oid2}\nauthor a <a@a> 0 +0000\n\nmsg\n");
        assert!(parse_git_commit(dup_tree.as_bytes()).is_err());

        let bad_parent = format!("tree {oid1}\nparent not-a-hex-oid\nauthor a <a@a> 0 +0000\n\nmsg\n");
        assert!(parse_git_commit(bad_parent.as_bytes()).is_err());

        // Fake `gpgsig ` line inside commit body MUST remain untouched as body, not parsed as header.
        let body_spoof = format!(
            "tree {oid1}\nparent {oid2}\nauthor a <a@a> 0 +0000\n\nmsg\ngpgsig -----BEGIN PGP SIGNATURE-----\n"
        );
        let parsed = parse_git_commit(body_spoof.as_bytes()).unwrap();
        assert!(parsed.gpgsig.is_none());
        assert_eq!(parsed.unsigned_payload, body_spoof.as_bytes());
    }
}
