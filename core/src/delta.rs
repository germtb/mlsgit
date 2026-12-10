use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use serde::{Deserialize, Serialize};

use crate::config::{DELTA_SEPARATOR, PROTOCOL_VERSION};
use crate::crypto::{aead_decrypt, aead_encrypt, derive_file_key};
use crate::paths::MlsGitPaths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlockKind {
    Base,
    Delta,
    Binary,
}

impl BlockKind {
    fn as_str(self) -> &'static str {
        match self {
            BlockKind::Base => "base",
            BlockKind::Delta => "delta",
            BlockKind::Binary => "binary",
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct RecordWire {
    v: u32,
    kind: BlockKind,
    path: String,
    epoch: u64,
    seq: u64,
    iv: String,
    ct: String,
}

/// Build canonical length-prefixed AEAD AAD binding version, kind, group_id, path, epoch, and seq.
fn block_aad(
    version: u32,
    kind: BlockKind,
    group_id: &[u8],
    file_path: &str,
    epoch: u64,
    seq: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48 + group_id.len() + file_path.len());
    aad.extend_from_slice(b"mlsgit-block-v1");
    aad.extend_from_slice(&version.to_be_bytes());
    crate::crypto::write_len_prefixed(&mut aad, kind.as_str().as_bytes());
    crate::crypto::write_len_prefixed(&mut aad, group_id);
    crate::crypto::write_len_prefixed(&mut aad, file_path.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&seq.to_be_bytes());
    aad
}

fn encode_block(
    kind: BlockKind,
    plaintext: &[u8],
    epoch_secret: &[u8],
    group_id: &[u8],
    file_path: &str,
    epoch: u64,
    seq: u64,
) -> anyhow::Result<String> {
    let key = derive_file_key(epoch_secret, group_id, file_path, epoch);
    let aad = block_aad(PROTOCOL_VERSION, kind, group_id, file_path, epoch, seq);
    let (nonce, ct) = aead_encrypt(&key, plaintext, &aad)?;
    let wire = RecordWire {
        v: PROTOCOL_VERSION,
        kind,
        path: file_path.to_string(),
        epoch,
        seq,
        iv: B64URL.encode(nonce),
        ct: B64URL.encode(ct),
    };
    Ok(B64URL.encode(serde_json::to_vec(&wire)?))
}

fn parse_wire(b64: &str) -> anyhow::Result<RecordWire> {
    let json_bytes = B64URL
        .decode(b64.trim())
        .map_err(|_| anyhow::anyhow!("file is plaintext or not valid mlsgit ciphertext"))?;
    let wire: RecordWire = serde_json::from_slice(&json_bytes)
        .map_err(|_| anyhow::anyhow!("file is plaintext or not valid mlsgit ciphertext"))?;
    if wire.v != PROTOCOL_VERSION {
        anyhow::bail!("unsupported ciphertext block version: {}", wire.v);
    }
    Ok(wire)
}

fn decode_block(
    b64: &str,
    get_epoch_secret: &dyn Fn(u64) -> anyhow::Result<Vec<u8>>,
    group_id: &[u8],
    file_path: &str,
    expected_seq: u64,
) -> anyhow::Result<(BlockKind, Vec<u8>)> {
    let wire = parse_wire(b64)?;
    if wire.path != file_path {
        anyhow::bail!(
            "ciphertext path mismatch: block claims '{}', expected '{}'",
            wire.path,
            file_path
        );
    }
    if wire.seq != expected_seq {
        anyhow::bail!(
            "ciphertext chain sequence mismatch: expected {}, got {}",
            expected_seq,
            wire.seq
        );
    }
    let iv = B64URL.decode(&wire.iv)?;
    let ct = B64URL.decode(&wire.ct)?;
    let secret = get_epoch_secret(wire.epoch)?;
    let key = derive_file_key(&secret, group_id, file_path, wire.epoch);
    let aad = block_aad(wire.v, wire.kind, group_id, file_path, wire.epoch, wire.seq);
    let plaintext = aead_decrypt(&key, &iv, &ct, &aad)?;
    Ok((wire.kind, plaintext))
}

/// Extract the self-described file path from block 0 (for read-only `git diff` textconv).
pub fn peek_path(ciphertext: &[u8]) -> Option<String> {
    let ct_str = std::str::from_utf8(ciphertext).ok()?;
    let first = ct_str.split(DELTA_SEPARATOR).next()?;
    parse_wire(first).ok().map(|w| w.path)
}

/// Encrypt full file bytes as a single base (UTF-8) or binary (non-UTF-8) block.
pub fn encrypt_full(
    plaintext: &[u8],
    epoch_secret: &[u8],
    group_id: &[u8],
    file_path: &str,
    epoch: u64,
) -> anyhow::Result<String> {
    let kind = if std::str::from_utf8(plaintext).is_ok() {
        BlockKind::Base
    } else {
        BlockKind::Binary
    };
    encode_block(kind, plaintext, epoch_secret, group_id, file_path, epoch, 0)
}

/// Append an encrypted char-level delta onto an existing ciphertext chain.
pub fn encrypt_delta(
    old_text: &str,
    new_text: &str,
    prev_ciphertext: &str,
    epoch_secret: &[u8],
    group_id: &[u8],
    file_path: &str,
    epoch: u64,
    seq: u64,
) -> anyhow::Result<String> {
    let dmp = dmp::new();
    let patches = dmp.patch_make1(old_text, new_text);
    let patch_text = dmp.patch_to_text(&patches);
    let block = encode_block(
        BlockKind::Delta,
        patch_text.as_bytes(),
        epoch_secret,
        group_id,
        file_path,
        epoch,
        seq,
    )?;
    Ok(format!("{}{}{}", prev_ciphertext, DELTA_SEPARATOR, block))
}

/// Decrypt a ciphertext chain (base + deltas, or single binary block). Fail-closed.
pub fn decrypt_chain(
    ciphertext: &[u8],
    get_epoch_secret: &dyn Fn(u64) -> anyhow::Result<Vec<u8>>,
    group_id: &[u8],
    file_path: &str,
) -> anyhow::Result<Vec<u8>> {
    let ct_str = std::str::from_utf8(ciphertext)
        .map_err(|_| anyhow::anyhow!("ciphertext for '{}' is not valid UTF-8", file_path))?;
    let blocks: Vec<&str> = ct_str.split(DELTA_SEPARATOR).collect();
    if blocks.is_empty() || blocks[0].trim().is_empty() {
        anyhow::bail!("empty ciphertext for '{}'", file_path);
    }

    let (first_kind, first_plain) =
        decode_block(blocks[0], get_epoch_secret, group_id, file_path, 0)?;

    match first_kind {
        BlockKind::Binary => {
            if blocks.len() != 1 {
                anyhow::bail!("binary ciphertext for '{}' cannot have delta blocks", file_path);
            }
            Ok(first_plain)
        }
        BlockKind::Delta => {
            anyhow::bail!("ciphertext chain for '{}' cannot start with a delta block", file_path);
        }
        BlockKind::Base => {
            let mut text = String::from_utf8(first_plain)?;
            let dmp = dmp::new();
            for (i, block) in blocks.iter().enumerate().skip(1) {
                let (kind, delta_bytes) =
                    decode_block(block, get_epoch_secret, group_id, file_path, i as u64)?;
                if kind != BlockKind::Delta {
                    anyhow::bail!("expected delta block at seq {} for '{}'", i, file_path);
                }
                let delta_text = String::from_utf8(delta_bytes)?;
                let patches = dmp
                    .patch_from_text(delta_text)
                    .map_err(|e| anyhow::anyhow!("failed to parse delta patch: {:?}", e))?;
                let (chars, ok) = dmp
                    .patch_apply(&patches, &text)
                    .map_err(|e| anyhow::anyhow!("failed to apply delta patch: {:?}", e))?;
                if ok.iter().any(|&applied| !applied) {
                    anyhow::bail!("failed to apply delta {} for '{}'", i, file_path);
                }
                text = chars.into_iter().collect();
            }
            Ok(text.into_bytes())
        }
    }
}

/// Count delta blocks in a ciphertext chain (0 = single base/binary block).
pub fn count_deltas(ciphertext: &str) -> usize {
    ciphertext.matches(DELTA_SEPARATOR).count()
}

// --- Local diff cache (.git/mlsgit/cache/) ---

pub fn cache_get(paths: &MlsGitPaths, file_path: &str) -> Option<(Vec<u8>, String)> {
    let plain = std::fs::read(paths.cache_plain(file_path)).ok()?;
    let ct = std::fs::read_to_string(paths.cache_ct(file_path)).ok()?;
    Some((plain, ct))
}

pub fn cache_put(
    paths: &MlsGitPaths,
    file_path: &str,
    plaintext: &[u8],
    ciphertext: &str,
) -> anyhow::Result<()> {
    let p_plain = paths.cache_plain(file_path);
    let p_ct = paths.cache_ct(file_path);
    if let Some(parent) = p_plain.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(p_plain, plaintext)?;
    std::fs::write(p_ct, ciphertext)?;
    Ok(())
}

pub fn cache_invalidate_all(paths: &MlsGitPaths) -> anyhow::Result<()> {
    let dir = paths.cache_dir();
    if dir.exists() {
        std::fs::remove_dir_all(&dir)?;
    }
    std::fs::create_dir_all(&dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_delta_chain_and_aad_checks() {
        let gid = b"0123456789abcdef";
        let s0 = b"epoch-0-secret-32-bytes!!!!!!!!!".to_vec();
        let s1 = b"epoch-1-secret-32-bytes!!!!!!!!!".to_vec();
        let lookup = |e: u64| match e {
            0 => Ok(s0.clone()),
            1 => Ok(s1.clone()),
            _ => anyhow::bail!("unknown epoch"),
        };

        let ct0 = encrypt_full(b"hello world\n", &s0, gid, "notes.txt", 0).unwrap();
        let ct1 = encrypt_delta(
            "hello world\n",
            "hello encrypted world\n",
            &ct0,
            &s1,
            gid,
            "notes.txt",
            1,
            1,
        )
        .unwrap();

        assert_eq!(count_deltas(&ct1), 1);
        let plain = decrypt_chain(ct1.as_bytes(), &lookup, gid, "notes.txt").unwrap();
        assert_eq!(plain, b"hello encrypted world\n");

        // Swapping file path must fail AAD + key derivation
        assert!(decrypt_chain(ct1.as_bytes(), &lookup, gid, "other.txt").is_err());
        // Plaintext input must fail closed
        assert!(decrypt_chain(b"plaintext injection", &lookup, gid, "notes.txt").is_err());
    }

    #[test]
    fn binary_file_roundtrip() {
        let gid = b"0123456789abcdef";
        let s0 = b"epoch-0-secret-32-bytes!!!!!!!!!".to_vec();
        let bin: Vec<u8> = vec![0x89, 0x50, 0x4e, 0x47, 0xff, 0x00, 0xfe, 0x80];
        let ct = encrypt_full(&bin, &s0, gid, "img.png", 0).unwrap();
        let dec = decrypt_chain(ct.as_bytes(), &|_| Ok(s0.clone()), gid, "img.png").unwrap();
        assert_eq!(dec, bin);
    }
}
