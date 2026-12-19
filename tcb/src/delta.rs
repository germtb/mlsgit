use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use similar::{ChangeTag, TextDiff};

use crate::aead::{aead_siv_decrypt, aead_siv_encrypt, derive_file_key, write_len_prefixed};
use crate::{DELTA_SEPARATOR, PROTOCOL_VERSION};

const MAX_RECONSTRUCTED_BYTES: usize = 64 * 1024 * 1024;
const WIRE_LIMIT: usize = 100 * 1024 * 1024;
// One padding bucket larger cannot fit even before Base64 framing. Keep old blobs readable.
pub const MAX_FULL_BYTES: usize = MAX_RECONSTRUCTED_BYTES - 4;

pub fn check_wire_size(bytes: usize, path: &str) -> anyhow::Result<()> {
    anyhow::ensure!(bytes < WIRE_LIMIT, "encrypted Git blob for '{path}' must be below 100 MiB");
    Ok(())
}

/// Above 256 KiB, char-level Myers diff becomes O(N*D)-slow on lockfiles/JSON; compact to a full block.
const MAX_CHAR_DELTA_BYTES: usize = 256 * 1024;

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

/// Exact, deterministic, bounds-checked edit operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EditOp {
    #[serde(rename = "e")]
    Equal(usize),
    #[serde(rename = "d")]
    Delete(usize),
    #[serde(rename = "i")]
    Insert(String),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordWire {
    v: u32,
    kind: BlockKind,
    path: String,
    epoch: u64,
    seq: u64,
    iv: String,
    ct: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev: Option<String>,
}

fn block_digest(block_b64: &str) -> String {
    B64URL.encode(Sha256::digest(block_b64.trim().as_bytes()))
}

/// Pure, hax/Lean-extracted SGitChar block AEAD AAD serializer (exact byte layout):
/// `"mlsgit-block-v1" || version_be32 || lp(kind) || lp(group_id) || lp(file_path) || epoch_be64 || seq_be64 || [lp(prev)]`.
/// Proven 8-tuple injective in Lean 4 (`block_aad_bytes_full_injectivity`) — defeats cross-file,
/// cross-group, cross-epoch, cross-kind, and cross-chain delta splicing!
#[allow(clippy::too_many_arguments)]
pub fn block_aad_bytes(
    version: u32,
    kind: &[u8],
    group_id: &[u8],
    file_path: &[u8],
    epoch: u64,
    seq: u64,
    has_prev: bool,
    prev: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        15 + 4 + 4 + kind.len() + 4 + group_id.len() + 4 + file_path.len() + 8 + 8 + 4 + prev.len(),
    );
    // "mlsgit-block-v1" (15 bytes)
    aad.push(b'm');
    aad.push(b'l');
    aad.push(b's');
    aad.push(b'g');
    aad.push(b'i');
    aad.push(b't');
    aad.push(b'-');
    aad.push(b'b');
    aad.push(b'l');
    aad.push(b'o');
    aad.push(b'c');
    aad.push(b'k');
    aad.push(b'-');
    aad.push(b'v');
    aad.push(b'1');
    aad.push(((version >> 24) & 0xff) as u8);
    aad.push(((version >> 16) & 0xff) as u8);
    aad.push(((version >> 8) & 0xff) as u8);
    aad.push((version & 0xff) as u8);
    write_len_prefixed(&mut aad, kind);
    write_len_prefixed(&mut aad, group_id);
    write_len_prefixed(&mut aad, file_path);
    aad.push(((epoch >> 56) & 0xff) as u8);
    aad.push(((epoch >> 48) & 0xff) as u8);
    aad.push(((epoch >> 40) & 0xff) as u8);
    aad.push(((epoch >> 32) & 0xff) as u8);
    aad.push(((epoch >> 24) & 0xff) as u8);
    aad.push(((epoch >> 16) & 0xff) as u8);
    aad.push(((epoch >> 8) & 0xff) as u8);
    aad.push((epoch & 0xff) as u8);
    aad.push(((seq >> 56) & 0xff) as u8);
    aad.push(((seq >> 48) & 0xff) as u8);
    aad.push(((seq >> 40) & 0xff) as u8);
    aad.push(((seq >> 32) & 0xff) as u8);
    aad.push(((seq >> 24) & 0xff) as u8);
    aad.push(((seq >> 16) & 0xff) as u8);
    aad.push(((seq >> 8) & 0xff) as u8);
    aad.push((seq & 0xff) as u8);
    if has_prev {
        write_len_prefixed(&mut aad, prev);
    }
    aad
}

fn block_aad(
    version: u32,
    kind: BlockKind,
    group_id: &[u8],
    file_path: &str,
    epoch: u64,
    seq: u64,
    prev: Option<&str>,
) -> Vec<u8> {
    match prev {
        Some(p) => block_aad_bytes(
            version,
            kind.as_str().as_bytes(),
            group_id,
            file_path.as_bytes(),
            epoch,
            seq,
            true,
            p.as_bytes(),
        ),
        None => block_aad_bytes(
            version,
            kind.as_str().as_bytes(),
            group_id,
            file_path.as_bytes(),
            epoch,
            seq,
            false,
            &[],
        ),
    }
}

/// Compute an exact, coalesced edit script transforming `old_text` into `new_text`:
/// char-level (`from_chars`) up to `MAX_CHAR_DELTA_BYTES` (256 KiB), switching to fast line-level
/// (`from_lines`) for larger UTF-8 text files (lockfiles, large JSON, etc.) so deltas stay tiny and fast.
pub fn compute_ops(old_text: &str, new_text: &str) -> Vec<EditOp> {
    let diff = if old_text.len() <= MAX_CHAR_DELTA_BYTES && new_text.len() <= MAX_CHAR_DELTA_BYTES {
        TextDiff::from_chars(old_text, new_text)
    } else {
        TextDiff::from_lines(old_text, new_text)
    };
    let mut ops: Vec<EditOp> = Vec::new();
    for change in diff.iter_all_changes() {
        let s = change.value();
        match change.tag() {
            ChangeTag::Equal => match ops.last_mut() {
                Some(EditOp::Equal(n)) => *n += s.len(),
                _ => ops.push(EditOp::Equal(s.len())),
            },
            ChangeTag::Delete => match ops.last_mut() {
                Some(EditOp::Delete(n)) => *n += s.len(),
                _ => ops.push(EditOp::Delete(s.len())),
            },
            ChangeTag::Insert => match ops.last_mut() {
                Some(EditOp::Insert(buf)) => buf.push_str(s),
                _ => ops.push(EditOp::Insert(s.to_string())),
            },
        }
    }
    ops
}

fn apply_one_op(
    old_bytes: &[u8],
    op: &EditOp,
    out: &mut Vec<u8>,
    pos: &mut usize,
) -> u8 {
    match op {
        EditOp::Equal(n) => match (*pos).checked_add(*n) {
            None => 1,
            Some(end) => {
                if end > old_bytes.len() {
                    2
                } else {
                    match out.len().checked_add(*n) {
                        None => 3,
                        Some(new_len) => {
                            if new_len > MAX_RECONSTRUCTED_BYTES {
                                3
                            } else {
                                let mut k = *pos;
                                while k < end {
                                    out.push(old_bytes[k]);
                                    k += 1;
                                }
                                *pos = end;
                                0
                            }
                        }
                    }
                }
            }
        },
        EditOp::Delete(n) => match (*pos).checked_add(*n) {
            None => 4,
            Some(end) => {
                if end > old_bytes.len() {
                    5
                } else {
                    *pos = end;
                    0
                }
            }
        },
        EditOp::Insert(s) => {
            let bytes = s.as_bytes();
            match out.len().checked_add(bytes.len()) {
                None => 3,
                Some(new_len) => {
                    if new_len > MAX_RECONSTRUCTED_BYTES {
                        3
                    } else {
                        let mut k = 0;
                        while k < bytes.len() {
                            out.push(bytes[k]);
                            k += 1;
                        }
                        0
                    }
                }
            }
        }
    }
}

/// Bounds-checked edit application; see apply_ops_bytes_functional_correctness_and_bounded in Lean.
pub fn apply_ops_bytes(old_bytes: &[u8], ops: &[EditOp]) -> Result<Vec<u8>, &'static str> {
    let cap = if old_bytes.len() < MAX_RECONSTRUCTED_BYTES {
        old_bytes.len()
    } else {
        MAX_RECONSTRUCTED_BYTES
    };
    let mut out = Vec::with_capacity(cap);
    let mut pos: usize = 0;
    let mut err_code: u8 = 0;
    let mut idx: usize = 0;

    while idx < ops.len() && err_code == 0 {
        err_code = apply_one_op(old_bytes, &ops[idx], &mut out, &mut pos);
        idx += 1;
    }

    if err_code == 1 {
        return Err("delta Equal offset overflow");
    } else if err_code == 2 {
        return Err("delta Equal out of bounds");
    } else if err_code == 3 {
        return Err("reconstructed file exceeds maximum allowed size");
    } else if err_code == 4 {
        return Err("delta Delete offset overflow");
    } else if err_code == 5 {
        return Err("delta Delete out of bounds");
    }
    if pos != old_bytes.len() {
        return Err("delta did not cover full source");
    }
    Ok(out)
}

/// Apply an exact edit script and validate UTF-8 output.
pub fn apply_ops(old_bytes: &[u8], ops: &[EditOp]) -> anyhow::Result<Vec<u8>> {
    let out = apply_ops_bytes(old_bytes, ops).map_err(|e| anyhow::anyhow!(e))?;
    std::str::from_utf8(&out).map_err(|_| anyhow::anyhow!("delta output is not valid UTF-8"))?;
    Ok(out)
}

/// Deserialize JSON edit ops and apply them.
pub fn apply_ops_json(old_bytes: &[u8], delta_json: &[u8]) -> anyhow::Result<Vec<u8>> {
    let ops: Vec<EditOp> = serde_json::from_slice(delta_json)?;
    apply_ops(old_bytes, &ops)
}

fn encode_block(
    kind: BlockKind,
    plaintext: &[u8],
    epoch_secret: &[u8],
    group_id: &[u8],
    file_path: &str,
    epoch: u64,
    seq: u64,
    prev: Option<String>,
) -> anyhow::Result<String> {
    let key = derive_file_key(epoch_secret, group_id, file_path, epoch);
    let aad = block_aad(PROTOCOL_VERSION, kind, group_id, file_path, epoch, seq, prev.as_deref());
    // Layer-3 bucket padding (`>= 256B` power-of-two via Lean-verified `pad_plaintext_bytes`)
    // hides exact byte lengths of small edits and short secrets!
    let padded = crate::box_env::pad_plaintext(plaintext)?;
    let (nonce, ct) = aead_siv_encrypt(&key, &padded, &aad)?;
    let wire = RecordWire {
        v: PROTOCOL_VERSION,
        kind,
        path: file_path.to_string(),
        epoch,
        seq,
        iv: B64URL.encode(nonce),
        ct: B64URL.encode(ct),
        prev,
    };
    Ok(serde_json::to_string(&wire)?)
}

fn parse_wire(raw: &str) -> anyhow::Result<RecordWire> {
    let wire: RecordWire = serde_json::from_str(raw)
        .map_err(|_| anyhow::anyhow!("file is plaintext or not valid mlsgit ciphertext"))?;
    if wire.v != PROTOCOL_VERSION {
        anyhow::bail!("unsupported ciphertext block version: {}", wire.v);
    }
    if raw != serde_json::to_string(&wire)? {
        anyhow::bail!("non-canonical mlsgit ciphertext block (possible JSON malleability)");
    }
    Ok(wire)
}

/// The exact slices used for inheritance, paired by index with their checked epochs.
pub type CheckedBlocks<'a> = (Vec<&'a str>, Vec<u64>);

pub fn validate_ciphertext_structure<'a>(
    ciphertext: &'a [u8],
    path: &str,
) -> anyhow::Result<CheckedBlocks<'a>> {
    visit_chain(ciphertext, path, |_, _, _| Ok(()))
}

fn visit_chain<'a>(
    ciphertext: &'a [u8],
    path: &str,
    mut visit: impl FnMut(&RecordWire, &[u8], &[u8]) -> anyhow::Result<()>,
) -> anyhow::Result<CheckedBlocks<'a>> {
    let blocks: Vec<_> = std::str::from_utf8(ciphertext)?
        .split(DELTA_SEPARATOR)
        .collect();
    let mut epochs = Vec::with_capacity(blocks.len());
    for (i, raw) in blocks.iter().enumerate() {
        let wire = parse_wire(raw)?;
        let prev = if i == 0 {
            String::new()
        } else {
            block_digest(blocks[i - 1])
        };
        anyhow::ensure!(wire.prev.is_some() == (i != 0), "invalid prev at seq {i}");
        let iv = B64URL.decode(&wire.iv)?;
        let ct = B64URL.decode(&wire.ct)?;
        let epoch = crate::protocol::checked_epoch(
            wire.path.as_bytes(),
            path.as_bytes(),
            wire.seq,
            i as u64,
            wire.prev.as_deref().unwrap_or_default().as_bytes(),
            prev.as_bytes(),
            wire.kind == BlockKind::Delta,
            wire.kind == BlockKind::Binary,
            i + 1 == blocks.len(),
            wire.epoch,
            epochs.last().copied().unwrap_or(0),
            iv.len(),
            ct.len(),
        )
        .ok_or_else(|| {
            if wire.path != path {
                anyhow::anyhow!(
                    "ciphertext path mismatch: block claims '{}', expected '{path}'",
                    wire.path
                )
            } else if wire.prev.as_deref().unwrap_or_default() != prev {
                anyhow::anyhow!("delta chain hash link mismatch at seq {i} (spliced chain)")
            } else {
                anyhow::anyhow!("invalid ciphertext block or chain link at seq {i} for '{path}'")
            }
        })?;
        visit(&wire, &iv, &ct)?;
        epochs.push(epoch);
    }
    Ok((blocks, epochs))
}

/// Extract self-described file path from block 0 (for `textconv` & `pre-commit` rename detection).
pub fn peek_path(ciphertext: &[u8]) -> Option<String> {
    let first = std::str::from_utf8(ciphertext).ok()?.split(DELTA_SEPARATOR).next()?;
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
    anyhow::ensure!(plaintext.len() <= MAX_FULL_BYTES,
        "file '{file_path}' exceeds maximum supported size for a full encrypted Git blob (100 MiB wire limit)");
    let kind = if std::str::from_utf8(plaintext).is_ok() {
        BlockKind::Base
    } else {
        BlockKind::Binary
    };
    let full = encode_block(kind, plaintext, epoch_secret, group_id, file_path, epoch, 0, None)?;
    check_wire_size(full.len(), file_path)?;
    Ok(full)
}

/// Append an exact encrypted delta (char-level <= 256 KiB, line-level > 256 KiB) onto an existing
/// ciphertext chain (hash-chained to previous block). Automatically compacts to a full block if
/// the delta would not shrink the payload (e.g. single-line minified file rewrite).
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
    // Every written version must also fit a full replacement. Reads keep the older bound.
    if new_text.len() > MAX_FULL_BYTES {
        anyhow::bail!("file '{file_path}' exceeds maximum supported size of {MAX_FULL_BYTES} bytes");
    }
    let delta_bytes = serde_json::to_vec(&compute_ops(old_text, new_text))?;
    if delta_bytes.len() > MAX_FULL_BYTES || (delta_bytes.len() > new_text.len() && new_text.len() > MAX_CHAR_DELTA_BYTES) {
        return encrypt_full(new_text.as_bytes(), epoch_secret, group_id, file_path, epoch);
    }
    let decoded: Vec<EditOp> = serde_json::from_slice(&delta_bytes)?;
    anyhow::ensure!(
        crate::protocol::valid_translation(old_text.as_bytes(), &decoded, new_text.as_bytes()),
        "delta does not reconstruct intended content"
    );
    let prev_last = prev_ciphertext
        .rsplit(DELTA_SEPARATOR)
        .next()
        .ok_or_else(|| anyhow::anyhow!("empty prev_ciphertext"))?;
    let prev_hash = block_digest(prev_last);
    let block = encode_block(
        BlockKind::Delta,
        &delta_bytes,
        epoch_secret,
        group_id,
        file_path,
        epoch,
        seq,
        Some(prev_hash),
    )?;
    append_or_compact(prev_ciphertext, &block, WIRE_LIMIT, || {
        encrypt_full(new_text.as_bytes(), epoch_secret, group_id, file_path, epoch)
    })
}

fn append_or_compact(
    prev: &str,
    block: &str,
    limit: usize,
    full: impl FnOnce() -> anyhow::Result<String>,
) -> anyhow::Result<String> {
    if prev.len().saturating_add(DELTA_SEPARATOR.len() + block.len()) >= limit {
        return full();
    }
    Ok(format!("{prev}{DELTA_SEPARATOR}{block}"))
}

/// Decrypt a ciphertext chain (base + exact deltas, or single binary block). Fail-closed.
pub fn decrypt_chain(
    ciphertext: &[u8],
    get_epoch_secret: &dyn Fn(u64) -> anyhow::Result<Vec<u8>>,
    group_id: &[u8],
    file_path: &str,
) -> anyhow::Result<Vec<u8>> {
    Ok(decrypt_with_blocks(ciphertext, get_epoch_secret, group_id, file_path)?.0)
}

pub fn decrypt_with_blocks<'a>(
    ciphertext: &'a [u8],
    get_epoch_secret: &dyn Fn(u64) -> anyhow::Result<Vec<u8>>,
    group_id: &[u8],
    file_path: &str,
) -> anyhow::Result<(Vec<u8>, CheckedBlocks<'a>)> {
    let mut cur = Vec::new();
    let blocks = visit_chain(ciphertext, file_path, |wire, iv, ct| {
        let secret = get_epoch_secret(wire.epoch)?;
        let key = derive_file_key(&secret, group_id, file_path, wire.epoch);
        let aad = block_aad(
            wire.v,
            wire.kind,
            group_id,
            file_path,
            wire.epoch,
            wire.seq,
            wire.prev.as_deref(),
        );
        let padded = aead_siv_decrypt(&key, iv, ct, &aad)?;
        let plain = crate::box_env::unpad_plaintext(&padded)?;
        cur = match wire.kind {
            BlockKind::Binary => plain,
            BlockKind::Base => {
                anyhow::ensure!(
                    plain.len() <= MAX_RECONSTRUCTED_BYTES,
                    "base block for '{file_path}' exceeds maximum allowed text size"
                );
                std::str::from_utf8(&plain)?;
                plain
            }
            BlockKind::Delta => apply_ops_json(&cur, &plain)?,
        };
        Ok(())
    })?;
    Ok((cur, blocks))
}

/// Count delta blocks in a ciphertext chain (0 = single base/binary block).
pub fn count_deltas(ciphertext: &str) -> usize {
    ciphertext.matches(DELTA_SEPARATOR).count()
}

#[test]
fn checked_epochs_follow_the_exact_chain() -> anyhow::Result<()> {
    let key = [7; 32];
    let base = encrypt_full(b"a", &key, b"group", "file", 2)?;
    let append = |epoch, seq| encrypt_delta("a", "ab", &base, &key, b"group", "file", epoch, seq);
    let chain = append(4, 1)?;
    let (blocks, epochs) = validate_ciphertext_structure(chain.as_bytes(), "file")?;
    assert_eq!(blocks.join(DELTA_SEPARATOR), chain);
    assert_eq!(epochs, [2, 4]);
    for invalid in [
        append(1, 1)?,
        append(4, 2)?,
        format!("{chain}{DELTA_SEPARATOR}"),
    ] {
        assert!(validate_ciphertext_structure(invalid.as_bytes(), "file").is_err());
        assert!(
            decrypt_chain(invalid.as_bytes(), &|_| Ok(key.to_vec()), b"group", "file").is_err()
        );
    }
    Ok(())
}

#[test]
fn deltas_cannot_outgrow_a_full_replacement() {
    let mut old = "a".repeat(MAX_FULL_BYTES - 1);
    old.push('\n');
    let err = encrypt_delta(&old, &format!("{old}b\n"), "", &[1; 32], b"g", "file", 0, 1).unwrap_err();
    assert!(err.to_string().contains("exceeds maximum supported size"), "{err}");
}

#[test]
fn wire_limit_compacts_at_the_first_disallowed_byte() -> anyhow::Result<()> {
    assert!(check_wire_size(WIRE_LIMIT, "file").is_err());
    check_wire_size(WIRE_LIMIT - 1, "file")?;
    let old = encrypt_full(b"a", &[1; 32], b"g", "file", 0)?;
    let key = [2; 32];
    let chain = encrypt_delta("a", "ab", &old, &key, b"g", "file", 1, 1)?;
    let (_, block) = chain.split_once(DELTA_SEPARATOR).unwrap();
    let bounded = |limit| append_or_compact(&old, block, limit, || encrypt_full(b"ab", &key, b"g", "file", 1));
    assert_eq!(bounded(chain.len() + 1)?, chain);
    let compact = bounded(chain.len())?;
    assert_eq!(count_deltas(&compact), 0);
    let read = |epoch| {
        assert_eq!(epoch, 1);
        Ok(key.to_vec())
    };
    assert_eq!(decrypt_chain(compact.as_bytes(), &read, b"g", "file")?, b"ab");
    Ok(())
}
