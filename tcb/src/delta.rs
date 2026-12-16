use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use similar::{ChangeTag, TextDiff};

use crate::aead::{aead_siv_decrypt, aead_siv_encrypt, derive_file_key, write_len_prefixed, NONCE_SIZE};
use crate::{DELTA_SEPARATOR, PROTOCOL_VERSION};

const MAX_RECONSTRUCTED_BYTES: usize = 64 * 1024 * 1024;
/// Above 256 KiB, char-level Myers diff becomes O(N*D)-slow on lockfiles/JSON; compact to a full block.
const MAX_CHAR_DELTA_BYTES: usize = 256 * 1024;
const GCM_TAG_SIZE: usize = 16;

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

/// Pure bounds-checked op application (Kani & hax/Lean verified panic/overflow-free).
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

/// Return the `epoch` of every canonical `RecordWire` block in a ciphertext blob.
pub fn block_epochs(ciphertext: &[u8]) -> anyhow::Result<Vec<u64>> {
    let text = std::str::from_utf8(ciphertext)
        .map_err(|_| anyhow::anyhow!("file is plaintext or not valid UTF-8 mlsgit ciphertext"))?;
    let mut epochs = Vec::new();
    for part in text.split(DELTA_SEPARATOR) {
        if part.is_empty() {
            anyhow::bail!("empty block in mlsgit ciphertext blob");
        }
        epochs.push(parse_wire(part)?.epoch);
    }
    if epochs.is_empty() {
        anyhow::bail!("ciphertext blob has zero blocks");
    }
    Ok(epochs)
}

fn decode_block(
    b64: &str,
    get_epoch_secret: &dyn Fn(u64) -> anyhow::Result<Vec<u8>>,
    group_id: &[u8],
    file_path: &str,
    expected_seq: u64,
    expected_prev: Option<&str>,
) -> anyhow::Result<(BlockKind, u64, Vec<u8>)> {
    let wire = parse_wire(b64)?;
    if wire.path != file_path {
        anyhow::bail!(
            "ciphertext path mismatch: block claims '{}', expected '{}'",
            wire.path,
            file_path
        );
    }
    if wire.seq != expected_seq {
        anyhow::bail!("ciphertext seq mismatch: expected {}, got {}", expected_seq, wire.seq);
    }
    if expected_seq == 0 {
        if wire.prev.is_some() {
            anyhow::bail!("base block cannot carry prev hash");
        }
    } else if let Some(exp) = expected_prev {
        match wire.prev.as_deref() {
            Some(actual) if actual == exp => {}
            Some(_) => anyhow::bail!("delta chain hash link mismatch at seq {} (spliced chain)", expected_seq),
            None => anyhow::bail!("delta block at seq {} is missing mandatory prev hash link", expected_seq),
        }
    }
    let iv = B64URL.decode(&wire.iv)?;
    let ct = B64URL.decode(&wire.ct)?;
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
    let padded = aead_siv_decrypt(&key, &iv, &ct, &aad)?;
    let plaintext = crate::box_env::unpad_plaintext(&padded)?;
    Ok((wire.kind, wire.epoch, plaintext))
}

/// Stateless structural ciphertext validation (no keys needed — for CI / server `audit`).
pub fn validate_ciphertext_structure(ciphertext: &[u8], expected_path: &str) -> anyhow::Result<()> {
    let ct_str = std::str::from_utf8(ciphertext)
        .map_err(|_| anyhow::anyhow!("blob for '{}' is not valid UTF-8 ciphertext", expected_path))?;
    let blocks: Vec<&str> = ct_str.split(DELTA_SEPARATOR).collect();
    if blocks.is_empty() || blocks[0].trim().is_empty() {
        anyhow::bail!("empty ciphertext for '{}'", expected_path);
    }
    let first = parse_wire(blocks[0])?;
    validate_wire_fields(&first, expected_path, 0, None)?;
    match first.kind {
        BlockKind::Delta => anyhow::bail!("chain for '{}' cannot start with delta", expected_path),
        BlockKind::Binary if blocks.len() != 1 => {
            anyhow::bail!("binary blob '{}' cannot have delta blocks", expected_path)
        }
        BlockKind::Binary => Ok(()),
        BlockKind::Base => {
            let mut prev_epoch = first.epoch;
            for (i, block) in blocks.iter().enumerate().skip(1) {
                let w = parse_wire(block)?;
                let exp_prev = block_digest(blocks[i - 1]);
                validate_wire_fields(&w, expected_path, i as u64, Some(&exp_prev))?;
                if w.kind != BlockKind::Delta {
                    anyhow::bail!("expected delta block at seq {} for '{}'", i, expected_path);
                }
                if w.epoch < prev_epoch {
                    anyhow::bail!(
                        "epoch downgrade in delta chain for '{}': seq {} epoch {} < previous {}",
                        expected_path,
                        i,
                        w.epoch,
                        prev_epoch
                    );
                }
                prev_epoch = w.epoch;
            }
            Ok(())
        }
    }
}

fn validate_wire_fields(
    wire: &RecordWire,
    expected_path: &str,
    expected_seq: u64,
    expected_prev: Option<&str>,
) -> anyhow::Result<()> {
    if wire.path != expected_path {
        anyhow::bail!(
            "ciphertext path mismatch: block claims '{}', expected '{}'",
            wire.path,
            expected_path
        );
    }
    if wire.seq != expected_seq {
        anyhow::bail!("ciphertext seq mismatch: expected {}, got {}", expected_seq, wire.seq);
    }
    if expected_seq == 0 {
        if wire.prev.is_some() {
            anyhow::bail!("base block cannot carry prev hash");
        }
    } else if let Some(exp) = expected_prev {
        match wire.prev.as_deref() {
            Some(actual) if actual == exp => {}
            Some(_) => anyhow::bail!("delta chain hash link mismatch at seq {} (spliced chain)", expected_seq),
            None => anyhow::bail!("delta block at seq {} is missing mandatory prev hash link", expected_seq),
        }
    }
    let iv = B64URL.decode(&wire.iv).map_err(|_| anyhow::anyhow!("invalid IV base64"))?;
    if iv.len() != NONCE_SIZE {
        anyhow::bail!("invalid IV length: {}", iv.len());
    }
    let ct = B64URL.decode(&wire.ct).map_err(|_| anyhow::anyhow!("invalid ct base64"))?;
    if ct.len() < GCM_TAG_SIZE {
        anyhow::bail!("ciphertext shorter than 16B GCM tag");
    }
    Ok(())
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
    if plaintext.len() > MAX_RECONSTRUCTED_BYTES {
        anyhow::bail!(
            "file '{}' exceeds maximum supported size of {} bytes",
            file_path,
            MAX_RECONSTRUCTED_BYTES
        );
    }
    let kind = if std::str::from_utf8(plaintext).is_ok() {
        BlockKind::Base
    } else {
        BlockKind::Binary
    };
    encode_block(kind, plaintext, epoch_secret, group_id, file_path, epoch, 0, None)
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
    if new_text.len() > MAX_RECONSTRUCTED_BYTES {
        anyhow::bail!(
            "file '{}' exceeds maximum supported size of {} bytes",
            file_path,
            MAX_RECONSTRUCTED_BYTES
        );
    }
    let delta_bytes = serde_json::to_vec(&compute_ops(old_text, new_text))?;
    if delta_bytes.len() > new_text.len() && new_text.len() > MAX_CHAR_DELTA_BYTES {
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
    Ok(format!("{}{}{}", prev_ciphertext, DELTA_SEPARATOR, block))
}

/// Decrypt a ciphertext chain (base + exact deltas, or single binary block). Fail-closed.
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

    let (first_kind, first_epoch, first_plain) =
        decode_block(blocks[0], get_epoch_secret, group_id, file_path, 0, None)?;

    match first_kind {
        BlockKind::Binary if blocks.len() != 1 => {
            anyhow::bail!("binary ciphertext '{}' cannot have deltas", file_path)
        }
        BlockKind::Binary => Ok(first_plain),
        BlockKind::Delta => anyhow::bail!("chain '{}' cannot start with delta", file_path),
        BlockKind::Base => {
            if first_plain.len() > MAX_RECONSTRUCTED_BYTES {
                anyhow::bail!(
                    "base block for '{}' exceeds maximum allowed text size ({} bytes)",
                    file_path,
                    MAX_RECONSTRUCTED_BYTES
                );
            }
            std::str::from_utf8(&first_plain)?;
            let mut cur = first_plain;
            let mut prev_epoch = first_epoch;
            for (i, block) in blocks.iter().enumerate().skip(1) {
                let exp_prev = block_digest(blocks[i - 1]);
                let (kind, epoch, delta_bytes) = decode_block(
                    block,
                    get_epoch_secret,
                    group_id,
                    file_path,
                    i as u64,
                    Some(&exp_prev),
                )?;
                if kind != BlockKind::Delta {
                    anyhow::bail!("expected delta at seq {} for '{}'", i, file_path);
                }
                if epoch < prev_epoch {
                    anyhow::bail!(
                        "non-monotonic delta epoch {} < {} at seq {} for '{}'",
                        epoch,
                        prev_epoch,
                        i,
                        file_path
                    );
                }
                prev_epoch = epoch;
                cur = apply_ops_json(&cur, &delta_bytes)?;
            }
            Ok(cur)
        }
    }
}

/// Count delta blocks in a ciphertext chain (0 = single base/binary block).
pub fn count_deltas(ciphertext: &str) -> usize {
    ciphertext.matches(DELTA_SEPARATOR).count()
}
