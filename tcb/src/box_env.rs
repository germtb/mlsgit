//! Pure Layer 3b signed + encrypted envelopes (`mlsgit box` / `unbox`).
//!
//! Zero I/O, zero Git/SQLite/MLS coupling — depends only on `(epoch_secret, group_id, signing_key)`:
//! - Sender-separated HKDF-SHA-256 key (`derive_box_key`)
//! - Power-of-two bucket padding (`>= 256B`)
//! - AES-256-GCM AEAD + strict injective AAD (`pad` + `prev` explicit presence tags)
//! - Encrypt-then-Sign Ed25519 signature over `(aad, nonce, ct)`

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};

use crate::aead::{
    aead_siv_decrypt as aead_decrypt, aead_siv_encrypt as aead_encrypt, derive_box_key,
    write_len_prefixed, NONCE_SIZE,
};
use crate::seal::verify_ed25519;

const BOX_MIN_BUCKET: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoxEnvelope {
    pub v: u32,
    pub group_id: String,
    pub epoch: u64,
    pub context: String,
    pub sender_id: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pad: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prev: Vec<String>,
    pub nonce: String,
    pub ct: String,
    pub sig: String,
}

/// Pure, Lean-verified power-of-two bucket padding (`>= 256B`): `u32_be(len) || plaintext || 0x00...`.
pub fn pad_plaintext_bytes(plaintext: &[u8]) -> Result<Vec<u8>, u8> {
    let len = plaintext.len();
    if len > u32::MAX as usize {
        return Err(1);
    }
    if len > usize::MAX - 4 {
        return Err(2);
    }
    let total = len + 4;
    let mut bucket: usize = BOX_MIN_BUCKET;
    while bucket < total {
        if bucket > usize::MAX / 2 {
            return Err(3);
        }
        bucket *= 2;
    }
    let mut out = Vec::new();
    out.push(((len >> 24) & 0xff) as u8);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    let mut i: usize = 0;
    while i < len {
        out.push(plaintext[i]);
        i += 1;
    }
    let mut pad_i: usize = total;
    while pad_i < bucket {
        out.push(0u8);
        pad_i += 1;
    }
    Ok(out)
}

/// Pure, Lean-verified unpadding: checks exact `u32_be` length and rejects any non-zero padding byte.
pub fn unpad_plaintext_bytes(padded: &[u8]) -> Result<Vec<u8>, u8> {
    if padded.len() < 4 {
        return Err(1);
    }
    let len32 = (((padded[0] as u32) * 256 + (padded[1] as u32)) * 256 + (padded[2] as u32)) * 256
        + (padded[3] as u32);
    let len = len32 as usize;
    if len > padded.len() - 4 {
        return Err(2);
    }
    let end = 4 + len;
    let mut k: usize = end;
    while k < padded.len() {
        if padded[k] != 0u8 {
            return Err(3);
        }
        k += 1;
    }
    let mut out = Vec::new();
    let mut i: usize = 4;
    while i < end {
        out.push(padded[i]);
        i += 1;
    }
    Ok(out)
}

/// Power-of-two bucket padding (`>= 256B`): `u32_be(len) || plaintext || 0x00...`.
pub fn pad_plaintext(plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    pad_plaintext_bytes(plaintext).map_err(|_| anyhow::anyhow!("box payload length overflow"))
}

pub fn unpad_plaintext(padded: &[u8]) -> anyhow::Result<Vec<u8>> {
    unpad_plaintext_bytes(padded).map_err(|code| match code {
        1 => anyhow::anyhow!("truncated padded box payload"),
        2 => anyhow::anyhow!("invalid padded box length"),
        _ => anyhow::anyhow!("non-zero box padding bytes"),
    })
}

/// Pure, Lean-verified tuple-injective AAD with unconditional 1-byte flags for both `pad` and `has_prev`.
pub fn box_aad_bytes(
    group_id: &[u8],
    epoch: u64,
    context: &[u8],
    sender_id: &[u8],
    pad: bool,
    has_prev: bool,
    prev: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::new();
    // "mlsgit-box-v1" (13 bytes)
    aad.push(b'm');
    aad.push(b'l');
    aad.push(b's');
    aad.push(b'g');
    aad.push(b'i');
    aad.push(b't');
    aad.push(b'-');
    aad.push(b'b');
    aad.push(b'o');
    aad.push(b'x');
    aad.push(b'-');
    aad.push(b'v');
    aad.push(b'1');
    write_len_prefixed(&mut aad, group_id);
    aad.push(((epoch >> 56) & 0xff) as u8);
    aad.push(((epoch >> 48) & 0xff) as u8);
    aad.push(((epoch >> 40) & 0xff) as u8);
    aad.push(((epoch >> 32) & 0xff) as u8);
    aad.push(((epoch >> 24) & 0xff) as u8);
    aad.push(((epoch >> 16) & 0xff) as u8);
    aad.push(((epoch >> 8) & 0xff) as u8);
    aad.push((epoch & 0xff) as u8);
    write_len_prefixed(&mut aad, context);
    write_len_prefixed(&mut aad, sender_id);
    aad.push(if pad { 1u8 } else { 0u8 });
    if has_prev {
        aad.push(1u8);
        write_len_prefixed(&mut aad, prev);
    } else {
        aad.push(0u8);
    }
    aad
}

fn valid_prev_hash(s: &str) -> bool {
    s.len() == 64 && crate::seal::is_valid_git_oid_bytes(s.as_bytes())
}

/// Strict tuple-injective AAD with unconditional 1-byte flags for both `pad` and canonical `prev` set.
pub fn box_aad(
    group_id: &[u8], epoch: u64, context: &str, sender_id: &str, pad: bool, prev: &[String],
) -> Vec<u8> {
    if prev.is_empty() {
        box_aad_bytes(group_id, epoch, context.as_bytes(), sender_id.as_bytes(), pad, false, &[])
    } else {
        let joined = prev.join(",");
        box_aad_bytes(group_id, epoch, context.as_bytes(), sender_id.as_bytes(), pad, true, joined.as_bytes())
    }
}

pub fn box_sig_payload(aad: &[u8], nonce: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(25 + aad.len() + nonce.len() + ct.len());
    out.extend_from_slice(b"mlsgit-box-sig-v1");
    write_len_prefixed(&mut out, aad);
    write_len_prefixed(&mut out, nonce);
    write_len_prefixed(&mut out, ct);
    out
}

/// Structurally validate a serialized `BoxEnvelope` without needing decryption keys.
pub fn validate_structure(
    bytes: &[u8], expected_version: u32, expected_group_id: &str, expected_sender_id: Option<&str>,
) -> anyhow::Result<BoxEnvelope> {
    let env: BoxEnvelope = serde_json::from_slice(bytes)
        .map_err(|e| anyhow::anyhow!("not a valid mlsgit box envelope: {e}"))?;
    anyhow::ensure!(bytes == serde_json::to_vec(&env)?, "non-canonical mlsgit box envelope JSON (possible malleability)");
    anyhow::ensure!(env.v == expected_version && env.group_id == expected_group_id, "box envelope version or group_id mismatch");
    if let Some(exp) = expected_sender_id {
        anyhow::ensure!(env.sender_id == exp, "box sender '{}' does not match expected '{exp}'", env.sender_id);
    }
    anyhow::ensure!(
        env.prev.iter().all(|h| valid_prev_hash(h)) && env.prev.windows(2).all(|w| w[0] < w[1]),
        "box envelope prev must be a canonical sorted set of 64-char lowercase SHA-256 hex hashes"
    );
    let (nonce, ct, sig) = (B64.decode(&env.nonce)?, B64.decode(&env.ct)?, B64.decode(&env.sig)?);
    anyhow::ensure!(nonce.len() == NONCE_SIZE && ct.len() >= 16 && sig.len() == 64 && !env.sender_id.is_empty(),
        "malformed mlsgit box envelope fields");
    Ok(env)
}

/// Encrypt, pad, and Ed25519-sign `plaintext` into a JSON `BoxEnvelope` with a canonical `prev` hash set.
#[allow(clippy::too_many_arguments)]
pub fn seal_envelope(
    version: u32, group_id: &[u8], group_id_b64: &str, epoch: u64, epoch_secret: &[u8],
    context: &str, sender_id: &str, prev: &[String], plaintext: &[u8],
    sign_fn: impl FnOnce(&[u8]) -> anyhow::Result<Vec<u8>>,
) -> anyhow::Result<String> {
    let mut parents: Vec<String> = prev.iter().map(|h| h.trim().to_ascii_lowercase()).collect();
    anyhow::ensure!(parents.iter().all(|h| valid_prev_hash(h)), "prev hash must be 64-char SHA-256 hex");
    parents.sort();
    parents.dedup();
    let key = derive_box_key(epoch_secret, group_id, context, sender_id, epoch);
    let aad = box_aad(group_id, epoch, context, sender_id, true, &parents);
    let padded = pad_plaintext(plaintext)?;
    let (nonce, ct) = aead_encrypt(&key, &padded, &aad)?;
    let sig = sign_fn(&box_sig_payload(&aad, &nonce, &ct))?;
    Ok(serde_json::to_string(&BoxEnvelope {
        v: version, group_id: group_id_b64.to_string(), epoch, context: context.to_string(),
        sender_id: sender_id.to_string(), pad: true, prev: parents,
        nonce: B64.encode(nonce), ct: B64.encode(&ct), sig: B64.encode(&sig),
    })?)
}

/// Verify Ed25519 signature over `env` under `sender_sig_key`.
pub fn verify_envelope_sig(env: &BoxEnvelope, group_id: &[u8], sender_sig_key: &[u8]) -> anyhow::Result<bool> {
    let (nonce, ct, sig) = (B64.decode(&env.nonce)?, B64.decode(&env.ct)?, B64.decode(&env.sig)?);
    let aad = box_aad(group_id, env.epoch, &env.context, &env.sender_id, env.pad, &env.prev);
    verify_ed25519(sender_sig_key, &box_sig_payload(&aad, &nonce, &ct), &sig)
}

/// Decrypt and unpad an already signature-verified `BoxEnvelope`.
pub fn decrypt_envelope(env: &BoxEnvelope, group_id: &[u8], epoch_secret: &[u8]) -> anyhow::Result<Vec<u8>> {
    let (nonce, ct) = (B64.decode(&env.nonce)?, B64.decode(&env.ct)?);
    let aad = box_aad(group_id, env.epoch, &env.context, &env.sender_id, env.pad, &env.prev);
    let key = derive_box_key(epoch_secret, group_id, &env.context, &env.sender_id, env.epoch);
    let decrypted = aead_decrypt(&key, &nonce, &ct, &aad)
        .map_err(|_| anyhow::anyhow!("envelope AEAD decryption failed"))?;
    if env.pad { unpad_plaintext(&decrypted) } else { Ok(decrypted) }
}
