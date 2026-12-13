//! Pure Layer 3b signed + encrypted envelopes (`mlsgit box` / `unbox`).
//!
//! Zero I/O, zero Git/SQLite/MLS coupling — depends only on `(epoch_secret, group_id, signing_key)`:
//! - Sender-separated HKDF-SHA-256 key (`derive_box_key`)
//! - Power-of-two bucket padding (`>= 256B`)
//! - AES-256-GCM AEAD + strict injective AAD (`pad` + `prev` explicit presence tags)
//! - Encrypt-then-Sign Ed25519 signature over `(aad, nonce, ct)`

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};

use crate::aead::{aead_decrypt, aead_encrypt, derive_box_key, write_len_prefixed, NONCE_SIZE};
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
    pub nonce: String,
    pub ct: String,
    pub sig: String,
}

/// Power-of-two bucket padding (`>= 256B`): `u32_be(len) || plaintext || 0x00...`.
pub fn pad_plaintext(plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let len: u32 = plaintext
        .len()
        .try_into()
        .map_err(|_| anyhow::anyhow!("box payload exceeds u32::MAX"))?;
    let total = plaintext
        .len()
        .checked_add(4)
        .ok_or_else(|| anyhow::anyhow!("box payload length overflow"))?;
    let bucket = total.max(BOX_MIN_BUCKET).next_power_of_two();
    let mut out = vec![0u8; bucket];
    out[..4].copy_from_slice(&len.to_be_bytes());
    out[4..4 + plaintext.len()].copy_from_slice(plaintext);
    Ok(out)
}

pub fn unpad_plaintext(padded: &[u8]) -> anyhow::Result<Vec<u8>> {
    if padded.len() < 4 {
        anyhow::bail!("truncated padded box payload");
    }
    let len = u32::from_be_bytes(padded[..4].try_into().unwrap()) as usize;
    let end = 4usize
        .checked_add(len)
        .filter(|&e| e <= padded.len())
        .ok_or_else(|| anyhow::anyhow!("invalid padded box length"))?;
    if !padded[end..].iter().all(|&b| b == 0) {
        anyhow::bail!("non-zero box padding bytes");
    }
    Ok(padded[4..end].to_vec())
}

/// Strict tuple-injective AAD with unconditional 1-byte flags for both `pad` and `prev`.
pub fn box_aad(
    group_id: &[u8],
    epoch: u64,
    context: &str,
    sender_id: &str,
    pad: bool,
    prev: Option<&str>,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(56 + group_id.len() + context.len() + sender_id.len());
    aad.extend_from_slice(b"mlsgit-box-v1");
    write_len_prefixed(&mut aad, group_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    write_len_prefixed(&mut aad, context.as_bytes());
    write_len_prefixed(&mut aad, sender_id.as_bytes());
    aad.push(u8::from(pad));
    match prev {
        Some(p) => {
            aad.push(1);
            write_len_prefixed(&mut aad, p.as_bytes());
        }
        None => aad.push(0),
    }
    aad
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
    bytes: &[u8],
    expected_version: u32,
    expected_group_id: &str,
    expected_sender_id: Option<&str>,
) -> anyhow::Result<BoxEnvelope> {
    let env: BoxEnvelope = serde_json::from_slice(bytes)
        .map_err(|e| anyhow::anyhow!("not a valid mlsgit box envelope: {}", e))?;
    if env.v != expected_version || env.group_id != expected_group_id {
        anyhow::bail!("box envelope version or group_id mismatch");
    }
    if let Some(exp) = expected_sender_id {
        if env.sender_id != exp {
            anyhow::bail!("box sender '{}' does not match expected '{}'", env.sender_id, exp);
        }
    }
    let nonce = B64.decode(&env.nonce)?;
    let ct = B64.decode(&env.ct)?;
    let sig = B64.decode(&env.sig)?;
    if nonce.len() != NONCE_SIZE || ct.len() < 16 || sig.len() != 64 || env.sender_id.is_empty() {
        anyhow::bail!("malformed mlsgit box envelope fields");
    }
    Ok(env)
}

/// Encrypt, pad, and Ed25519-sign `plaintext` into a JSON `BoxEnvelope`.
#[allow(clippy::too_many_arguments)]
pub fn seal_envelope(
    version: u32,
    group_id: &[u8],
    group_id_b64: &str,
    epoch: u64,
    epoch_secret: &[u8],
    context: &str,
    sender_id: &str,
    prev: Option<&str>,
    plaintext: &[u8],
    sign_fn: impl FnOnce(&[u8]) -> anyhow::Result<Vec<u8>>,
) -> anyhow::Result<String> {
    let key = derive_box_key(epoch_secret, group_id, context, sender_id, epoch);
    let aad = box_aad(group_id, epoch, context, sender_id, true, prev);
    let padded = pad_plaintext(plaintext)?;
    let (nonce, ct) = aead_encrypt(&key, &padded, &aad)?;
    let sig = sign_fn(&box_sig_payload(&aad, &nonce, &ct))?;
    Ok(serde_json::to_string(&BoxEnvelope {
        v: version,
        group_id: group_id_b64.to_string(),
        epoch,
        context: context.to_string(),
        sender_id: sender_id.to_string(),
        pad: true,
        prev: prev.map(ToString::to_string),
        nonce: B64.encode(nonce),
        ct: B64.encode(&ct),
        sig: B64.encode(&sig),
    })?)
}

/// Verify Ed25519 signature over `env` under `sender_sig_key`.
pub fn verify_envelope_sig(env: &BoxEnvelope, group_id: &[u8], sender_sig_key: &[u8]) -> anyhow::Result<bool> {
    let nonce = B64.decode(&env.nonce)?;
    let ct = B64.decode(&env.ct)?;
    let sig = B64.decode(&env.sig)?;
    let aad = box_aad(group_id, env.epoch, &env.context, &env.sender_id, env.pad, env.prev.as_deref());
    verify_ed25519(sender_sig_key, &box_sig_payload(&aad, &nonce, &ct), &sig)
}

/// Decrypt and unpad an already signature-verified `BoxEnvelope`.
pub fn decrypt_envelope(env: &BoxEnvelope, group_id: &[u8], epoch_secret: &[u8]) -> anyhow::Result<Vec<u8>> {
    let nonce = B64.decode(&env.nonce)?;
    let ct = B64.decode(&env.ct)?;
    let aad = box_aad(group_id, env.epoch, &env.context, &env.sender_id, env.pad, env.prev.as_deref());
    let key = derive_box_key(epoch_secret, group_id, &env.context, &env.sender_id, env.epoch);
    let decrypted = aead_decrypt(&key, &nonce, &ct, &aad)
        .map_err(|_| anyhow::anyhow!("envelope AEAD decryption failed"))?;
    if env.pad { unpad_plaintext(&decrypted) } else { Ok(decrypted) }
}
