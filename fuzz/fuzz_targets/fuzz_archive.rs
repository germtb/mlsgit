#![no_main]
use libfuzzer_sys::fuzz_target;
use mlsgit_core::archive::EpochKeyArchive;
use mlsgit_core::crypto::{aead_encrypt, derive_archive_key, write_len_prefixed};

fuzz_target!(|data: &[u8]| {
    let gid = b"0123456789abcdef";
    let secret = [0x33u8; 32];

    // 1. Fuzz raw archive bytes (header + decrypt).
    let _ = EpochKeyArchive::header_epoch(data);
    let _ = EpochKeyArchive::decrypt(data, gid, 0, &secret);

    // 2. Wrap fuzzed bytes in valid AEAD so libFuzzer reaches inner JSON archive parsing.
    let key = derive_archive_key(&secret, gid, 1);
    let mut aad = Vec::from(&b"mlsgit-archive-v1"[..]);
    write_len_prefixed(&mut aad, gid);
    aad.extend_from_slice(&1u64.to_be_bytes());
    if let Ok((nonce, ct)) = aead_encrypt(&key, data, &aad) {
        let mut framed = Vec::with_capacity(8 + 12 + ct.len());
        framed.extend_from_slice(&1u64.to_be_bytes());
        framed.extend_from_slice(&nonce);
        framed.extend_from_slice(&ct);
        let _ = EpochKeyArchive::decrypt(&framed, gid, 1, &secret);
    }
});
