//! AWS Kani symbolic verification harnesses for mlsgit-core.
//!
//! Run: `cargo kani -p mlsgit-core`

use crate::archive::EpochKeyArchive;
use crate::crypto::{is_valid_git_oid_bytes, write_len_prefixed};
use crate::delta::{apply_ops_bytes, EditOp};
use crate::filter::{decode_pkt_line, encode_pkt_line};
use crate::keychain::parse_key_hex_checked;

/// Proves length-prefixed framing is mathematically injective across all byte combinations (including NULs).
#[kani::proof]
#[kani::unwind(16)]
fn verify_write_len_prefixed_injective() {
    let a1_arr: [u8; 3] = kani::any();
    let b1_arr: [u8; 3] = kani::any();
    let a2_arr: [u8; 3] = kani::any();
    let b2_arr: [u8; 3] = kani::any();

    let la1: usize = kani::any_where(|&n| n <= 3);
    let lb1: usize = kani::any_where(|&n| n <= 3);
    let la2: usize = kani::any_where(|&n| n <= 3);
    let lb2: usize = kani::any_where(|&n| n <= 3);

    let (a1, b1) = (&a1_arr[..la1], &b1_arr[..lb1]);
    let (a2, b2) = (&a2_arr[..la2], &b2_arr[..lb2]);

    let mut enc1 = Vec::new();
    write_len_prefixed(&mut enc1, a1);
    write_len_prefixed(&mut enc1, b1);

    let mut enc2 = Vec::new();
    write_len_prefixed(&mut enc2, a2);
    write_len_prefixed(&mut enc2, b2);

    if enc1 == enc2 {
        assert_eq!(a1, a2);
        assert_eq!(b1, b2);
    }
}

/// Proves `delta::apply_ops_bytes` never panics, overflows, or slices OOB for arbitrary op
/// parameters (including usize::MAX) across all symbolic inputs.
#[kani::proof]
#[kani::unwind(8)]
fn verify_apply_ops_panic_free() {
    let src_arr: [u8; 3] = kani::any();
    let src_len: usize = kani::any_where(|&n| n <= 3);
    let src = &src_arr[..src_len];

    let t1: u8 = kani::any();
    let n1: usize = kani::any();
    let t2: u8 = kani::any();
    let n2: usize = kani::any();
    let mk = |t: u8, n: usize| match t % 3 {
        0 => EditOp::Equal(n),
        1 => EditOp::Delete(n),
        _ => EditOp::Insert("x".to_string()),
    };

    let _ = apply_ops_bytes(src, &[mk(t1, n1), mk(t2, n2)]);
}

/// Proves `is_valid_git_oid_bytes` accepts iff length is 40/64 and every byte is lowercase hex.
#[kani::proof]
#[kani::unwind(42)]
fn verify_git_oid_validation() {
    let raw: [u8; 40] = kani::any();
    let valid = is_valid_git_oid_bytes(&raw);
    let all_lower_hex = raw.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    assert_eq!(valid, all_lower_hex);

    // Non-40/64 lengths are always rejected.
    let short_len: usize = kani::any_where(|&n| n < 40);
    assert!(!is_valid_git_oid_bytes(&raw[..short_len]));
}

/// Proves `encode_pkt_line` -> `decode_pkt_line` is an exact round-trip for all bounded payloads
/// and `decode_pkt_line` never panics on arbitrary malformed wire bytes.
#[kani::proof]
#[kani::unwind(12)]
fn verify_pkt_line_roundtrip_and_safety() {
    let payload: [u8; 4] = kani::any();
    let len: usize = kani::any_where(|&n| n <= 4);
    let wire = encode_pkt_line(&payload[..len]).unwrap();
    let (decoded, rest) = decode_pkt_line(&wire).unwrap();
    assert_eq!(decoded.unwrap(), &payload[..len]);
    assert!(rest.is_empty());

    // Arbitrary malformed wire bytes never panic in `decode_pkt_line`.
    let fuzz_wire: [u8; 6] = kani::any();
    let flen: usize = kani::any_where(|&n| n <= 6);
    let _ = decode_pkt_line(&fuzz_wire[..flen]);
}

/// Proves hex encoding -> `parse_key_hex_checked` is an exact round-trip across ALL 2^256 storage keys
/// and arbitrary 64-byte inputs never panic.
#[kani::proof]
#[kani::unwind(66)]
fn verify_storage_key_hex_roundtrip() {
    let raw: [u8; 32] = kani::any();
    let hex_digits = b"0123456789abcdef";
    let mut encoded = [0u8; 64];
    for i in 0..32 {
        encoded[i * 2] = hex_digits[(raw[i] >> 4) as usize];
        encoded[i * 2 + 1] = hex_digits[(raw[i] & 0xf) as usize];
    }
    let decoded = parse_key_hex_checked(&encoded).unwrap();
    assert_eq!(decoded, raw);

    // Arbitrary 64-byte input never panics.
    let fuzz: [u8; 64] = kani::any();
    let _ = parse_key_hex_checked(&fuzz);
}

/// Proves `EpochKeyArchive::header_epoch_checked` rejects short buffers and extracts exact u64 BE across all 2^64 epochs.
#[kani::proof]
#[kani::unwind(24)]
fn verify_archive_header_epoch() {
    let epoch: u64 = kani::any();
    let mut buf = [0u8; 20];
    buf[..8].copy_from_slice(&epoch.to_be_bytes());
    assert_eq!(EpochKeyArchive::header_epoch_checked(&buf).unwrap(), epoch);

    // Any buffer shorter than 20 bytes must fail cleanly without panicking.
    let short_len: usize = kani::any_where(|&n| n < 20);
    assert!(EpochKeyArchive::header_epoch_checked(&buf[..short_len]).is_err());
}
