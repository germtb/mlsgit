#![no_main]
use libfuzzer_sys::fuzz_target;
use mlsgit_core::delta;

fuzz_target!(|data: &[u8]| {
    let gid = b"0123456789abcdef";
    let secret = [0x42u8; 32];
    let lookup = |_: u64| Ok(secret.to_vec());

    // 1. Fuzz raw ciphertext structural & decrypt paths.
    let _ = delta::validate_ciphertext_structure(data, "f.txt");
    let _ = delta::decrypt_chain(data, &lookup, gid, "f.txt");
    let _ = delta::peek_path(data);

    // 2. Split fuzz input into (base, delta_json) to fuzz inner edit-op decoder & applier directly.
    if data.len() >= 2 {
        let split = (data[0] as usize) % data.len();
        let (base, delta_json) = data.split_at(split);
        let _ = delta::apply_ops_json(base, delta_json);

        // 3. Fuzz exact roundtrip invariant on valid UTF-8 pairs.
        if let (Ok(a), Ok(b)) = (std::str::from_utf8(base), std::str::from_utf8(delta_json)) {
            let ops = delta::compute_ops(a, b);
            let out = delta::apply_ops(a.as_bytes(), &ops).expect("exact ops must apply");
            assert_eq!(out, b.as_bytes());
        }
    }
});
