use proptest::prelude::*;

use mlsgit_core::config::DELTA_SEPARATOR;
use mlsgit_tcb::seal::{
    compute_leaf_with_mode, compute_merkle_root, parse_git_commit, seal_payload_v3, CommitSeal, LeafKind,
};
use mlsgit_tcb::delta;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Arbitrary bytes passed to `parse_git_commit` or `from_pgp_armor` must never panic.
    #[test]
    fn parsers_never_panic_on_arbitrary_input(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = parse_git_commit(&raw);
        if let Ok(s) = std::str::from_utf8(&raw) {
            let _ = CommitSeal::from_pgp_armor(s);
        }
    }

    /// Arbitrary commit messages (including fake `gpgsig `, `tree `, `parent ` lines in body)
    /// must round-trip cleanly with `gpgsig == None` and byte-identical `unsigned_payload`.
    #[test]
    fn parse_git_commit_ignores_body_header_spoofing(body in ".*") {
        let oid = "0123456789abcdef0123456789abcdef01234567";
        let raw = format!(
            "tree {oid}\nauthor a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\n\n{body}"
        );
        let parsed = parse_git_commit(raw.as_bytes()).unwrap();
        prop_assert_eq!(parsed.tree, oid);
        prop_assert!(parsed.gpgsig.is_none());
        prop_assert_eq!(parsed.unsigned_payload, raw.as_bytes());
    }

    /// CommitSeal armor round-trips cleanly and rejects any non-whitespace trailing garbage.
    #[test]
    fn commit_seal_armor_roundtrip_and_rejects_trailing_junk(
        author in "[a-z0-9]{4,32}",
        root in "[a-f0-9]{64}",
        epoch in 0u64..1000,
        junk in "[a-zA-Z0-9]{1,32}",
    ) {
        let seal = CommitSeal {
            v: 1,
            group_id: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
            epoch,
            author_id: author,
            parents: vec!["0123456789abcdef0123456789abcdef01234567".into()],
            file_count: 3,
            root_hash: root,
            sig: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==".into(),
        };
        let armor = seal.to_pgp_armor().unwrap();
        let decoded = CommitSeal::from_pgp_armor(&armor).unwrap();
        prop_assert_eq!(decoded.author_id, seal.author_id);
        prop_assert_eq!(decoded.root_hash, seal.root_hash);
        prop_assert_eq!(decoded.epoch, seal.epoch);

        let with_junk = format!("{armor}{junk}\n");
        prop_assert!(CommitSeal::from_pgp_armor(&with_junk).is_err());

        // Non-canonical armor (extra blank line / re-wrapped base64 / JSON whitespace) MUST be rejected!
        let extra_blank = armor.replace("\n\n", "\n\n\n");
        prop_assert!(CommitSeal::from_pgp_armor(&extra_blank).is_err());
        let leading_space = format!(" {armor}");
        prop_assert!(CommitSeal::from_pgp_armor(&leading_space).is_err());

        // Trailing blank continuation line in Git `gpgsig` header MUST be rejected by `parse_git_commit`!
        let oid = "0123456789abcdef0123456789abcdef01234567";
        let indented = armor.trim_end_matches('\n').replace('\n', "\n ");
        let malleable_commit = format!(
            "tree {oid}\nauthor a <a@a> 0 +0000\ncommitter a <a@a> 0 +0000\ngpgsig {indented}\n \n\nmsg\n"
        );
        prop_assert!(parse_git_commit(malleable_commit.as_bytes()).is_err());
    }

    /// Any UTF-8 text or raw binary payload round-trips through `encrypt_full` / `decrypt_chain`,
    /// and swapping path, group_id, or flipping any ciphertext byte fails AEAD decryption.
    #[test]
    fn encrypt_full_roundtrip_and_tamper_resistance(
        data in proptest::collection::vec(any::<u8>(), 0..512),
        gid in proptest::collection::vec(any::<u8>(), 16..=16),
        secret in proptest::collection::vec(any::<u8>(), 32..=32),
        path in "[a-z0-9_/]{1,32}\\.[a-z]{1,4}",
        epoch in 0u64..100,
    ) {
        let ct = delta::encrypt_full(&data, &secret, &gid, &path, epoch).unwrap();
        let lookup = |e: u64| if e == epoch { Ok(secret.clone()) } else { anyhow::bail!("bad") };

        let dec = delta::decrypt_chain(ct.as_bytes(), &lookup, &gid, &path).unwrap();
        prop_assert_eq!(dec, data);

        // Path swap fails closed.
        let other_path = format!("alt/{path}");
        prop_assert!(delta::decrypt_chain(ct.as_bytes(), &lookup, &gid, &other_path).is_err());

        // Group ID swap fails closed.
        let mut other_gid = gid.clone();
        other_gid[0] ^= 0xff;
        prop_assert!(delta::decrypt_chain(ct.as_bytes(), &lookup, &other_gid, &path).is_err());

        // Single byte flip in ciphertext string fails closed.
        let mut flipped = ct.into_bytes();
        let mid = flipped.len() / 2;
        flipped[mid] = if flipped[mid] == b'A' { b'B' } else { b'A' };
        prop_assert!(delta::decrypt_chain(&flipped, &lookup, &gid, &path).is_err());
    }

    /// Multi-step UTF-8 delta chains round-trip accurately and reject delta reordering.
    #[test]
    fn delta_chain_roundtrip_and_rejects_reordering(
        v0 in "[a-zA-Z0-9 \n]{0,80}",
        v1 in "[a-zA-Z0-9 \n]{0,80}",
        v2 in "[a-zA-Z0-9 \n]{0,80}",
    ) {
        let gid = b"01234567\0\0abcdef"; // includes NUL bytes to exercise length-prefixed framing
        let s0 = [0x11u8; 32];
        let lookup = |_: u64| Ok(s0.to_vec());

        let ct0 = delta::encrypt_full(v0.as_bytes(), &s0, gid, "f.txt", 0).unwrap();
        let ct1 = delta::encrypt_delta(&v0, &v1, &ct0, &s0, gid, "f.txt", 0, 1).unwrap();
        let ct2 = delta::encrypt_delta(&v1, &v2, &ct1, &s0, gid, "f.txt", 0, 2).unwrap();

        let dec = delta::decrypt_chain(ct2.as_bytes(), &lookup, gid, "f.txt").unwrap();
        prop_assert_eq!(dec, v2.as_bytes());

        // Swapping delta 1 and delta 2 MUST fail sequence/AAD verification.
        let parts: Vec<&str> = ct2.split(DELTA_SEPARATOR).collect();
        let reordered = format!("{}{sep}{}{sep}{}", parts[0], parts[2], parts[1], sep = DELTA_SEPARATOR);
        prop_assert!(delta::decrypt_chain(reordered.as_bytes(), &lookup, gid, "f.txt").is_err());
    }

    /// Backward key ladder (`prev_key.enc`) rejects any single-bit tamper, wrong epoch, or wrong prev authenticator.
    #[test]
    fn prev_key_ladder_roundtrip_and_tamper_resistance(
        gid in proptest::collection::vec(any::<u8>(), 16..=16),
        prev_auth in proptest::collection::vec(any::<u8>(), 32..=32),
        prev_secret in proptest::collection::vec(any::<u8>(), 32..=32),
        cur_secret in proptest::collection::vec(any::<u8>(), 32..=32),
        epoch in 1u64..1000,
    ) {
        let mut enc = mlsgit_tcb::archive::wrap_prev_epoch_secret(
            &gid, epoch, &prev_auth, &cur_secret, &prev_secret,
        ).unwrap();
        let dec = mlsgit_tcb::archive::unwrap_prev_epoch_secret(
            &enc, &gid, epoch, &prev_auth, &cur_secret,
        ).unwrap();
        prop_assert_eq!(dec, prev_secret);
        prop_assert!(mlsgit_tcb::archive::unwrap_prev_epoch_secret(
            &enc, &gid, epoch + 1, &prev_auth, &cur_secret,
        ).is_err());

        let mut bad_auth = prev_auth.clone();
        bad_auth[0] ^= 0xff;
        prop_assert!(mlsgit_tcb::archive::unwrap_prev_epoch_secret(
            &enc, &gid, epoch, &bad_auth, &cur_secret,
        ).is_err());

        let last = enc.len() - 1;
        enc[last] ^= 0x01;
        prop_assert!(mlsgit_tcb::archive::unwrap_prev_epoch_secret(
            &enc, &gid, epoch, &prev_auth, &cur_secret,
        ).is_err());
    }

    /// Length-prefixed `seal_payload` is collision-free across boundary shifts (e.g., group_id vs author_id).
    #[test]
    fn seal_payload_and_merkle_domain_separation(
        a in proptest::collection::vec(any::<u8>(), 1..16),
        b in "[a-z0-9]{1,16}",
        blob in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        // File vs Meta leaf with identical path & blob MUST produce distinct roots.
        let r_file = compute_merkle_root(vec![compute_leaf_with_mode(LeafKind::File, "100644", &b, &blob)]);
        let r_meta = compute_merkle_root(vec![compute_leaf_with_mode(LeafKind::Meta, "100644", &b, &blob)]);
        prop_assert_ne!(r_file, r_meta);

        // Moving one byte from group_id into author_id changes seal_payload thanks to length prefixing.
        let mut a_short = a.clone();
        let moved = a_short.pop().unwrap();
        if let Ok(ch) = std::str::from_utf8(&[moved]) {
            let b_long = format!("{ch}{b}");
            let p1 = seal_payload_v3(1, &a, 1, &b, &[], 0, "root", b"commit");
            let p2 = seal_payload_v3(1, &a_short, 1, &b_long, &[], 0, "root", b"commit");
            prop_assert_ne!(p1, p2);
        }
    }
}
