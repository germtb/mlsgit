//! Cross the JSON/AEAD boundary left explicit in the extracted translation theorem.
use mlsgit_tcb::{
    delta::{self, EditOp},
    protocol::{archive_offset, valid_translation},
};

#[test]
fn reject_valid_scripts_for_the_wrong_target() {
    let old = b"abc";
    let intended = b"abd";
    let ops = [
        EditOp::Equal(2),
        EditOp::Delete(1),
        EditOp::Insert("d".into()),
    ];
    assert!(valid_translation(old, &ops, intended));
    assert!(!valid_translation(old, &[EditOp::Equal(3)], intended));
    assert!(!valid_translation(old, &ops[..1], b"ab"));
    assert!(!valid_translation(
        old,
        &[EditOp::Equal(usize::MAX)],
        intended
    ));
}

#[test]
fn wire_roundtrip_across_diff_modes_compaction_and_epoch_changes() -> anyhow::Result<()> {
    let gid = [7; 16];
    let large = "x\n".repeat(131_073);
    let versions = [
        "".to_string(),
        "🌍\0\r\n".into(),
        large.clone(),
        format!("{large}新\n"),
        "end".into(),
    ];
    let keys: Vec<u8> = (0..versions.len() as u8).flat_map(|i| [i; 32]).collect();
    let key = |e| {
        let i = archive_offset(keys.len(), e).ok_or_else(|| anyhow::anyhow!("missing key"))?;
        Ok(keys[i..i + 32].to_vec())
    };
    let mut chain = String::new();
    for (i, text) in versions.iter().enumerate() {
        let epoch = i as u64;
        let full = delta::encrypt_full(text.as_bytes(), &key(epoch)?, &gid, "x", epoch)?;
        chain = if i == 0 {
            full.clone()
        } else {
            delta::encrypt_delta(
                &versions[i - 1],
                text,
                &chain,
                &key(epoch)?,
                &gid,
                "x",
                epoch,
                delta::count_deltas(&chain) as u64 + 1,
            )?
        };
        for raw in [&chain, &full] {
            assert_eq!(
                delta::decrypt_chain(raw.as_bytes(), &key, &gid, "x")?,
                text.as_bytes()
            );
        }
        if i == 3 {
            assert!(delta::count_deltas(&chain) > 0);
            let missing = |ep| {
                anyhow::ensure!(ep != 2, "missing key");
                key(ep)
            };
            assert!(delta::decrypt_chain(chain.as_bytes(), &missing, &gid, "x").is_err());
        }
    }
    assert!(archive_offset(keys.len(), u64::MAX).is_none());
    assert!(archive_offset(keys.len() - 1, 0).is_none());
    Ok(())
}

#[test]
fn a_merge_cannot_stitch_inheritance_from_different_parents() {
    let mut changes = mlsgit_core::policy::Outgoing::default();
    let blocks = ["base", "edit", "old", "fresh"];
    let parents = [
        vec!["base", "edit", "different"],
        vec!["base", "other", "old"],
    ];
    changes.add("x", &blocks, &[0, 1, 1, 2], &parents).unwrap();
    assert!(changes.check(2, 2, 2).is_err());
}

#[test]
fn write_paths_agree_on_size_limit() -> anyhow::Result<()> {
    let key = [9u8; 32];
    let gid = [3u8; 16];
    let read = |_: u64| Ok(key.to_vec());
    // Boundary text sizes including char/line-diff cutoff and exact 64 MiB - 4 write cap.
    for len in [0usize, 1, 255, 256, 257, 256 * 1024, 256 * 1024 + 1] {
        let text = "a".repeat(len);
        let full = delta::encrypt_full(text.as_bytes(), &key, &gid, "f", 0)?;
        delta::check_wire_size(full.len(), "f")?;
        assert_eq!(
            delta::decrypt_chain(full.as_bytes(), &read, &gid, "f")?,
            text.as_bytes()
        );
        let next = format!("{text}b");
        let d = delta::encrypt_delta(&text, &next, &full, &key, &gid, "f", 0, 1)?;
        delta::check_wire_size(d.len(), "f")?;
        assert_eq!(
            delta::decrypt_chain(d.as_bytes(), &read, &gid, "f")?,
            next.as_bytes()
        );
    }
    let mut at_limit = "a".repeat(delta::MAX_FULL_BYTES - 1);
    at_limit.push('\n');
    let full = delta::encrypt_full(at_limit.as_bytes(), &key, &gid, "f", 0)?;
    delta::check_wire_size(full.len(), "f")?;
    let prev = "a".repeat(delta::MAX_FULL_BYTES - 3) + "\n";
    let d = delta::encrypt_delta(&prev, &at_limit, &full, &key, &gid, "f", 0, 1)?;
    delta::check_wire_size(d.len(), "f")?;
    let over = format!("{at_limit}x");
    assert!(delta::encrypt_full(over.as_bytes(), &key, &gid, "f", 0).is_err());
    assert!(delta::encrypt_delta(&at_limit, &over, &full, &key, &gid, "f", 0, 1).is_err());
    Ok(())
}
