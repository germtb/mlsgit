//! Cross the JSON/AEAD boundary left explicit in the extracted translation theorem.
use mlsgit_core::{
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
    use mlsgit_core::policy::{uninherited_block_epochs, validate_outgoing_commit_freshness};
    let blocks = ["base", "edit", "old", "fresh"];
    let parents = [
        vec!["base", "edit", "different"],
        vec!["base", "other", "old"],
    ];
    let new = uninherited_block_epochs(&blocks, &[0, 1, 1, 2], &parents);
    assert_eq!(new, [1, 2]);
    assert!(validate_outgoing_commit_freshness(2, 2, Some(2), &[("x".into(), new)]).is_err());
}
