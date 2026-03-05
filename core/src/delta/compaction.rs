use super::pipeline::{decrypt_chain, encrypt_base_block};

/// Compact a delta chain by decrypting it fully and re-encrypting as a single base block.
pub fn compact(
    ciphertext: &str,
    get_epoch_secret: &dyn Fn(u64) -> anyhow::Result<Vec<u8>>,
    new_epoch_secret: &[u8],
    file_path: &str,
    new_epoch: u64,
    author: &str,
) -> anyhow::Result<String> {
    let plaintext = decrypt_chain(ciphertext, get_epoch_secret, file_path)?;
    encrypt_base_block(
        plaintext.as_bytes(),
        new_epoch_secret,
        file_path,
        new_epoch,
        author,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delta::differ;
    use crate::delta::pipeline::{count_deltas, encrypt_delta};

    #[test]
    fn test_compact_chain() {
        let secret = b"test-epoch-secret-32bytes!!!!!!!";

        // Build a chain with 3 deltas
        let mut ct =
            encrypt_base_block(b"v1", secret, "f.txt", 0, "alice").unwrap();
        for i in 1..=3 {
            let old = format!("v{}", i);
            let new = format!("v{}", i + 1);
            let delta = differ::compute_delta(&old, &new);
            ct = encrypt_delta(&delta, secret, "f.txt", 0, i, "alice", &ct).unwrap();
        }
        assert_eq!(count_deltas(&ct), 3);

        // Compact
        let compacted = compact(
            &ct,
            &|_| Ok(secret.to_vec()),
            secret,
            "f.txt",
            1,
            "alice",
        )
        .unwrap();

        assert_eq!(count_deltas(&compacted), 0);

        // Verify content
        let result = crate::delta::pipeline::decrypt_chain(
            &compacted,
            &|_| Ok(secret.to_vec()),
            "f.txt",
        )
        .unwrap();
        assert_eq!(result, "v4");
    }
}
