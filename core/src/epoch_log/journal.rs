//! Append-only, epoch-bound slots. The publication index never holds decryption keys.
use super::{Engine, MlsGitPaths, StorageKey, B64};

const SECRETS_JOURNAL_MAGIC: &[u8; 5] = b"MLSK1";
const SECRETS_JOURNAL_AAD: &[u8] = b"mlsgit-epoch-secrets-v1";

fn secrets_journal_path(paths: &MlsGitPaths) -> std::path::PathBuf {
    paths.state_dir().join("epoch_secrets.enc")
}

fn legacy_journal(
    paths: &MlsGitPaths,
    sk: &StorageKey,
) -> anyhow::Result<std::collections::BTreeMap<u64, Vec<u8>>> {
    let p = secrets_journal_path(paths);
    if !p.try_exists()? {
        return Ok(std::collections::BTreeMap::new());
    }
    let raw = std::fs::read(&p)?;
    if raw.len() < 5 + 12 + 16 || &raw[..5] != SECRETS_JOURNAL_MAGIC {
        anyhow::bail!("corrupted epoch_secrets.enc header");
    }
    let pt = crate::aead::aead_siv_decrypt(sk, &raw[5..17], &raw[17..], SECRETS_JOURNAL_AAD)
        .map_err(|_| {
            anyhow::anyhow!("failed to decrypt epoch_secrets.enc (wrong storage key or corruption)")
        })?;
    let encoded: std::collections::BTreeMap<u64, String> = serde_json::from_slice(&pt)?;
    let mut out = std::collections::BTreeMap::new();
    for (ep, b64) in encoded {
        let bytes = B64.decode(b64.trim())?;
        out.insert(ep, bytes);
    }
    Ok(out)
}

fn slots(paths: &MlsGitPaths) -> std::path::PathBuf {
    paths.state_dir().join("epoch_secrets.d")
}

fn slot_aad(epoch: u64) -> Vec<u8> {
    [b"mlsgit-epoch-secret-v2\0".as_slice(), &epoch.to_be_bytes()].concat()
}

pub(crate) fn journal_secret(
    paths: &MlsGitPaths,
    sk: &StorageKey,
    epoch: u64,
) -> anyhow::Result<Option<Vec<u8>>> {
    let raw = match std::fs::read(slots(paths).join(epoch.to_string())) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    anyhow::ensure!(
        raw.len() == 12 + 32 + 16,
        "invalid epoch secret slot {epoch}"
    );
    Ok(Some(crate::aead::aead_siv_decrypt(
        sk,
        &raw[..12],
        &raw[12..],
        &slot_aad(epoch),
    )?))
}

/// Exhaustive reads are for recovery, cold reconstruction and export only.
pub fn load_epoch_secrets_journal(
    paths: &MlsGitPaths,
    sk: &StorageKey,
) -> anyhow::Result<std::collections::BTreeMap<u64, Vec<u8>>> {
    let mut all = legacy_journal(paths, sk)?;
    let dir = slots(paths);
    if dir.try_exists()? {
        for entry in std::fs::read_dir(dir)? {
            let name = entry?.file_name();
            let name = name
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("invalid journal slot"))?;
            if name.starts_with(".mlsgit-") && name.ends_with(".tmp") {
                continue;
            }
            let epoch: u64 = name.parse()?;
            let secret = journal_secret(paths, sk, epoch)?
                .ok_or_else(|| anyhow::anyhow!("missing journal slot {epoch}"))?;
            anyhow::ensure!(
                name == epoch.to_string()
                    && all
                        .insert(epoch, secret.clone())
                        .is_none_or(|old| old == secret),
                "conflicting journal slot {epoch}"
            );
        }
    }
    Ok(all)
}

/// Caller holds sync.lock. Never replace a previously durable secret with a different one.
pub fn persist_epoch_secrets_journal(
    paths: &MlsGitPaths,
    sk: &StorageKey,
    additions: &std::collections::BTreeMap<u64, Vec<u8>>,
) -> anyhow::Result<()> {
    let legacy = legacy_journal(paths, sk)?;
    let dir = slots(paths);
    for (&epoch, secret) in legacy.iter().chain(additions) {
        anyhow::ensure!(secret.len() == 32, "invalid epoch secret");
        let path = dir.join(epoch.to_string());
        if let Some(old) = journal_secret(paths, sk, epoch)? {
            anyhow::ensure!(&old == secret, "conflicting journal slot {epoch}");
            crate::paths::sync_parent(&path)?;
        } else {
            let (nonce, ct) = crate::aead::aead_siv_encrypt(sk, secret, &slot_aad(epoch))?;
            crate::paths::write_file_0600(&path, &[nonce.as_slice(), &ct].concat())?;
        }
    }
    if !legacy.is_empty() {
        crate::paths::remove_durable(&secrets_journal_path(paths))?;
    }
    Ok(())
}

#[test]
fn migration_survives_interruption_and_slots_cannot_be_swapped() -> anyhow::Result<()> {
    use std::collections::BTreeMap;
    let tmp = tempfile::tempdir()?;
    let paths = MlsGitPaths::new(tmp.path());
    let key = StorageKey::new([9; 32]);
    let first = vec![1; 32];
    let second = vec![2; 32];
    persist_epoch_secrets_journal(&paths, &key, &BTreeMap::from([(0, first.clone())]))?;
    // Simulate death after copying only the first old slot.
    let pt = serde_json::to_vec(&BTreeMap::from([
        (0, B64.encode(&first)),
        (1, B64.encode(&second)),
    ]))?;
    let (nonce, ct) = crate::aead::aead_siv_encrypt(&key, &pt, SECRETS_JOURNAL_AAD)?;
    std::fs::write(
        secrets_journal_path(&paths),
        [&SECRETS_JOURNAL_MAGIC[..], &nonce, &ct].concat(),
    )?;
    persist_epoch_secrets_journal(&paths, &key, &BTreeMap::new())?;
    assert!(!secrets_journal_path(&paths).exists());
    assert_eq!(
        load_epoch_secrets_journal(&paths, &key)?,
        BTreeMap::from([(0, first), (1, second.clone())])
    );
    assert!(persist_epoch_secrets_journal(&paths, &key, &BTreeMap::from([(0, second)])).is_err());
    std::fs::copy(slots(&paths).join("0"), slots(&paths).join("1"))?;
    assert!(journal_secret(&paths, &key, 1).is_err());
    assert!(load_epoch_secrets_journal(&paths, &key).is_err());
    Ok(())
}
