//! Append-only, epoch-bound slots. The publication index never holds decryption keys.
use super::{Engine, MlsGitPaths, StorageKey, B64};
use anyhow::{ensure, Result};
use rusqlite::{Connection, OptionalExtension};
type Keys = std::collections::BTreeMap<u64, Vec<u8>>;

const SECRETS_JOURNAL_MAGIC: &[u8; 5] = b"MLSK1";
const SECRETS_JOURNAL_AAD: &[u8] = b"mlsgit-epoch-secrets-v1";

fn secrets_journal_path(paths: &MlsGitPaths) -> std::path::PathBuf {
    paths.state_dir().join("epoch_secrets.enc")
}

fn legacy_journal(paths: &MlsGitPaths, sk: &StorageKey) -> Result<Keys> {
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
    encoded.into_iter().map(|(ep, s)| Ok((ep, B64.decode(s.trim())?))).collect()
}

fn slots(paths: &MlsGitPaths) -> std::path::PathBuf {
    paths.state_dir().join("epoch_secrets.d")
}

fn slot_aad(epoch: u64) -> Vec<u8> {
    [b"mlsgit-epoch-secret-v2\0".as_slice(), &epoch.to_be_bytes()].concat()
}

fn open(dir: &std::path::Path, write: bool) -> Result<Option<Connection>> {
    let file = dir.join("batch.sqlite");
    if !file.try_exists()? {
        if !write { return Ok(None); }
        crate::paths::write_file_0600(&file, &[])?;
    }
    let db = Connection::open_with_flags(file, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=EXTRA; PRAGMA journal_mode=DELETE;
        CREATE TABLE IF NOT EXISTS slots(epoch INTEGER PRIMARY KEY, sealed BLOB NOT NULL);")?;
    Ok(Some(db))
}

fn decrypt(sk: &StorageKey, epoch: u64, raw: &[u8]) -> Result<Vec<u8>> {
    ensure!(raw.len() == 60, "invalid epoch secret slot {epoch}");
    crate::aead::aead_siv_decrypt(sk, &raw[..12], &raw[12..], &slot_aad(epoch))
}

fn read(dir: &std::path::Path, db: Option<&Connection>, sk: &StorageKey, epoch: u64) -> Result<Option<Vec<u8>>> {
    let raw = match std::fs::read(dir.join(epoch.to_string())) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let Some(db) = db else {return Ok(None)};
            let Some(raw) = db.prepare_cached("SELECT sealed FROM slots WHERE epoch=?")?
                .query_row([epoch], |r| r.get(0)).optional()? else {return Ok(None)};
            raw
        }
        Err(e) => return Err(e.into()),
    };
    Ok(Some(decrypt(sk, epoch, &raw)?))
}

pub(crate) fn journal_secret(paths: &MlsGitPaths, sk: &StorageKey, epoch: u64) -> Result<Option<Vec<u8>>> {
    let dir = slots(paths);
    let db = if dir.join(epoch.to_string()).try_exists()? { None } else { open(&dir, false)? };
    read(&dir, db.as_ref(), sk, epoch)
}

pub fn load_epoch_secrets_journal(paths: &MlsGitPaths, sk: &StorageKey) -> Result<Keys> {
    let mut all = legacy_journal(paths, sk)?;
    let dir = slots(paths);
    if !dir.try_exists()? {return Ok(all)}
    let mut add = |epoch, raw: Vec<u8>| -> Result<()> {
        let secret = decrypt(sk, epoch, &raw)?;
        ensure!(all.insert(epoch, secret.clone()).is_none_or(|old| old == secret), "conflicting journal slot {epoch}");
        Ok(())
    };
    if let Some(db) = open(&dir, false)? {
        let mut query = db.prepare("SELECT epoch,sealed FROM slots")?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {add(row.get(0)?, row.get(1)?)?;}
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| anyhow::anyhow!("invalid slot"))?;
        if matches!(name.as_str(), "batch.sqlite" | "batch.sqlite-journal") || name.starts_with(".mlsgit-") && name.ends_with(".tmp") {continue;}
        let epoch: u64 = name.parse()?;
        ensure!(name == epoch.to_string(), "invalid slot");
        add(epoch, std::fs::read(entry.path())?)?;
    }
    Ok(all)
}

// Keep singleton slots. Multiple additions share one durable SQLite transaction, never plaintext.
pub fn persist_epoch_secrets_journal(paths: &MlsGitPaths, sk: &StorageKey, additions: &Keys) -> Result<()> {
    let legacy = legacy_journal(paths, sk)?;
    let dir = slots(paths);
    let file = dir.join("batch.sqlite");
    let batch = additions.len() > 1;
    let db = open(&dir, batch)?;
    let tx = db.as_ref().filter(|_| batch).map(Connection::unchecked_transaction).transpose()?;
    for (&epoch, secret) in legacy.iter().chain(additions) {
        ensure!(secret.len() == 32, "invalid epoch secret");
        let path = dir.join(epoch.to_string());
        if let Some(old) = read(&dir, db.as_ref(), sk, epoch)? {
            ensure!(&old == secret, "conflicting journal slot {epoch}");
            if !batch { crate::paths::sync_parent(&path)?; }
        } else {
            let (nonce, ct) = crate::aead::aead_siv_encrypt(sk, secret, &slot_aad(epoch))?;
            let sealed = [nonce.as_slice(), &ct].concat();
            if let Some(t) = &tx {
                io_step!(&file, "write", std::io::Result::Ok(()))?;
                t.prepare_cached("INSERT INTO slots VALUES(?,?)")?.insert(rusqlite::params![epoch, sealed])?;
            } else { crate::paths::write_file_0600(&path, &sealed)?; }
        }
    }
    if let Some(tx) = tx {
        io_step!(&file, "batch-commit", std::io::Result::Ok(()))?;
        tx.commit()?;
        io_step!(&file, "batch-durable", std::io::Result::Ok(()))?;
        crate::paths::sync_parent(&file)?;
    }
    if !legacy.is_empty() {crate::paths::remove_durable(&secrets_journal_path(paths))?;}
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

#[test]
fn batch_conflict_rolls_back_earlier_insert_and_rows_are_epoch_bound() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let paths = MlsGitPaths::new(tmp.path());
    let sk = StorageKey::new([3; 32]);
    let write = |keys: Keys| persist_epoch_secrets_journal(&paths, &sk, &keys);
    write(Keys::from([(0, vec![1; 32])]))?;
    write(Keys::from([(2, vec![2; 32]), (3, vec![3; 32])]))?;
    assert!(write(Keys::from([(1, vec![4; 32]), (2, vec![5; 32])])).is_err());
    assert!(journal_secret(&paths, &sk, 1)?.is_none());
    assert_eq!(load_epoch_secrets_journal(&paths, &sk)?.len(), 3);
    let db = open(&slots(&paths), false)?.unwrap();
    db.execute("UPDATE slots SET sealed=(SELECT sealed FROM slots WHERE epoch=3) WHERE epoch=2", [])?;
    assert!(journal_secret(&paths, &sk, 2).is_err());
    assert!(load_epoch_secrets_journal(&paths, &sk).is_err());
    assert_eq!(journal_secret(&paths, &sk, 0)?, Some(vec![1; 32]));
    Ok(())
}
