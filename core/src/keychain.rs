use std::path::Path;

use mlsgit_tcb::aead::{hex_encode, parse_hex_32, random_bytes};
use zeroize::Zeroizing;

use crate::config::LocalIdentity;

const SERVICE_NAME: &str = "mlsgit";
pub type StorageKey = Zeroizing<[u8; 32]>;

pub fn parse_key_hex(hex: &str) -> anyhow::Result<StorageKey> {
    parse_hex_32(hex.as_bytes())
        .map(Zeroizing::new)
        .map_err(|e| anyhow::anyhow!(e))
}

pub fn create_and_store_key() -> anyhow::Result<(String, StorageKey)> {
    let account = format!("repo-{}", hex_encode(&random_bytes::<16>()));
    let key = Zeroizing::new(random_bytes::<32>());
    store_in_keychain(&account, &key)?;
    Ok((account, key))
}

/// Resolve the 32-byte SQLite storage key from the OS Keychain (or test override).
pub fn resolve_storage_key(identity: &LocalIdentity) -> anyhow::Result<StorageKey> {
    if identity.keychain_account.is_empty() {
        anyhow::bail!("missing keychain_account in identity.toml");
    }
    load_from_keychain(&identity.keychain_account)
}

pub fn load_from_keychain(account: &str) -> anyhow::Result<StorageKey> {
    if let Ok(val) = std::env::var("MLSGIT_TEST_KEY_HEX") {
        if !val.is_empty() {
            return parse_key_hex(val.trim());
        }
    }
    if let Ok(mock_dir) = std::env::var("MLSGIT_MOCK_KEYCHAIN_DIR") {
        let hex = std::fs::read_to_string(Path::new(&mock_dir).join(account))
            .map_err(|e| anyhow::anyhow!("key '{}' not found in mock keychain: {}", account, e))?;
        return parse_key_hex(hex.trim());
    }
    let entry = keyring::Entry::new(SERVICE_NAME, account)
        .map_err(|e| anyhow::anyhow!("OS keychain unavailable: {}", e))?;
    let hex = entry
        .get_password()
        .map_err(|e| anyhow::anyhow!("failed to read key '{}' from OS keychain: {}", account, e))?;
    parse_key_hex(hex.trim())
}

pub fn store_in_keychain(account: &str, key: &StorageKey) -> anyhow::Result<()> {
    if std::env::var("MLSGIT_TEST_KEY_HEX").is_ok() {
        return Ok(());
    }
    let hex = Zeroizing::new(hex_encode(&key[..]));
    if let Ok(mock_dir) = std::env::var("MLSGIT_MOCK_KEYCHAIN_DIR") {
        std::fs::create_dir_all(&mock_dir)?;
        let path = Path::new(&mock_dir).join(account);
        std::fs::write(&path, hex.as_bytes())?;
        set_owner_only(&path);
        return Ok(());
    }
    let entry = keyring::Entry::new(SERVICE_NAME, account)
        .map_err(|e| anyhow::anyhow!("OS keychain unavailable: {}", e))?;
    entry
        .set_password(&hex)
        .map_err(|e| anyhow::anyhow!("failed to save key in OS keychain: {}", e))?;
    Ok(())
}

#[allow(unused_variables)]
pub(crate) fn set_owner_only(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
}
