use std::path::Path;

use crate::config::LocalIdentity;
use crate::keychain;
use crate::paths::MlsGitPaths;

/// Unlock repository keys via biometric / Touch ID and cache them in a RAM-only local agent.
pub fn unlock(root: &Path, ttl_secs: u64) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let identity = LocalIdentity::read(&paths.identity_toml())?;
    if identity.keychain_account.is_empty() {
        anyhow::bail!("missing keychain_account in .git/mlsgit/identity.toml");
    }

    keychain::authenticate_user("Unlock mlsgit repository keys")?;
    let key = keychain::load_from_keychain(&identity.keychain_account)?;
    keychain::spawn_unlock_agent(root, &paths, &key, ttl_secs)?;

    let hours = ttl_secs as f64 / 3600.0;
    println!("Unlocked mlsgit repository for {:.1}h (RAM-only agent active).", hours);
    println!("  Standard git commands and coding agents now work silently.");
    println!("  Run `mlsgit lock` to zeroize keys immediately.");
    Ok(())
}

/// Immediately zeroize cached RAM keys and require biometric unlock (`mlsgit unlock`) on next use.
pub fn lock(root: &Path) -> anyhow::Result<()> {
    let paths = MlsGitPaths::new(root);
    let _stopped = keychain::agent_lock(&paths);

    if paths.identity_toml().exists() {
        let mut identity = LocalIdentity::read(&paths.identity_toml())?;
        identity.require_touchid = true;
        identity.write(&paths.identity_toml())?;
    }

    println!("Locked mlsgit repository (RAM keys zeroized; run `mlsgit unlock` to re-enable).");
    Ok(())
}
