use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::config::LocalIdentity;
use crate::crypto::{hex_encode, random_bytes};
use crate::paths::MlsGitPaths;

const SERVICE_NAME: &str = "mlsgit";
pub const DEFAULT_UNLOCK_TTL_SECS: u64 = 8 * 3600;

/// 32-byte key encrypting `.git/mlsgit/mls.sqlite` at rest (zeroized on drop).
pub type StorageKey = Zeroizing<[u8; 32]>;

/// Generate a fresh 32-byte SQLite storage key and unique keychain account ID, and save in OS Keychain.
pub fn create_and_store_key() -> anyhow::Result<(String, StorageKey)> {
    let account = format!("repo-{}", hex_encode(&random_bytes::<16>()));
    let key = Zeroizing::new(random_bytes::<32>());
    store_in_keychain(&account, &key)?;
    Ok((account, key))
}

/// Resolve the 32-byte storage key for this repo (env override -> RAM unlock agent -> OS Keychain).
pub fn resolve_storage_key(paths: &MlsGitPaths, identity: &LocalIdentity) -> anyhow::Result<StorageKey> {
    if let Some(key) = key_from_test_env()? {
        return Ok(key);
    }

    // Check RAM-only unlock agent first (fast path for unlocked sessions and coding agents).
    if let Some(key) = agent_get_key(paths) {
        return Ok(key);
    }

    if identity.require_touchid {
        anyhow::bail!(
            "repository keys are locked; run `mlsgit unlock` (Touch ID / biometric) to unlock this session"
        );
    }

    if identity.keychain_account.is_empty() {
        anyhow::bail!("missing keychain_account in .git/mlsgit/identity.toml");
    }
    load_from_keychain(&identity.keychain_account)
}

/// Load a storage key directly from the OS Keychain (used by `mlsgit unlock` after biometric auth).
pub fn load_from_keychain(account: &str) -> anyhow::Result<StorageKey> {
    if let Some(key) = key_from_test_env()? {
        return Ok(key);
    }
    if let Ok(mock_dir) = std::env::var("MLSGIT_MOCK_KEYCHAIN_DIR") {
        let hex_str = std::fs::read_to_string(Path::new(&mock_dir).join(account))
            .map_err(|e| anyhow::anyhow!("key '{}' not found in mock keychain: {}", account, e))?;
        return parse_key_hex(hex_str.trim());
    }
    let entry = keyring::Entry::new(SERVICE_NAME, account)
        .map_err(|e| anyhow::anyhow!("OS keychain unavailable: {}", e))?;
    let hex_str = entry
        .get_password()
        .map_err(|e| anyhow::anyhow!("failed to read key '{}' from OS keychain: {}", account, e))?;
    parse_key_hex(hex_str.trim())
}

/// Store a 32-byte storage key in the OS Keychain (macOS Keychain / Linux Secret Service / Windows CredMan).
pub fn store_in_keychain(account: &str, key: &StorageKey) -> anyhow::Result<()> {
    if std::env::var("MLSGIT_TEST_KEY_HEX").is_ok() {
        return Ok(());
    }
    let hex_str = Zeroizing::new(hex_encode(&key[..]));
    if let Ok(mock_dir) = std::env::var("MLSGIT_MOCK_KEYCHAIN_DIR") {
        std::fs::create_dir_all(&mock_dir)?;
        let path = Path::new(&mock_dir).join(account);
        std::fs::write(&path, hex_str.as_bytes())?;
        set_owner_only(&path);
        return Ok(());
    }
    let entry = keyring::Entry::new(SERVICE_NAME, account)
        .map_err(|e| anyhow::anyhow!("OS keychain unavailable: {}", e))?;
    entry
        .set_password(&hex_str)
        .map_err(|e| anyhow::anyhow!("failed to save key in OS keychain: {}", e))?;
    Ok(())
}

/// Prompt the platform biometric / owner-presence authenticator (Touch ID / fprintd / Windows Hello).
pub fn authenticate_user(reason: &str) -> anyhow::Result<()> {
    if std::env::var("MLSGIT_SKIP_BIOMETRIC").as_deref() == Ok("1") {
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn mlsgit_macos_authenticate(reason_utf8: *const std::ffi::c_char) -> std::ffi::c_int;
        }
        let c_reason = std::ffi::CString::new(reason)?;
        let rc = unsafe { mlsgit_macos_authenticate(c_reason.as_ptr()) };
        if rc != 0 {
            anyhow::bail!("Touch ID / macOS authentication cancelled or failed");
        }
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        // Use fprintd-verify when a fingerprint reader is configured; otherwise rely on OS Secret Service unlock.
        if let Ok(status) = Command::new("fprintd-verify").status() {
            if !status.success() {
                anyhow::bail!("fingerprint authentication (fprintd-verify) failed");
            }
        }
        let _ = reason;
        return Ok(());
    }

    #[cfg(target_os = "windows")]
    {
        let script = format!(
            "Add-Type -AssemblyName System.Runtime.WindowsRuntime; \
             $t = [Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]::RequestVerificationAsync('{}'); \
             while ($t.Status -eq 'Started') {{ Start-Sleep -Milliseconds 50 }}; \
             if ($t.GetResults() -ne 'Verified') {{ exit 1 }}",
            reason.replace('\'', "")
        );
        let status = Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .status()?;
        if !status.success() {
            anyhow::bail!("Windows Hello authentication cancelled or failed");
        }
        return Ok(());
    }

    #[allow(unreachable_code)]
    {
        let _ = reason;
        Ok(())
    }
}

// --- RAM-only local unlock agent (Unix domain socket 0600 on macOS/Linux; loopback TCP on Windows) ---

/// Spawn a detached RAM-only agent holding `key` for `ttl_secs`, passing the key over stdin pipe.
pub fn spawn_unlock_agent(
    root: &Path,
    paths: &MlsGitPaths,
    key: &StorageKey,
    ttl_secs: u64,
) -> anyhow::Result<()> {
    // Shut down any previous agent cleanly first.
    let _ = agent_lock(paths);

    let binary = crate::git::resolve_binary()?;
    let mut child = Command::new(&binary)
        .args(["filter", "agent", "--ttl", &ttl_secs.to_string()])
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let hex_key = Zeroizing::new(hex_encode(&key[..]));
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(hex_key.as_bytes())?;
        stdin.write_all(b"\n")?;
        stdin.flush()?;
    }

    // Wait briefly (up to 2s) for the socket to become ready.
    for _ in 0..40 {
        if agent_get_key(paths).is_some() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    anyhow::bail!("timed out waiting for mlsgit unlock agent to start")
}

#[cfg(unix)]
pub fn agent_serve(paths: &MlsGitPaths, key: StorageKey, ttl_secs: u64) -> anyhow::Result<()> {
    use std::os::unix::net::UnixListener;

    let sock_path = paths.agent_sock();
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(&sock_path);

    let listener = UnixListener::bind(&sock_path)?;
    set_owner_only(&sock_path);
    listener.set_nonblocking(true)?;

    let deadline = Instant::now() + Duration::from_secs(ttl_secs);
    loop {
        if Instant::now() >= deadline {
            break;
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                // macOS/BSD inherits O_NONBLOCK from the listener; switch accepted stream to blocking.
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let mut cmd = [0u8; 4];
                if stream.read_exact(&mut cmd).is_ok() {
                    if &cmd == b"GET\n" {
                        let _ = stream.write_all(&key[..]);
                    } else if &cmd == b"LCK\n" {
                        let _ = stream.write_all(b"OK\n");
                        break;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => break,
        }
    }

    let _ = std::fs::remove_file(&sock_path);
    drop(key); // zeroized via Zeroizing
    Ok(())
}

#[cfg(unix)]
pub fn agent_get_key(paths: &MlsGitPaths) -> Option<StorageKey> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(paths.agent_sock()).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    stream.write_all(b"GET\n").ok()?;
    let mut buf = [0u8; 32];
    stream.read_exact(&mut buf).ok()?;
    Some(Zeroizing::new(buf))
}

#[cfg(unix)]
pub fn agent_lock(paths: &MlsGitPaths) -> bool {
    use std::os::unix::net::UnixStream;
    let sock = paths.agent_sock();
    let stopped = if let Ok(mut stream) = UnixStream::connect(&sock) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.write_all(b"LCK\n");
        let mut resp = [0u8; 3];
        stream.read_exact(&mut resp).is_ok()
    } else {
        false
    };
    let _ = std::fs::remove_file(&sock);
    stopped
}

#[cfg(not(unix))]
pub fn agent_serve(paths: &MlsGitPaths, key: StorageKey, ttl_secs: u64) -> anyhow::Result<()> {
    use std::net::TcpListener;
    let token = random_bytes::<32>();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let info_path = paths.agent_sock();
    std::fs::write(&info_path, format!("{} {}", port, hex_encode(&token)))?;
    listener.set_nonblocking(true)?;

    let deadline = Instant::now() + Duration::from_secs(ttl_secs);
    loop {
        if Instant::now() >= deadline {
            break;
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let mut hdr = [0u8; 36];
                if stream.read_exact(&mut hdr).is_ok() && hdr[..32] == token {
                    if &hdr[32..36] == b"GET\n" {
                        let _ = stream.write_all(&key[..]);
                    } else if &hdr[32..36] == b"LCK\n" {
                        let _ = stream.write_all(b"OK\n");
                        break;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => break,
        }
    }
    let _ = std::fs::remove_file(&info_path);
    drop(key);
    Ok(())
}

#[cfg(not(unix))]
pub fn agent_get_key(paths: &MlsGitPaths) -> Option<StorageKey> {
    use std::net::TcpStream;
    let text = std::fs::read_to_string(paths.agent_sock()).ok()?;
    let (port_s, tok_hex) = text.trim().split_once(' ')?;
    let port: u16 = port_s.parse().ok()?;
    let token = parse_key_hex(tok_hex).ok()?;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.write_all(&token[..]).ok()?;
    stream.write_all(b"GET\n").ok()?;
    let mut buf = [0u8; 32];
    stream.read_exact(&mut buf).ok()?;
    Some(Zeroizing::new(buf))
}

#[cfg(not(unix))]
pub fn agent_lock(paths: &MlsGitPaths) -> bool {
    use std::net::TcpStream;
    let info = paths.agent_sock();
    let stopped = (|| -> Option<bool> {
        let text = std::fs::read_to_string(&info).ok()?;
        let (port_s, tok_hex) = text.trim().split_once(' ')?;
        let port: u16 = port_s.parse().ok()?;
        let token = parse_key_hex(tok_hex).ok()?;
        let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
        stream.write_all(&token[..]).ok()?;
        stream.write_all(b"LCK\n").ok()?;
        Some(true)
    })()
    .unwrap_or(false);
    let _ = std::fs::remove_file(&info);
    stopped
}

fn key_from_test_env() -> anyhow::Result<Option<StorageKey>> {
    match std::env::var("MLSGIT_TEST_KEY_HEX") {
        Ok(val) if !val.is_empty() => Ok(Some(parse_key_hex(val.trim())?)),
        _ => Ok(None),
    }
}

pub fn parse_key_hex(hex: &str) -> anyhow::Result<StorageKey> {
    parse_key_hex_checked(hex.as_bytes())
        .map(Zeroizing::new)
        .map_err(|e| anyhow::anyhow!(e))
}

pub(crate) fn parse_key_hex_checked(hex: &[u8]) -> Result<[u8; 32], &'static str> {
    if hex.len() != 64 {
        return Err("expected 64 hex chars for 32-byte storage key");
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(hex[i * 2])?;
        let lo = hex_nibble(hex[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, &'static str> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex character in storage key"),
    }
}

fn set_owner_only(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
    let _ = path;
}
