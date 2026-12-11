use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use mlsgit_tcb::aead::{hex_encode, parse_hex_32, random_bytes};
use zeroize::Zeroizing;

use crate::config::LocalIdentity;
use crate::paths::MlsGitPaths;

const SERVICE_NAME: &str = "mlsgit";
pub const DEFAULT_UNLOCK_TTL_SECS: u64 = 8 * 3600;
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

/// Resolve the 32-byte SQLite storage key (test env -> RAM agent -> OS Keychain).
pub fn resolve_storage_key(paths: &MlsGitPaths, identity: &LocalIdentity) -> anyhow::Result<StorageKey> {
    if let Ok(val) = std::env::var("MLSGIT_TEST_KEY_HEX") {
        if !val.is_empty() {
            return parse_key_hex(val.trim());
        }
    }
    if let Some(key) = agent_get_key(paths) {
        return Ok(key);
    }
    if identity.require_touchid {
        anyhow::bail!(
            "repository keys are locked; run `mlsgit unlock` (Touch ID / biometric) to unlock this session"
        );
    }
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

/// Platform biometric / owner-presence prompt (macOS Touch ID, Linux fprintd, Windows Hello).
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
        if unsafe { mlsgit_macos_authenticate(c_reason.as_ptr()) } != 0 {
            anyhow::bail!("Touch ID / macOS authentication cancelled or failed");
        }
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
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
        if !Command::new("powershell").args(["-NoProfile", "-Command", &script]).status()?.success() {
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

/// Spawn detached RAM-only unlock agent holding `key` for `ttl_secs` (key sent over stdin pipe).
pub fn spawn_unlock_agent(
    root: &Path,
    paths: &MlsGitPaths,
    key: &StorageKey,
    ttl_secs: u64,
) -> anyhow::Result<()> {
    let _ = agent_lock(paths);
    let binary = crate::git::resolve_binary()?;
    let mut cmd = Command::new(&binary);
    cmd.args(["filter", "agent", "--ttl", &ttl_secs.to_string()])
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        cmd.creation_flags(0x0800_0000 | 0x0000_0200);
    }
    let mut child = cmd.spawn()?;

    let hex = Zeroizing::new(hex_encode(&key[..]));
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(hex.as_bytes())?;
        stdin.write_all(b"\n")?;
        stdin.flush()?;
    }
    for _ in 0..40 {
        if agent_get_key(paths).is_some() {
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            let mut err_msg = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = stderr.read_to_string(&mut err_msg);
            }
            anyhow::bail!(
                "mlsgit unlock agent failed to start (exit {}, socket {}): {}",
                status,
                paths.agent_sock().display(),
                err_msg.trim()
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    anyhow::bail!(
        "timed out waiting for mlsgit unlock agent on {}",
        paths.agent_sock().display()
    )
}

fn handle_agent_stream(stream: &mut (impl Read + Write), key: &StorageKey) -> bool {
    let mut cmd = [0u8; 4];
    if stream.read_exact(&mut cmd).is_ok() {
        if &cmd == b"GET\n" {
            let _ = stream.write_all(&key[..]);
        } else if &cmd == b"LCK\n" {
            let _ = stream.write_all(b"OK\n");
            return true;
        }
    }
    false
}

#[cfg(unix)]
pub fn agent_serve(paths: &MlsGitPaths, key: StorageKey, ttl_secs: u64) -> anyhow::Result<()> {
    use std::os::unix::net::UnixListener;
    let sock = paths.agent_sock();
    if let Some(p) = sock.parent() {
        std::fs::create_dir_all(p)?;
    }
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)?;
    set_owner_only(&sock);
    listener.set_nonblocking(true)?;

    let deadline = Instant::now() + Duration::from_secs(ttl_secs);
    while Instant::now() < deadline {
        match listener.accept() {
            Ok((mut stream, _)) => {
                // macOS/BSD inherits O_NONBLOCK from the listener; switch stream to blocking.
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                if handle_agent_stream(&mut stream, &key) {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => break,
        }
    }
    let _ = std::fs::remove_file(&sock);
    drop(key);
    Ok(())
}

#[cfg(unix)]
pub fn agent_get_key(paths: &MlsGitPaths) -> Option<StorageKey> {
    use std::os::unix::net::UnixStream;
    let mut s = UnixStream::connect(paths.agent_sock()).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    s.write_all(b"GET\n").ok()?;
    let mut buf = [0u8; 32];
    s.read_exact(&mut buf).ok()?;
    Some(Zeroizing::new(buf))
}

#[cfg(unix)]
pub fn agent_lock(paths: &MlsGitPaths) -> bool {
    use std::os::unix::net::UnixStream;
    let sock = paths.agent_sock();
    let stopped = UnixStream::connect(&sock)
        .ok()
        .and_then(|mut s| {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            s.write_all(b"LCK\n").ok()?;
            let mut r = [0u8; 3];
            s.read_exact(&mut r).ok().map(|_| true)
        })
        .unwrap_or(false);
    let _ = std::fs::remove_file(&sock);
    stopped
}

#[cfg(not(unix))]
pub fn agent_serve(paths: &MlsGitPaths, key: StorageKey, ttl_secs: u64) -> anyhow::Result<()> {
    use std::net::TcpListener;
    let info = paths.agent_sock();
    if let Some(p) = info.parent() {
        std::fs::create_dir_all(p)?;
    }
    // Release checkout directory handle on Windows so TempDir/repo deletion never blocks.
    let _ = std::env::set_current_dir(std::env::temp_dir());
    let token = random_bytes::<32>();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    std::fs::write(&info, format!("{} {}", listener.local_addr()?.port(), hex_encode(&token)))?;
    listener.set_nonblocking(true)?;

    let deadline = Instant::now() + Duration::from_secs(ttl_secs);
    while Instant::now() < deadline {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let mut tok = [0u8; 32];
                if stream.read_exact(&mut tok).is_ok() && tok == token {
                    if handle_agent_stream(&mut stream, &key) {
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
    let _ = std::fs::remove_file(&info);
    drop(key);
    Ok(())
}

#[cfg(not(unix))]
fn win_connect(paths: &MlsGitPaths) -> Option<std::net::TcpStream> {
    use std::net::TcpStream;
    let text = std::fs::read_to_string(paths.agent_sock()).ok()?;
    let (p, tok) = text.trim().split_once(' ')?;
    let token = parse_key_hex(tok).ok()?;
    let mut s = TcpStream::connect(("127.0.0.1", p.parse::<u16>().ok()?)).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
    s.write_all(&token[..]).ok()?;
    Some(s)
}

#[cfg(not(unix))]
pub fn agent_get_key(paths: &MlsGitPaths) -> Option<StorageKey> {
    let mut s = win_connect(paths)?;
    s.write_all(b"GET\n").ok()?;
    let mut buf = [0u8; 32];
    s.read_exact(&mut buf).ok()?;
    Some(Zeroizing::new(buf))
}

#[cfg(not(unix))]
pub fn agent_lock(paths: &MlsGitPaths) -> bool {
    let stopped = win_connect(paths)
        .and_then(|mut s| {
            s.write_all(b"LCK\n").ok()?;
            let mut r = [0u8; 3];
            s.read_exact(&mut r).ok().map(|_| true)
        })
        .unwrap_or(false);
    let _ = std::fs::remove_file(paths.agent_sock());
    stopped
}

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
    let _ = path;
}
