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

pub(crate) fn create_and_store_key() -> anyhow::Result<(String, StorageKey)> {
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

pub(crate) fn load_from_keychain(account: &str) -> anyhow::Result<StorageKey> {
    #[cfg(any(test, debug_assertions))]
    if let Ok(val) = std::env::var("MLSGIT_TEST_KEY_HEX") {
        if !val.is_empty() {
            return parse_key_hex(val.trim());
        }
    }
    #[cfg(any(test, debug_assertions))]
    if let Ok(mock_dir) = std::env::var("MLSGIT_MOCK_KEYCHAIN_DIR") {
        let hex = std::fs::read_to_string(Path::new(&mock_dir).join(account))
            .map_err(|e| anyhow::anyhow!("key '{}' not found in mock keychain: {}", account, e))?;
        return parse_key_hex(hex.trim());
    }
    #[cfg(unix)]
    match query_external_agent(&crate::paths::mlsgit_home_dir().join("agent.sock"), account) {
        AgentReply::Key(key) => return Ok(key),
        AgentReply::Locked => {
            anyhow::bail!("mlsgit key agent is locked — unlock in mlsgit-client with Touch ID");
        }
        AgentReply::NotFound => {
            anyhow::bail!(
                "key '{}' not found in mlsgit key agent (agent socket exists; refusing legacy OS Keychain fallback)",
                account
            );
        }
        AgentReply::Error(msg) => {
            anyhow::bail!(
                "mlsgit key agent socket exists but failed ({}); refusing legacy OS Keychain fallback",
                msg
            );
        }
        AgentReply::Absent => {}
    }
    let entry = keyring::Entry::new(SERVICE_NAME, account)
        .map_err(|e| anyhow::anyhow!("OS keychain unavailable: {}", e))?;
    let hex = entry
        .get_password()
        .map_err(|e| anyhow::anyhow!("failed to read key '{}' from OS keychain: {}", account, e))?;
    parse_key_hex(hex.trim())
}

pub(crate) fn store_in_keychain(account: &str, key: &StorageKey) -> anyhow::Result<()> {
    #[cfg(any(test, debug_assertions))]
    if std::env::var("MLSGIT_TEST_KEY_HEX").is_ok_and(|v| !v.is_empty()) {
        return Ok(());
    }
    let hex = Zeroizing::new(hex_encode(&key[..]));
    #[cfg(any(test, debug_assertions))]
    if let Ok(mock_dir) = std::env::var("MLSGIT_MOCK_KEYCHAIN_DIR") {
        std::fs::create_dir_all(&mock_dir)?;
        let path = Path::new(&mock_dir).join(account);
        std::fs::write(&path, hex.as_bytes())?;
        set_owner_only(&path);
        return Ok(());
    }
    #[cfg(unix)]
    match put_external_agent(&crate::paths::mlsgit_home_dir().join("agent.sock"), account, &hex) {
        AgentPutReply::Stored => return Ok(()),
        AgentPutReply::Locked => {
            anyhow::bail!("mlsgit key agent is locked — unlock in mlsgit-client with Touch ID");
        }
        AgentPutReply::Error(msg) => {
            anyhow::bail!("mlsgit key agent failed PUT for '{}': {}", account, msg);
        }
        AgentPutReply::Absent => {}
    }
    let entry = keyring::Entry::new(SERVICE_NAME, account)
        .map_err(|e| anyhow::anyhow!("OS keychain unavailable: {}", e))?;
    entry
        .set_password(&hex)
        .map_err(|e| anyhow::anyhow!("failed to save key in OS keychain: {}", e))?;
    Ok(())
}

#[cfg(unix)]
enum AgentReply {
    Key(StorageKey),
    Locked,
    NotFound,
    Error(String),
    Absent,
}

#[cfg(unix)]
enum AgentPutReply {
    Stored,
    Locked,
    Error(String),
    Absent,
}

/// Send a command to `agent.sock`: returns `Ok(None)` ONLY when the socket file does not exist
/// (absent), and `Err(...)` whenever the socket exists but has bad permissions, refuses connection,
/// or stalls/times out (Bug #5 fix — NEVER silently falls back to OS Keychain when socket exists!).
#[cfg(unix)]
fn send_agent_command(sock: &Path, cmd: &str) -> Result<Option<String>, String> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let meta = match std::fs::metadata(sock) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat failed: {}", e)),
    };
    if meta.permissions().mode() & 0o077 != 0 {
        return Err("insecure permissions (must be 0600)".into());
    }
    let mut stream = UnixStream::connect(sock).map_err(|e| format!("connect failed: {}", e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    stream
        .write_all(cmd.as_bytes())
        .map_err(|e| format!("write failed: {}", e))?;
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .map_err(|e| format!("read failed: {}", e))?;
    Ok(Some(line.trim().to_string()))
}

#[cfg(unix)]
fn query_external_agent(sock: &Path, account: &str) -> AgentReply {
    let resp = match send_agent_command(sock, &format!("GET {}\n", account)) {
        Ok(None) => return AgentReply::Absent,
        Ok(Some(r)) => r,
        Err(e) => return AgentReply::Error(e),
    };
    if let Some(hex) = resp.strip_prefix("OK ") {
        if let Ok(key) = parse_key_hex(hex.trim()) {
            return AgentReply::Key(key);
        }
    } else if resp == "LOCKED" {
        return AgentReply::Locked;
    }
    AgentReply::NotFound
}

#[cfg(unix)]
fn put_external_agent(sock: &Path, account: &str, hex: &str) -> AgentPutReply {
    let resp = match send_agent_command(sock, &format!("PUT {} {}\n", account, hex)) {
        Ok(None) => return AgentPutReply::Absent,
        Ok(Some(r)) => r,
        Err(e) => return AgentPutReply::Error(e),
    };
    if resp == "OK" || resp.starts_with("OK ") {
        AgentPutReply::Stored
    } else if resp == "LOCKED" {
        AgentPutReply::Locked
    } else {
        AgentPutReply::Error(resp)
    }
}

#[cfg(any(test, debug_assertions))]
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    fn serve_once(sock: &Path, expected_prefix: &'static str, reply: &'static str) -> std::thread::JoinHandle<()> {
        let listener = UnixListener::bind(sock).unwrap();
        set_owner_only(sock);
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = String::new();
            BufReader::new(&s).read_line(&mut req).unwrap();
            assert!(req.starts_with(expected_prefix), "unexpected agent req: {req}");
            s.write_all(reply.as_bytes()).unwrap();
        })
    }

    #[test]
    fn external_agent_socket_get_put_locked_notfound_and_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("agent.sock");
        assert!(matches!(query_external_agent(&sock, "repo-1"), AgentReply::Absent));
        assert!(matches!(put_external_agent(&sock, "repo-1", &"ab".repeat(32)), AgentPutReply::Absent));

        let key_hex = "ab".repeat(32);
        let h = serve_once(&sock, "PUT repo-1 ", "OK\n");
        assert!(matches!(put_external_agent(&sock, "repo-1", &key_hex), AgentPutReply::Stored));
        h.join().unwrap();
        std::fs::remove_file(&sock).unwrap();

        let ok_reply: &'static str = Box::leak(format!("OK {key_hex}\n").into_boxed_str());
        let h = serve_once(&sock, "GET repo-1", ok_reply);
        match query_external_agent(&sock, "repo-1") {
            AgentReply::Key(k) => assert_eq!(hex_encode(&k[..]), key_hex),
            _ => panic!("expected AgentReply::Key"),
        }
        h.join().unwrap();
        std::fs::remove_file(&sock).unwrap();

        let h = serve_once(&sock, "GET repo-1", "LOCKED\n");
        assert!(matches!(query_external_agent(&sock, "repo-1"), AgentReply::Locked));
        h.join().unwrap();
        std::fs::remove_file(&sock).unwrap();

        let h = serve_once(&sock, "GET repo-1", "NOTFOUND\n");
        assert!(matches!(query_external_agent(&sock, "repo-1"), AgentReply::NotFound));
        h.join().unwrap();
    }
}
