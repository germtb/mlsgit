use std::cell::Cell;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use openmls::prelude::tls_codec::{Deserialize, Serialize as TlsSerialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::CryptoProvider as LibcruxCrypto;
use openmls_sqlite_storage::{Codec, Connection, SqliteStorageProvider};
use openmls_traits::signatures::Signer;
use openmls_traits::OpenMlsProvider;
use rusqlite::MAIN_DB;
use serde::{de::DeserializeOwned, Deserialize as SerdeDeserialize, Serialize};
use zeroize::Zeroizing;

use crate::{archive::ArchivedMember, keychain::StorageKey};
use mlsgit_tcb::roster::Change;
use anyhow::{ensure, Context};

/// Post-quantum hybrid MLS ciphersuite: X-Wing (ML-KEM-768 + X25519) | ChaCha20Poly1305 | SHA-256 | Ed25519.
/// Defends the entire backward key ladder against harvest-now-decrypt-later (HNDL) quantum adversaries.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;
pub const EPOCH_SECRET_LABEL: &str = "mlsgit-epoch-secret";
const SQLITE_MAGIC_V3: &[u8; 5] = b"MLSE3";
const SQLITE_AAD_V3: &[u8] = b"mlsgit-sqlite-v3";

#[derive(Debug)]
pub struct CodecError(String);

impl std::fmt::Display for CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CodecError {}

/// Plain JSON codec used strictly inside an in-memory SQLite DB; the entire serialized SQLite
/// database is encrypted at rest as a single atomic AES-256-GCM-SIV file (`MLSE3`), completely
/// eliminating global/thread-local key state and hiding even SQLite schema & row counts on disk.
#[derive(Default)]
pub struct PlainJsonCodec;

impl Codec for PlainJsonCodec {
    type Error = CodecError;

    fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        let bytes = serde_json::to_vec(value).map_err(|e| CodecError(e.to_string()))?;
        #[cfg(all(test, unix))]
        scale::ENCODED.fetch_add(bytes.len(), std::sync::atomic::Ordering::Relaxed);
        Ok(bytes)
    }

    fn from_slice<T: DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        #[cfg(all(test, unix))]
        scale::DECODED.fetch_add(slice.len(), std::sync::atomic::Ordering::Relaxed);
        serde_json::from_slice(slice).map_err(|e| CodecError(e.to_string()))
    }
}

// Same atomic file and lifetime as the DB, never a signing key in the checkout index.
const LIVE: usize = 5 + 12 + 68 + 16; // MLSE4, nonce, TLS Ed25519 keypair, tag

fn live_aad(oid: &str, len: u64, head: &[u8], tag: &[u8]) -> Vec<u8> {
    [b"mlsgit-live-v1\0".as_slice(), &len.to_be_bytes(), head, tag, oid.as_bytes()].concat()
}

pub(crate) fn live_signer(path: &Path, sk: &StorageKey, oid: &str) -> anyhow::Result<SignatureKeyPair> {
    use std::io::{Read, Seek, SeekFrom};
    let mut db = std::fs::File::open(path)?;
    let mut head = [0; LIVE + 17];
    db.read_exact(&mut head)?;
    let mut tag = [0; 16];
    let end = db.seek(SeekFrom::End(-16))?;
    db.read_exact(&mut tag)?;
    anyhow::ensure!(head.starts_with(b"MLSE4") && end >= head.len() as u64, "no live signer");
    let aad = live_aad(oid, end + 16 - LIVE as u64, &head[LIVE..], &tag);
    let raw = Zeroizing::new(crate::aead::aead_siv_decrypt(sk, &head[5..17], &head[17..LIVE], &aad)?);
    Ok(SignatureKeyPair::tls_deserialize_exact(&*raw)?)
}

fn decrypt_sqlite_blob(key: &[u8; 32], raw: &[u8]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    // A damaged acceleration prefix must not destroy the independently sealed DB.
    let raw = if raw.starts_with(SQLITE_MAGIC_V3) { raw } else { raw.get(LIVE..).unwrap_or_default() };
    if raw.len() < SQLITE_MAGIC_V3.len() + 12 + 16 || &raw[..5] != SQLITE_MAGIC_V3 {
        anyhow::bail!("unencrypted or corrupted MLS SQLite store (wrong storage key?)");
    }
    let pt = crate::aead::aead_siv_decrypt(key, &raw[5..17], &raw[17..], SQLITE_AAD_V3)
        .map_err(|_| anyhow::anyhow!("failed to decrypt MLS SQLite store (wrong keychain key)"))?;
    Ok(Zeroizing::new(pt))
}

/// Returned when an MLS Commit removes the local member (local SQLite state is kept at last valid epoch).
#[derive(Debug)]
pub struct EvictedError(pub u64);

impl std::fmt::Display for EvictedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "you have been removed from this mlsgit group at epoch {} (cannot decrypt newer commits).\n\
             If a git pull aborted mid-checkout, restore your last accessible state with:\n\
               git reset --hard HEAD && git clean -fd .mlsgit/commits",
            self.0
        )
    }
}

impl std::error::Error for EvictedError {}

/// OpenMLS provider backed by formally verified libcrux crypto (HACL*/F*) and an isolated
/// in-memory SQLite store persisted atomically as whole-file AES-256-GCM-SIV ciphertext (`MLSE3`).
/// Completely stateless globally — any number of repos can be open concurrently on one thread.
pub struct SqliteProvider {
    crypto: LibcruxCrypto,
    conn: Rc<Connection>,
    storage: SqliteStorageProvider<PlainJsonCodec, Rc<Connection>>,
    db_path: PathBuf,
    storage_key: StorageKey,
    flushed_changes: Cell<u64>,
    existed_on_open: Cell<bool>,
    readonly: bool,
    generation: Vec<u8>,
}

impl SqliteProvider {
    /// Open (or create) the encrypted SQLite MLS store; caller must prove exclusive `SyncLock`.
    pub fn open_locked(
        db_path: &Path,
        storage_key: &StorageKey,
        _lock: &crate::paths::SyncLock,
    ) -> anyhow::Result<Self> {
        Self::open_inner(db_path, storage_key, false)
    }

    /// Isolated snapshot. Neither flush nor Drop can write it back; only explicit installation can.
    pub fn open_readonly_memory(db_path: &Path, storage_key: &StorageKey) -> anyhow::Result<Self> {
        Self::open_inner(db_path, storage_key, true)
    }

    fn open_inner(db_path: &Path, storage_key: &StorageKey, readonly: bool) -> anyhow::Result<Self> {
        #[cfg(debug_assertions)]
        anyhow::ensure!(std::env::var_os("MLSGIT_TEST_DENY_MLS_OPEN").is_none(), "test blocked MLS open");
        if !readonly {
            if let Some(parent) = db_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let crypto = LibcruxCrypto::new().map_err(|e| anyhow::anyhow!("libcrux crypto init failed: {:?}", e))?;
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA secure_delete = ON;")?;
        let existed_on_open = db_path.exists() && std::fs::metadata(db_path).map(|m| m.len() > 0).unwrap_or(false);
        if readonly && !existed_on_open {
            anyhow::bail!("MLS store not found for read-only dry-run");
        }
        let mut generation = Vec::new();
        if existed_on_open {
            let raw = std::fs::read(db_path)?;
            if readonly { generation = crate::archive::hash_meta_bytes(&raw); }
            let plain_db = decrypt_sqlite_blob(storage_key, &raw)?;
            conn.deserialize_read_exact(
                MAIN_DB,
                Cursor::new(plain_db.as_slice()),
                plain_db.len(),
                false,
            )?;
        }
        {
            let mut mig = SqliteStorageProvider::<PlainJsonCodec, &mut Connection>::new(&mut conn);
            mig.run_migrations()
                .map_err(|e| anyhow::anyhow!("MLS sqlite migration failed: {}", e))?;
        }
        let initial_changes = conn.total_changes();
        let conn = Rc::new(conn);
        let storage = SqliteStorageProvider::<PlainJsonCodec, Rc<Connection>>::new(Rc::clone(&conn));
        let provider = Self {
            crypto,
            conn,
            storage,
            db_path: db_path.to_path_buf(),
            storage_key: Zeroizing::new(**storage_key),
            flushed_changes: Cell::new(initial_changes),
            existed_on_open: Cell::new(existed_on_open),
            readonly,
            generation,
        };
        if !existed_on_open && !readonly {
            provider.flush()?;
        }
        Ok(provider)
    }

    // Compare the exact image we validated, not just its epoch (forks can tie).
    pub(crate) fn unchanged(&self, path: &Path, sk: &StorageKey) -> anyhow::Result<bool> {
        Ok(self.readonly && path == self.db_path && &self.storage_key == sk
            && self.generation == crate::archive::hash_meta_bytes(&std::fs::read(path)?))
    }

    /// Atomically encrypt and persist the entire SQLite database to disk (`temp + sync_all + rename`).
    /// Updates `flushed_changes` on success so `Drop` never rewrites an already-flushed DB outside `sync.lock`.
    pub fn flush(&self) -> anyhow::Result<()> {
        if self.readonly { return Ok(()); }
        self.persist(None)
    }

    pub(crate) fn signer(&self, group: &MlsGroup) -> anyhow::Result<SignatureKeyPair> {
        let leaf = group.own_leaf().ok_or_else(|| anyhow::anyhow!("not active"))?;
        load_signing_keys(self, leaf.signature_key().as_slice())
    }

    pub(crate) fn flush_live(&self, group: &MlsGroup, oid: &str) -> anyhow::Result<()> {
        ensure!(!self.readonly, "read-only MLS state");
        self.install(group, oid)
    }

    pub(crate) fn install(&self, group: &MlsGroup, oid: &str) -> anyhow::Result<()> {
        self.persist(Some((oid, self.signer(group)?)))
    }

    fn persist(&self, live: Option<(&str, SignatureKeyPair)>) -> anyhow::Result<()> {
        let data = self.conn.serialize(MAIN_DB)?;
        let (nonce, ct) = crate::aead::aead_siv_encrypt(&self.storage_key, &data, SQLITE_AAD_V3)?;
        let head = [SQLITE_MAGIC_V3.as_slice(), &nonce].concat();
        let mut enc = Vec::with_capacity(LIVE + head.len() + ct.len());
        if let Some((oid, key)) = live {
            let raw = Zeroizing::new(key.tls_serialize_detached()?);
            let aad = live_aad(oid, (head.len() + ct.len()) as u64, &head, &ct[ct.len() - 16..]);
            let (nonce, sealed) = crate::aead::aead_siv_encrypt(&self.storage_key, &raw, &aad)?;
            enc.extend_from_slice(b"MLSE4");
            enc.extend_from_slice(&nonce);
            enc.extend_from_slice(&sealed);
            anyhow::ensure!(enc.len() == LIVE, "unexpected Ed25519 encoding");
        }
        enc.extend_from_slice(&head);
        enc.extend_from_slice(&ct);
        crate::paths::write_file_0600(&self.db_path, &enc)?;
        self.flushed_changes.set(self.conn.total_changes());
        self.existed_on_open.set(true);
        Ok(())
    }
}

impl Drop for SqliteProvider {
    fn drop(&mut self) {
        if !self.readonly
            && (!self.existed_on_open.get() || self.conn.total_changes() > self.flushed_changes.get())
        {
            let _ = self.flush();
        }
    }
}

impl OpenMlsProvider for SqliteProvider {
    type CryptoProvider = LibcruxCrypto;
    type RandProvider = LibcruxCrypto;
    type StorageProvider = SqliteStorageProvider<PlainJsonCodec, Rc<Connection>>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

/// Canonical payload stored inside MLS BasicCredential.
#[derive(Debug, Clone, Serialize, SerdeDeserialize, PartialEq, Eq)]
pub struct MemberCredential {
    pub member_id: String,
    pub name: String,
}

impl MemberCredential {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(crate::protocol::is_valid_member_id_bytes(self.member_id.as_bytes()), "invalid member_id");
        anyhow::ensure!(crate::protocol::is_valid_member_name_bytes(self.name.as_bytes()), "invalid member name (must be 1..=128 printable UTF-8 bytes without control or Bidi characters)");
        Ok(())
    }

    pub fn to_basic_credential(&self) -> anyhow::Result<BasicCredential> {
        self.validate()?;
        Ok(BasicCredential::new(serde_json::to_vec(self)?))
    }

    pub fn from_credential(cred: &Credential) -> anyhow::Result<Self> {
        let basic = BasicCredential::try_from(cred.clone())
            .map_err(|e| anyhow::anyhow!("not a BasicCredential: {:?}", e))?;
        let parsed: Self = serde_json::from_slice(basic.identity())?;
        parsed.validate()?;
        Ok(parsed)
    }
}

/// Generate a signing key in the OpenMLS store.
pub fn generate_signing_keys(provider: &SqliteProvider) -> anyhow::Result<SignatureKeyPair> {
    let keys = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())
        .map_err(|e| anyhow::anyhow!("keygen failed: {:?}", e))?;
    keys.store(provider.storage())
        .map_err(|e| anyhow::anyhow!("failed to store signing key: {}", e))?;
    Ok(keys)
}

/// Load a persisted SignatureKeyPair from the SQLite store by public key.
pub fn load_signing_keys(
    provider: &SqliteProvider,
    public_key: &[u8],
) -> anyhow::Result<SignatureKeyPair> {
    SignatureKeyPair::read(
        provider.storage(),
        public_key,
        CIPHERSUITE.signature_algorithm(),
    )
    .ok_or_else(|| anyhow::anyhow!("signing key not found in local MLS store"))
}

/// Sign arbitrary bytes with a SignatureKeyPair.
pub fn sign_bytes(keys: &SignatureKeyPair, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
    keys.sign(payload)
        .map_err(|e| anyhow::anyhow!("signing failed: {:?}", e))
}

fn group_create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .lifetime(Lifetime::init(0, u64::MAX))
        .build()
}

fn group_join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .build()
}

/// Create a new OpenMLS group with an explicit 16-byte group ID.
pub fn create_group(
    provider: &SqliteProvider,
    keys: &SignatureKeyPair,
    group_id: &[u8],
    cred: &MemberCredential,
) -> anyhow::Result<MlsGroup> {
    let cwk = CredentialWithKey {
        credential: cred.to_basic_credential()?.into(),
        signature_key: keys.to_public_vec().into(),
    };
    let group = MlsGroup::new_with_group_id(
        provider,
        keys,
        &group_create_config(),
        GroupId::from_slice(group_id),
        cwk,
    )
    .map_err(|e| anyhow::anyhow!("failed to create MLS group: {}", e))?;
    Ok(group)
}

/// Load an existing OpenMLS group from local SQLite storage.
pub fn load_group(provider: &SqliteProvider, group_id: &[u8]) -> anyhow::Result<MlsGroup> {
    MlsGroup::load(provider.storage(), &GroupId::from_slice(group_id))
        .map_err(|e| anyhow::anyhow!("failed to load MLS group: {}", e))?
        .ok_or_else(|| anyhow::anyhow!("MLS group not found in local store"))
}

/// Generate a TLS-encoded KeyPackage for joining (private bundle persisted in SQLite).
/// Uses `Lifetime::init(0, u64::MAX)` so long-lived Git repos & historical `Add` commit replays
/// never brick after OpenMLS's default 90-day wall-clock expiry.
pub(crate) fn generate_key_package(
    provider: &SqliteProvider,
    keys: &SignatureKeyPair,
    cred: &MemberCredential,
) -> anyhow::Result<Vec<u8>> {
    let cwk = CredentialWithKey {
        credential: cred.to_basic_credential()?.into(),
        signature_key: keys.to_public_vec().into(),
    };
    let bundle = KeyPackage::builder()
        .key_package_lifetime(Lifetime::init(0, u64::MAX))
        .build(CIPHERSUITE, provider, keys, cwk)
        .map_err(|e| anyhow::anyhow!("failed to build KeyPackage: {}", e))?;
    let kp_bytes = bundle
        .key_package()
        .tls_serialize_detached()
        .map_err(|e| anyhow::anyhow!("failed to serialize KeyPackage: {}", e))?;
    Ok(kp_bytes)
}

fn parse_key_package_with(crypto: &impl OpenMlsCrypto, kp_bytes: &[u8]) -> anyhow::Result<(KeyPackage, MemberCredential)> {
    anyhow::ensure!(
        !kp_bytes.is_empty() && kp_bytes.len() <= crate::protocol::MAX_KEY_PACKAGE_BYTES,
        "KeyPackage size {} exceeds limit ({} bytes)", kp_bytes.len(), crate::protocol::MAX_KEY_PACKAGE_BYTES
    );
    let kp_in = KeyPackageIn::tls_deserialize_exact(kp_bytes)
        .map_err(|e| anyhow::anyhow!("invalid KeyPackage encoding: {}", e))?;
    let kp = kp_in
        .validate(crypto, ProtocolVersion::Mls10)
        .map_err(|e| anyhow::anyhow!("KeyPackage validation failed: {}", e))?;
    let cred = MemberCredential::from_credential(kp.leaf_node().credential())?;
    Ok((kp, cred))
}

/// Parse and validate a TLS-encoded KeyPackage, returning its validated KeyPackage and credential.
pub fn parse_key_package(provider: &SqliteProvider, kp_bytes: &[u8]) -> anyhow::Result<(KeyPackage, MemberCredential)> {
    parse_key_package_with(provider.crypto(), kp_bytes)
}

/// Inspect a KeyPackage without requiring a local SQLite provider (for `ls` / hooks).
pub(crate) fn inspect_key_package(kp_bytes: &[u8]) -> anyhow::Result<MemberCredential> {
    let crypto = LibcruxCrypto::new().map_err(|e| anyhow::anyhow!("libcrux crypto init failed: {:?}", e))?;
    Ok(parse_key_package_with(&crypto, kp_bytes)?.1)
}

/// Add a member to the group (rejects duplicate member_ids). Returns (commit_tls_bytes, welcome_tls_bytes, new_epoch).
pub fn add_member(
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    keys: &SignatureKeyPair,
    kp: KeyPackage,
) -> anyhow::Result<(Vec<u8>, Vec<u8>, u64)> {
    let new_cred = MemberCredential::from_credential(kp.leaf_node().credential())?;
    if roster(group)?.iter().any(|m| m.member_id == new_cred.member_id) {
        anyhow::bail!("member_id '{}' is already present in the MLS roster", new_cred.member_id);
    }
    add_checked(provider, group, keys, &[kp])
}

// The CLI already checked the authenticated predecessor without enumerating OpenMLS.
pub(crate) fn add_checked(provider: &SqliteProvider, group: &mut MlsGroup, keys: &SignatureKeyPair, packages: &[KeyPackage]) -> anyhow::Result<(Vec<u8>, Vec<u8>, u64)> {
    let (commit_out, welcome_out, _group_info) = group
        .add_members(provider, keys, packages)
        .map_err(|e| anyhow::anyhow!("MLS add_members failed: {}", e))?;
    group
        .merge_pending_commit(provider)
        .map_err(|e| anyhow::anyhow!("MLS merge_pending_commit failed: {}", e))?;

    let commit_bytes = commit_out
        .to_bytes()
        .map_err(|e| anyhow::anyhow!("failed to serialize Commit: {}", e))?;
    let welcome_bytes = welcome_out
        .to_bytes()
        .map_err(|e| anyhow::anyhow!("failed to serialize Welcome: {}", e))?;
    Ok((commit_bytes, welcome_bytes, group.epoch().as_u64()))
}

/// Remove a batch by leaf index.
pub(crate) fn remove_members(
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    keys: &SignatureKeyPair,
    indices: &[LeafNodeIndex],
) -> anyhow::Result<(Vec<u8>, u64)> {
    let (commit_out, _welcome, _group_info) = group
        .remove_members(provider, keys, indices)
        .map_err(|e| anyhow::anyhow!("MLS remove_members failed: {}", e))?;
    group
        .merge_pending_commit(provider)
        .map_err(|e| anyhow::anyhow!("MLS merge_pending_commit failed: {}", e))?;
    let commit_bytes = commit_out
        .to_bytes()
        .map_err(|e| anyhow::anyhow!("failed to serialize Commit: {}", e))?;
    Ok((commit_bytes, group.epoch().as_u64()))
}

/// Rotate BOTH the caller's HPKE leaf encryption key AND Ed25519 signing keypair (full PCS).
/// Returns `(commit_tls_bytes, new_epoch, new_signing_public_key_bytes)`.
pub fn self_update_with_new_signer(
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    old_keys: &SignatureKeyPair,
    cred: &MemberCredential,
) -> anyhow::Result<(Vec<u8>, u64, Vec<u8>)> {
    let new_keys = generate_signing_keys(provider)?;
    let new_pub = new_keys.to_public_vec();
    let new_cwk = CredentialWithKey {
        credential: cred.to_basic_credential()?.into(),
        signature_key: new_pub.clone().into(),
    };
    let bundle = NewSignerBundle {
        signer: &new_keys,
        credential_with_key: new_cwk,
    };
    let (commit_out, _welcome, _group_info) = group
        .self_update_with_new_signer(provider, old_keys, bundle, LeafNodeParameters::default())
        .map_err(|e| anyhow::anyhow!("MLS self_update_with_new_signer failed: {}", e))?
        .into_contents();
    group
        .merge_pending_commit(provider)
        .map_err(|e| anyhow::anyhow!("MLS merge_pending_commit failed: {}", e))?;
    // Delete the retired Ed25519 signing keypair from SQLite immediately for true PCS at rest
    // (PRAGMA secure_delete = ON overwrites freed pages; CAS rollback restores mls.sqlite.bak on push race).
    let _ = SignatureKeyPair::delete(
        provider.storage(),
        old_keys.public(),
        old_keys.signature_scheme(),
    );
    let commit_bytes = commit_out
        .to_bytes()
        .map_err(|e| anyhow::anyhow!("failed to serialize Commit: {}", e))?;
    Ok((commit_bytes, group.epoch().as_u64(), new_pub))
}

/// Authenticated identity of the MLS member who signed the Welcome's GroupInfo.
#[derive(Debug, Clone)]
pub struct WelcomeSender {
    pub member_id: String,
    pub name: String,
    pub signature_key: Vec<u8>,
}

/// Join a group from TLS-encoded Welcome bytes, returning both the joined group and the
/// authenticated `welcome_sender` who actually signed `GroupInfo` (prevents KeyPackage replay).
pub(crate) fn join_from_welcome(
    provider: &SqliteProvider,
    welcome_bytes: &[u8],
) -> anyhow::Result<(MlsGroup, WelcomeSender)> {
    let msg_in = MlsMessageIn::tls_deserialize_exact(welcome_bytes)
        .map_err(|e| anyhow::anyhow!("invalid Welcome message: {}", e))?;
    let welcome = match msg_in.extract() {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => anyhow::bail!("MLS message is not a Welcome"),
    };
    let staged = StagedWelcome::build_from_welcome(provider, &group_join_config(), welcome)
        .map_err(|e| anyhow::anyhow!("failed to build Welcome: {}", e))?
        .skip_lifetime_validation()
        .build()
        .map_err(|e| anyhow::anyhow!("failed to stage Welcome: {}", e))?;
    let sender_leaf = staged
        .welcome_sender()
        .map_err(|e| anyhow::anyhow!("failed to identify Welcome sender: {}", e))?;
    let sender_cred = MemberCredential::from_credential(sender_leaf.credential())?;
    let sender = WelcomeSender {
        member_id: sender_cred.member_id,
        name: sender_cred.name,
        signature_key: sender_leaf.signature_key().as_slice().to_vec(),
    };
    let group = staged
        .into_group(provider)
        .map_err(|e| anyhow::anyhow!("failed to join group from Welcome: {}", e))?;
    Ok((group, sender))
}

/// Process and merge an incoming TLS-encoded MLS Commit. Returns the new epoch.
pub(crate) fn process_commit(
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    commit_bytes: &[u8],
    author: &str,
    change: &Change,
) -> anyhow::Result<u64> {
    let msg_in = MlsMessageIn::tls_deserialize_exact(commit_bytes)
        .map_err(|e| anyhow::anyhow!("invalid Commit message: {}", e))?;
    let proto_msg = msg_in
        .try_into_protocol_message()
        .map_err(|e| anyhow::anyhow!("MLS message is not a ProtocolMessage: {}", e))?;
    // Processing consumes a receive secret even for self-removal. Keep eviction replayable.
    let receive = provider.conn.unchecked_transaction()?;
    let processed = group
        .process_message(provider, proto_msg)
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("OwnPrivateMessage") || msg.contains("own message") {
                anyhow::anyhow!(
                    "cannot replay an MLS Commit authored by this same device (stale local state?); \
                     re-join via another active member or device"
                )
            } else {
                anyhow::anyhow!("MLS process_message failed: {}", msg)
            }
        })?;
    let Sender::Member(idx) = *processed.sender() else { anyhow::bail!("external MLS commit") };
    let old = group.member_at(idx).context("missing MLS sender")?;
    ensure!(MemberCredential::from_credential(&old.credential)?.member_id == author, "wrong MLS author");
    match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged) => {
            // Check the complete public effect, including an optional committer path, before merge.
            let count = staged.queued_proposals().count();
            let path = staged.update_path_leaf_node();
            if count > 0 {
                ensure!(path.is_none_or(|l| l.credential() == &old.credential && l.signature_key().as_slice() == old.signature_key), "unexpected signer change");
            }
            let matches = match change {
                Change::Remove(ids) => {
                    let mut actual = Vec::new();
                    for r in staged.remove_proposals() {
                        let target = group.member(r.remove_proposal().removed()).context("missing removal target")?;
                        actual.push(MemberCredential::from_credential(target)?.member_id);
                    }
                    actual.sort_unstable();
                    count == ids.len() && actual == *ids
                }
                Change::Put(ms) => {
                    let mut leaves: Vec<_> = staged.queued_proposals().filter_map(|q| match q.proposal() {
                        Proposal::Add(a) => Some(a.key_package().leaf_node()), _ => None,
                    }).collect();
                    ensure!(leaves.len() == count, "unexpected MLS proposal");
                    if count == 0 { leaves.push(path.context("missing signer update")?); }
                    let mut actual = Vec::new();
                    for leaf in leaves {
                        let cred = MemberCredential::from_credential(leaf.credential())?;
                        ensure!((cred.member_id == author) == (count == 0), "invalid rotation");
                        actual.push(ArchivedMember { member_id: cred.member_id, name: cred.name, signature_key: leaf.signature_key().as_slice().to_vec() });
                    }
                    actual.sort_unstable();
                    actual == *ms
                }
            };
            ensure!(matches, "MLS commit disagrees with signed roster change");
            if staged.self_removed() {
                // Leave local SQLite at the last authorized epoch so `git reset --hard HEAD` works.
                return Err(EvictedError(group.epoch().as_u64() + 1).into());
            }
            receive.commit()?;
            group
                .merge_staged_commit(provider, *staged)
                .map_err(|e| anyhow::anyhow!("MLS merge_staged_commit failed: {}", e))?;
            Ok(group.epoch().as_u64())
        }
        other => anyhow::bail!(
            "expected MLS Commit message, got {:?}",
            other
        ),
    }
}

/// Export the RFC 9420 §8.7 epoch authenticator (cryptographically binds tree_hash + transcript_hash).
pub fn tree_hash(group: &MlsGroup) -> Vec<u8> {
    group.epoch_authenticator().as_slice().to_vec()
}

/// Export the 32-byte epoch secret for the group's current epoch.
pub fn export_epoch_secret(
    provider: &SqliteProvider,
    group: &MlsGroup,
) -> anyhow::Result<Vec<u8>> {
    group
        .export_secret(provider.crypto(), EPOCH_SECRET_LABEL, &[], 32)
        .map_err(|e| anyhow::anyhow!("MLS export_secret failed: {}", e))
}

/// Return all active members from the authenticated OpenMLS ratchet tree.
pub fn roster(group: &MlsGroup) -> anyhow::Result<Vec<ArchivedMember>> {
    let mut members = Vec::new();
    for m in group.members() {
        let cred = MemberCredential::from_credential(&m.credential)?;
        members.push(ArchivedMember {
            member_id: cred.member_id,
            name: cred.name,
            signature_key: m.signature_key,
        });
    }
    Ok(members)
}

/// Stateless wire check verifying `commit_bytes` is a valid MLS Commit for `(expected_group_id, expected_epoch)`.
pub(crate) fn validate_commit_wire(
    commit_bytes: &[u8],
    expected_group_id: &[u8],
    expected_epoch: u64,
) -> anyhow::Result<()> {
    use openmls::prelude::ContentType;
    let msg_in = MlsMessageIn::tls_deserialize_exact(commit_bytes)
        .map_err(|e| anyhow::anyhow!("invalid commit.mls wire encoding: {}", e))?;
    let proto = msg_in
        .try_into_protocol_message()
        .map_err(|e| anyhow::anyhow!("commit.mls is not an MLS ProtocolMessage: {}", e))?;
    if proto.content_type() != ContentType::Commit {
        anyhow::bail!("commit.mls is not an MLS Commit message");
    }
    if proto.group_id().as_slice() != expected_group_id {
        anyhow::bail!("commit.mls group_id mismatch");
    }
    if proto.epoch().as_u64() != expected_epoch {
        anyhow::bail!(
            "commit.mls epoch mismatch: expected {}, got {}",
            expected_epoch,
            proto.epoch().as_u64()
        );
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod scale;

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn open_test(db: &Path, sk: &StorageKey) -> anyhow::Result<SqliteProvider> {
        let lock = crate::paths::SyncLock::exclusive(&db.with_extension("lock"))?;
        SqliteProvider::open_locked(db, sk, &lock)
    }

    #[test]
    fn live_signer_is_bound_to_the_exact_epoch_and_atomic_image() -> anyhow::Result<()> {
        let tmp = TempDir::new()?;
        let db = tmp.path().join("mls.sqlite");
        let sk = Zeroizing::new([1; 32]);
        let p = open_test(&db, &sk)?;
        let k = generate_signing_keys(&p)?;
        let cred = MemberCredential { member_id: "a".into(), name: "a".into() };
        let g = create_group(&p, &k, b"group", &cred)?;
        p.flush_live(&g, "tip")?;
        assert_eq!(live_signer(&db, &sk, "tip")?.public(), k.public());
        assert!(live_signer(&db, &sk, "sibling").is_err());
        let first = std::fs::read(&db)?;
        let candidate = SqliteProvider::open_readonly_memory(&db, &sk)?;
        assert!(candidate.unchanged(&db, &sk)?);
        p.flush_live(&g, "tip")?;
        assert!(!candidate.unchanged(&db, &sk)?);
        let mut second = std::fs::read(&db)?;
        second[..LIVE].copy_from_slice(&first[..LIVE]);
        std::fs::write(&db, second)?;
        assert!(live_signer(&db, &sk, "tip").is_err());
        let reader = SqliteProvider::open_readonly_memory(&db, &sk)?;
        let restored = load_group(&reader, b"group")?;
        assert_eq!(tree_hash(&restored), tree_hash(&g));
        Ok(())
    }

    #[test]
    fn openmls_sqlite_add_update_remove_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let alice_db = tmp.path().join("alice.sqlite");
        let bob_db = tmp.path().join("bob.sqlite");
        let carol_db = tmp.path().join("carol.sqlite");

        let gid = crate::crypto::random_bytes::<16>();
        let alice_cred = MemberCredential { member_id: "m-alice".into(), name: "alice".into() };
        let bob_cred = MemberCredential { member_id: "m-bob".into(), name: "bob".into() };
        let carol_cred = MemberCredential { member_id: "m-carol".into(), name: "carol".into() };

        let alice_key = Zeroizing::new([0x11u8; 32]);
        let bob_key = Zeroizing::new([0x22u8; 32]);
        let carol_key = Zeroizing::new([0x33u8; 32]);

        // Alice creates group and reloads from encrypted SQLite
        let alice_pk = {
            let p = open_test(&alice_db, &alice_key).unwrap();
            let k = generate_signing_keys(&p).unwrap();
            let g = create_group(&p, &k, &gid, &alice_cred).unwrap();
            assert_eq!(g.epoch().as_u64(), 0);
            k.to_public_vec()
        };

        // Verify encrypted-at-rest: whole DB is opaque MLSE3 ciphertext (no SQLite header, no plaintext)
        // and opening with the wrong key fails immediately.
        let raw_db = std::fs::read(&alice_db).unwrap();
        assert!(!raw_db.starts_with(b"SQLite format 3"));
        assert!(!raw_db.windows(7).any(|w| w == b"m-alice"));
        {
            let wrong_key = Zeroizing::new([0xffu8; 32]);
            assert!(open_test(&alice_db, &wrong_key).is_err());
        }

        // Verify two independent SqliteProviders with DIFFERENT keys open concurrently on the SAME
        // thread NEVER cross-encrypt or corrupt each other (zero global/thread-local key state!).
        {
            let repo_a = tmp.path().join("repo_a.sqlite");
            let repo_b = tmp.path().join("repo_b.sqlite");
            let key_a = Zeroizing::new([0x31u8; 32]);
            let key_b = Zeroizing::new([0x42u8; 32]);
            let pa = open_test(&repo_a, &key_a).unwrap();
            let pb = open_test(&repo_b, &key_b).unwrap();
            let ka = generate_signing_keys(&pa).unwrap();
            let kb = generate_signing_keys(&pb).unwrap();
            create_group(&pa, &ka, b"group-a", &alice_cred).unwrap();
            create_group(&pb, &kb, b"group-b", &bob_cred).unwrap();
            drop(pa);
            drop(pb);
            let pa2 = open_test(&repo_a, &key_a).unwrap();
            let pb2 = open_test(&repo_b, &key_b).unwrap();
            assert_eq!(load_group(&pa2, b"group-a").unwrap().epoch().as_u64(), 0);
            assert_eq!(load_group(&pb2, b"group-b").unwrap().epoch().as_u64(), 0);
        }

        // Bob generates KeyPackage
        let (bob_kp_bytes, bob_pk) = {
            let p = open_test(&bob_db, &bob_key).unwrap();
            let k = generate_signing_keys(&p).unwrap();
            let kp = generate_key_package(&p, &k, &bob_cred).unwrap();
            (kp, k.to_public_vec())
        };

        // Alice adds Bob (epoch 0 -> 1)
        let (_c1, w1, e1) = {
            let p = open_test(&alice_db, &alice_key).unwrap();
            let k = load_signing_keys(&p, &alice_pk).unwrap();
            let mut g = load_group(&p, &gid).unwrap();
            let (kp, cred) = parse_key_package(&p, &bob_kp_bytes).unwrap();
            assert_eq!(cred, bob_cred);
            add_member(&p, &mut g, &k, kp).unwrap()
        };
        assert_eq!(e1, 1);

        // Bob joins from Welcome and exports matching epoch secret
        {
            let bp = open_test(&bob_db, &bob_key).unwrap();
            let (bg, sender) = join_from_welcome(&bp, &w1).unwrap();
            assert_eq!(sender.member_id, "m-alice");
            let bob_secret = export_epoch_secret(&bp, &bg).unwrap();
            drop(bp);
            let ap = open_test(&alice_db, &alice_key).unwrap();
            let ag = load_group(&ap, &gid).unwrap();
            let alice_secret = export_epoch_secret(&ap, &ag).unwrap();
            assert_eq!(alice_secret, bob_secret);
        }

        // Bob performs self_update (epoch 1 -> 2), Alice processes commit
        let (c2, e2, pk) = {
            let bp = open_test(&bob_db, &bob_key).unwrap();
            let bk = load_signing_keys(&bp, &bob_pk).unwrap();
            let mut bg = load_group(&bp, &gid).unwrap();
            let (c, ep, new_pk) =
                self_update_with_new_signer(&bp, &mut bg, &bk, &bob_cred).unwrap();
            (c, ep, new_pk)
        };
        assert_eq!(e2, 2);
        {
            let ap = open_test(&alice_db, &alice_key).unwrap();
            let mut ag = load_group(&ap, &gid).unwrap();
            let change = Change::Put(vec![ArchivedMember {member_id: bob_cred.member_id.clone(), name: bob_cred.name.clone(), signature_key: pk}]);
            assert!(process_commit(&ap, &mut ag, &c2, "m-bob", &Change::Remove(vec!["m-alice".into()])).is_err());
            let mut ag = load_group(&ap, &gid).unwrap();
            assert_eq!(process_commit(&ap, &mut ag, &c2, "m-bob", &change).unwrap(), 2);
        }

        // Reject a subset of either batch before applying any edit, including self-removal.
        let dave = MemberCredential { member_id: "m-dave".into(), name: "dave".into() };
        let dp = open_test(&tmp.path().join("dave.sqlite"), &Zeroizing::new([4; 32])).unwrap();
        let dk = generate_signing_keys(&dp).unwrap();
        let dave_kp = generate_key_package(&dp, &dk, &dave).unwrap();
        let (carol_kp_bytes, carol_pk) = {
            let p = open_test(&carol_db, &carol_key).unwrap();
            let k = generate_signing_keys(&p).unwrap();
            (generate_key_package(&p, &k, &carol_cred).unwrap(), k.to_public_vec())
        };
        let (c3, w3, _) = {
            let ap = open_test(&alice_db, &alice_key).unwrap();
            let ak = load_signing_keys(&ap, &alice_pk).unwrap();
            let mut ag = load_group(&ap, &gid).unwrap();
            let (kp, _) = parse_key_package(&ap, &carol_kp_bytes).unwrap();
            let (other, _) = parse_key_package(&ap, &dave_kp).unwrap();
            add_checked(&ap, &mut ag, &ak, &[other, kp]).unwrap()
        };
        {
            let cp = open_test(&carol_db, &carol_key).unwrap();
            let (cg, sender) = join_from_welcome(&cp, &w3).unwrap();
            assert_eq!(sender.member_id, "m-alice");
            assert_eq!(cg.epoch().as_u64(), 3);
            drop(cp);
            let bp = open_test(&bob_db, &bob_key).unwrap();
            let mut bg = load_group(&bp, &gid).unwrap();
            let carol = ArchivedMember { member_id: carol_cred.member_id, name: carol_cred.name, signature_key: carol_pk };
            assert!(process_commit(&bp, &mut bg, &c3, "m-alice", &Change::Put(vec![carol.clone()])).is_err());
            let mut bg = load_group(&bp, &gid).unwrap();
            let change = Change::Put(vec![carol, ArchivedMember {
                member_id: dave.member_id.clone(), name: dave.name.clone(), signature_key: dk.to_public_vec(),
            }]);
            assert_eq!(process_commit(&bp, &mut bg, &c3, "m-alice", &change).unwrap(), 3);
        }

        // Alice removes Bob and Dave in one epoch; Carol must derive the same exporter.
        let (c4, e4) = {
            let ap = open_test(&alice_db, &alice_key).unwrap();
            let ak = load_signing_keys(&ap, &alice_pk).unwrap();
            let mut ag = load_group(&ap, &gid).unwrap();
            let bob_idx = ag.member_leaf_index(&bob_cred.to_basic_credential().unwrap().into()).unwrap();
            let dave_idx = ag.member_leaf_index(&dave.to_basic_credential().unwrap().into()).unwrap();
            remove_members(&ap, &mut ag, &ak, &[dave_idx, bob_idx]).unwrap()
        };
        assert_eq!(e4, 4);
        let removal = Change::Remove(vec!["m-bob".into(), "m-dave".into()]);

        // A restart before identity.toml records eviction must recognize the same removal.
        for _ in 0..2 {
            let bp = open_test(&bob_db, &bob_key).unwrap();
            let mut bg = load_group(&bp, &gid).unwrap();
            let incomplete = Change::Remove(vec!["m-bob".into()]);
            let mismatch = process_commit(&bp, &mut bg, &c4, "m-alice", &incomplete).unwrap_err();
            assert!(mismatch.to_string().contains("disagrees"));
            let mut bg = load_group(&bp, &gid).unwrap();
            let err = process_commit(&bp, &mut bg, &c4, "m-alice", &removal).unwrap_err();
            assert_eq!(err.downcast_ref::<EvictedError>().unwrap().0, e4);
            bp.flush().unwrap();
        }

        let alice_secret = {
            let ap = open_test(&alice_db, &alice_key).unwrap();
            let ag = load_group(&ap, &gid).unwrap();
            export_epoch_secret(&ap, &ag).unwrap()
        };
        let cp = open_test(&carol_db, &carol_key).unwrap();
        let mut cg = load_group(&cp, &gid).unwrap();
        assert_eq!(process_commit(&cp, &mut cg, &c4, "m-alice", &removal).unwrap(), 4);
        assert_eq!(alice_secret, export_epoch_secret(&cp, &cg).unwrap());
        assert_eq!(roster(&cg).unwrap().len(), 2);
    }
}
