use std::cell::Cell;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use hkdf::Hkdf;
use openmls::prelude::tls_codec::{Deserialize, Serialize as TlsSerialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::CryptoProvider as LibcruxCrypto;
use openmls_sqlite_storage::{Codec, Connection, SqliteStorageProvider};
use openmls_traits::random::OpenMlsRand;
use openmls_traits::signatures::Signer;
use openmls_traits::OpenMlsProvider;
use rusqlite::MAIN_DB;
use serde::{de::DeserializeOwned, Deserialize as SerdeDeserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::keychain::StorageKey;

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
        serde_json::to_vec(value).map_err(|e| CodecError(e.to_string()))
    }

    fn from_slice<T: DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice).map_err(|e| CodecError(e.to_string()))
    }
}

fn encrypt_sqlite_blob(key: &[u8; 32], plain_db: &[u8]) -> anyhow::Result<Vec<u8>> {
    let (nonce, ct) = crate::aead::aead_siv_encrypt(key, plain_db, SQLITE_AAD_V3)?;
    let mut out = Vec::with_capacity(SQLITE_MAGIC_V3.len() + nonce.len() + ct.len());
    out.extend_from_slice(SQLITE_MAGIC_V3);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn decrypt_sqlite_blob(key: &[u8; 32], raw: &[u8]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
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
    initial_changes: u64,
    existed_on_open: bool,
}

impl SqliteProvider {
    /// Open (or create) the encrypted SQLite MLS store with `storage_key` and run schema migrations.
    pub fn open(db_path: &Path, storage_key: &StorageKey) -> anyhow::Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let crypto = LibcruxCrypto::new().map_err(|e| anyhow::anyhow!("libcrux crypto init failed: {:?}", e))?;
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA secure_delete = ON;")?;
        let existed_on_open = db_path.exists() && std::fs::metadata(db_path).map(|m| m.len() > 0).unwrap_or(false);
        if existed_on_open {
            let raw = std::fs::read(db_path)?;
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
            initial_changes,
            existed_on_open,
        };
        if !existed_on_open {
            provider.flush()?;
        }
        Ok(provider)
    }

    /// Atomically encrypt and persist the entire SQLite database to disk (`temp + sync_all + rename`).
    pub fn flush(&self) -> anyhow::Result<()> {
        let data = self.conn.serialize(MAIN_DB)?;
        let enc = encrypt_sqlite_blob(&self.storage_key, &data)?;
        crate::paths::write_file_0600(&self.db_path, &enc)
    }
}

impl Drop for SqliteProvider {
    fn drop(&mut self) {
        if !self.existed_on_open || self.conn.total_changes() > self.initial_changes {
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
    pub fn to_basic_credential(&self) -> anyhow::Result<BasicCredential> {
        Ok(BasicCredential::new(serde_json::to_vec(self)?))
    }

    pub fn from_credential(cred: &Credential) -> anyhow::Result<Self> {
        let basic = BasicCredential::try_from(cred.clone())
            .map_err(|e| anyhow::anyhow!("not a BasicCredential: {:?}", e))?;
        Ok(serde_json::from_slice(basic.identity())?)
    }
}

/// Authenticated member entry extracted from the OpenMLS ratchet tree.
#[derive(Debug, Clone)]
pub struct RosterMember {
    pub index: LeafNodeIndex,
    pub member_id: String,
    pub name: String,
    pub signature_key: Vec<u8>,
}

/// Generate a fresh Ed25519 SignatureKeyPair and persist it in the SQLite store.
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
pub fn generate_key_package(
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

/// Parse and validate a TLS-encoded KeyPackage, returning its validated KeyPackage and credential.
pub fn parse_key_package(
    provider: &SqliteProvider,
    kp_bytes: &[u8],
) -> anyhow::Result<(KeyPackage, MemberCredential)> {
    let kp_in = KeyPackageIn::tls_deserialize_exact(kp_bytes)
        .map_err(|e| anyhow::anyhow!("invalid KeyPackage encoding: {}", e))?;
    let kp = kp_in
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .map_err(|e| anyhow::anyhow!("KeyPackage validation failed: {}", e))?;
    let cred = MemberCredential::from_credential(kp.leaf_node().credential())?;
    Ok((kp, cred))
}

/// Inspect a KeyPackage without requiring a local SQLite provider (for `review`).
pub fn inspect_key_package(kp_bytes: &[u8]) -> anyhow::Result<MemberCredential> {
    let crypto = LibcruxCrypto::new()
        .map_err(|e| anyhow::anyhow!("libcrux crypto init failed: {:?}", e))?;
    let kp_in = KeyPackageIn::tls_deserialize_exact(kp_bytes)
        .map_err(|e| anyhow::anyhow!("invalid KeyPackage encoding: {}", e))?;
    let kp = kp_in
        .validate(&crypto, ProtocolVersion::Mls10)
        .map_err(|e| anyhow::anyhow!("KeyPackage validation failed: {}", e))?;
    MemberCredential::from_credential(kp.leaf_node().credential())
}

/// Add one or more members atomically (rejects duplicate member_ids). Returns (commit_tls_bytes, welcome_tls_bytes, new_epoch).
pub fn add_members(
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    keys: &SignatureKeyPair,
    kps: &[KeyPackage],
) -> anyhow::Result<(Vec<u8>, Vec<u8>, u64)> {
    let existing = roster(group)?;
    let mut seen = std::collections::HashSet::new();
    for kp in kps {
        let new_cred = MemberCredential::from_credential(kp.leaf_node().credential())?;
        if existing.iter().any(|m| m.member_id == new_cred.member_id)
            || !seen.insert(new_cred.member_id.clone())
        {
            anyhow::bail!("member_id '{}' is already present in the MLS roster", new_cred.member_id);
        }
    }
    let (commit_out, welcome_out, _group_info) = group
        .add_members(provider, keys, kps)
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

/// Add a single member to the group (rejects duplicate member_ids).
pub fn add_member(
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    keys: &SignatureKeyPair,
    kp: KeyPackage,
) -> anyhow::Result<(Vec<u8>, Vec<u8>, u64)> {
    add_members(provider, group, keys, &[kp])
}

/// Deterministic HKDF-SHA256 DRBG implementing `OpenMlsRand` for offline Recovery Leaf derivation.
/// Feeds standard unmodified OpenMLS + HACL*/F* `libcrux` X-Wing `KeyPackage` generation so a
/// single 32-byte recovery key regenerates the exact bit-for-bit `KeyPackage` and private keys
/// years later on a brand-new machine.
struct DeterministicRand {
    ikm: Zeroizing<Vec<u8>>,
    counter: Cell<u64>,
}

impl DeterministicRand {
    fn new(recovery_key: &[u8; 32], group_id: &[u8], member_id: &str) -> Self {
        let mut ikm = Vec::with_capacity(32 + group_id.len() + member_id.len());
        ikm.extend_from_slice(recovery_key);
        ikm.extend_from_slice(group_id);
        ikm.extend_from_slice(member_id.as_bytes());
        Self {
            ikm: Zeroizing::new(ikm),
            counter: Cell::new(0),
        }
    }
}

#[derive(Debug)]
struct DeterministicRandError;

impl std::fmt::Display for DeterministicRandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("deterministic RNG error")
    }
}

impl std::error::Error for DeterministicRandError {}

impl OpenMlsRand for DeterministicRand {
    type Error = DeterministicRandError;

    fn random_array<const N: usize>(&self) -> Result<[u8; N], Self::Error> {
        let v = self.random_vec(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(&v);
        Ok(out)
    }

    fn random_vec(&self, len: usize) -> Result<Vec<u8>, Self::Error> {
        let hk = Hkdf::<Sha256>::new(Some(b"mlsgit-recovery-drbg-v1"), &self.ikm);
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let c = self.counter.get();
            self.counter.set(c + 1);
            let mut block = [0u8; 32];
            hk.expand(&c.to_be_bytes(), &mut block)
                .map_err(|_| DeterministicRandError)?;
            let take = (len - out.len()).min(32);
            out.extend_from_slice(&block[..take]);
        }
        Ok(out)
    }
}

struct SeededProvider<'a> {
    inner: &'a SqliteProvider,
    rand: DeterministicRand,
}

impl<'a> OpenMlsProvider for SeededProvider<'a> {
    type CryptoProvider = LibcruxCrypto;
    type RandProvider = DeterministicRand;
    type StorageProvider = SqliteStorageProvider<PlainJsonCodec, Rc<Connection>>;

    fn storage(&self) -> &Self::StorageProvider {
        self.inner.storage()
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        self.inner.crypto()
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.rand
    }
}

/// Format a 32-byte recovery key as `mlsgit-rec-<64 lowercase hex>`.
pub fn format_recovery_key(key: &[u8; 32]) -> String {
    let mut s = String::with_capacity(11 + 64);
    s.push_str("mlsgit-rec-");
    for b in key {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

/// Parse a `mlsgit-rec-<64 hex>` (or raw 64-hex) recovery key into 32 zeroizing bytes.
pub fn parse_recovery_key(raw: &str) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let hex = raw.trim().strip_prefix("mlsgit-rec-").unwrap_or(raw.trim());
    let arr = crate::aead::parse_hex_32(hex.as_bytes())
        .map_err(|_| anyhow::anyhow!("invalid recovery key (expected mlsgit-rec-<64 hex chars>)"))?;
    Ok(Zeroizing::new(arr))
}

/// Deterministically derive the recovery leaf's Ed25519 signing keypair + X-Wing `KeyPackage`
/// from `(recovery_key, group_id, cred)` with non-expiring `Lifetime::init(0, u64::MAX)`,
/// storing the private bundle in `provider`.
pub fn generate_recovery_key_package(
    provider: &SqliteProvider,
    recovery_key: &[u8; 32],
    group_id: &[u8],
    cred: &MemberCredential,
) -> anyhow::Result<(Vec<u8>, SignatureKeyPair)> {
    let hk = Hkdf::<Sha256>::new(Some(b"mlsgit-recovery-ed25519-v1"), recovery_key);
    let mut info = Vec::with_capacity(group_id.len() + cred.member_id.len());
    info.extend_from_slice(group_id);
    info.extend_from_slice(cred.member_id.as_bytes());
    let mut sk_seed = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut sk_seed[..])
        .map_err(|_| anyhow::anyhow!("HKDF expand failed for recovery signing key"))?;
    let pk = crate::aead::ed25519_public_from_seed(&sk_seed);
    let keys = SignatureKeyPair::from_raw(
        CIPHERSUITE.signature_algorithm(),
        sk_seed.to_vec(),
        pk.to_vec(),
    );
    keys.store(provider.storage())
        .map_err(|e| anyhow::anyhow!("failed to store recovery signing keys: {}", e))?;

    let seeded = SeededProvider {
        inner: provider,
        rand: DeterministicRand::new(recovery_key, group_id, &cred.member_id),
    };
    let cwk = CredentialWithKey {
        credential: cred.to_basic_credential()?.into(),
        signature_key: keys.to_public_vec().into(),
    };
    // Non-expiring lifetime so neither new joins nor multi-year commit replay ever hit wall-clock expiry!
    let lifetime = Lifetime::init(0, u64::MAX);
    let bundle = KeyPackage::builder()
        .key_package_lifetime(lifetime)
        .build(CIPHERSUITE, &seeded, &keys, cwk)
        .map_err(|e| anyhow::anyhow!("failed to build deterministic recovery KeyPackage: {}", e))?;
    let kp_bytes = bundle
        .key_package()
        .tls_serialize_detached()
        .map_err(|e| anyhow::anyhow!("failed to serialize recovery KeyPackage: {}", e))?;
    Ok((kp_bytes, keys))
}

/// Remove one or more members atomically by leaf indices. Returns (commit_tls_bytes, new_epoch).
pub fn remove_members(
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

/// Remove a member by leaf index. Returns (commit_tls_bytes, new_epoch).
pub fn remove_member(
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    keys: &SignatureKeyPair,
    index: LeafNodeIndex,
) -> anyhow::Result<(Vec<u8>, u64)> {
    remove_members(provider, group, keys, &[index])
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
pub fn join_from_welcome(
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
pub fn process_commit(
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    commit_bytes: &[u8],
) -> anyhow::Result<u64> {
    let msg_in = MlsMessageIn::tls_deserialize_exact(commit_bytes)
        .map_err(|e| anyhow::anyhow!("invalid Commit message: {}", e))?;
    let proto_msg = msg_in
        .try_into_protocol_message()
        .map_err(|e| anyhow::anyhow!("MLS message is not a ProtocolMessage: {}", e))?;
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
    match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged) => {
            if staged.self_removed() {
                // Leave local SQLite at the last authorized epoch so `git reset --hard HEAD` works.
                return Err(EvictedError(group.epoch().as_u64() + 1).into());
            }
            group
                .merge_staged_commit(provider, *staged)
                .map_err(|e| anyhow::anyhow!("MLS merge_staged_commit failed: {}", e))?;
            // Reject duplicate member_id injection via Lean-verified `validate_roster_unique`!
            let id_hashes: Vec<[u8; 32]> = roster(group)?
                .into_iter()
                .map(|m| {
                    mlsgit_tcb::archive::hash_meta_bytes(m.member_id.as_bytes())
                        .try_into()
                        .unwrap_or([0u8; 32])
                })
                .collect();
            if !mlsgit_tcb::protocol::validate_roster_unique(&id_hashes) {
                anyhow::bail!(
                    "MLS commit injected duplicate member_id into roster (shadowing attack rejected)"
                );
            }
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
pub fn roster(group: &MlsGroup) -> anyhow::Result<Vec<RosterMember>> {
    let mut members = Vec::new();
    for m in group.members() {
        let cred = MemberCredential::from_credential(&m.credential)?;
        members.push(RosterMember {
            index: m.index,
            member_id: cred.member_id,
            name: cred.name,
            signature_key: m.signature_key,
        });
    }
    Ok(members)
}

/// Stateless wire check verifying `commit_bytes` is a valid MLS Commit for `(expected_group_id, expected_epoch)`.
pub fn validate_commit_wire(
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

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
            let p = SqliteProvider::open(&alice_db, &alice_key).unwrap();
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
            assert!(SqliteProvider::open(&alice_db, &wrong_key).is_err());
        }

        // Verify two independent SqliteProviders with DIFFERENT keys open concurrently on the SAME
        // thread NEVER cross-encrypt or corrupt each other (zero global/thread-local key state!).
        {
            let repo_a = tmp.path().join("repo_a.sqlite");
            let repo_b = tmp.path().join("repo_b.sqlite");
            let key_a = Zeroizing::new([0x31u8; 32]);
            let key_b = Zeroizing::new([0x42u8; 32]);
            let pa = SqliteProvider::open(&repo_a, &key_a).unwrap();
            let pb = SqliteProvider::open(&repo_b, &key_b).unwrap();
            let ka = generate_signing_keys(&pa).unwrap();
            let kb = generate_signing_keys(&pb).unwrap();
            create_group(&pa, &ka, b"group-a", &alice_cred).unwrap();
            create_group(&pb, &kb, b"group-b", &bob_cred).unwrap();
            drop(pa);
            drop(pb);
            let pa2 = SqliteProvider::open(&repo_a, &key_a).unwrap();
            let pb2 = SqliteProvider::open(&repo_b, &key_b).unwrap();
            assert_eq!(load_group(&pa2, b"group-a").unwrap().epoch().as_u64(), 0);
            assert_eq!(load_group(&pb2, b"group-b").unwrap().epoch().as_u64(), 0);
        }

        // Bob generates KeyPackage
        let (bob_kp_bytes, bob_pk) = {
            let p = SqliteProvider::open(&bob_db, &bob_key).unwrap();
            let k = generate_signing_keys(&p).unwrap();
            let kp = generate_key_package(&p, &k, &bob_cred).unwrap();
            (kp, k.to_public_vec())
        };

        // Alice adds Bob (epoch 0 -> 1)
        let (_c1, w1, e1) = {
            let p = SqliteProvider::open(&alice_db, &alice_key).unwrap();
            let k = load_signing_keys(&p, &alice_pk).unwrap();
            let mut g = load_group(&p, &gid).unwrap();
            let (kp, cred) = parse_key_package(&p, &bob_kp_bytes).unwrap();
            assert_eq!(cred, bob_cred);
            add_member(&p, &mut g, &k, kp).unwrap()
        };
        assert_eq!(e1, 1);

        // Bob joins from Welcome and exports matching epoch secret
        {
            let bp = SqliteProvider::open(&bob_db, &bob_key).unwrap();
            let (bg, sender) = join_from_welcome(&bp, &w1).unwrap();
            assert_eq!(sender.member_id, "m-alice");
            let bob_secret = export_epoch_secret(&bp, &bg).unwrap();
            drop(bp);
            let ap = SqliteProvider::open(&alice_db, &alice_key).unwrap();
            let ag = load_group(&ap, &gid).unwrap();
            let alice_secret = export_epoch_secret(&ap, &ag).unwrap();
            assert_eq!(alice_secret, bob_secret);
        }

        // Bob performs self_update (epoch 1 -> 2), Alice processes commit
        let (c2, e2) = {
            let bp = SqliteProvider::open(&bob_db, &bob_key).unwrap();
            let bk = load_signing_keys(&bp, &bob_pk).unwrap();
            let mut bg = load_group(&bp, &gid).unwrap();
            let (c, ep, _new_pk) =
                self_update_with_new_signer(&bp, &mut bg, &bk, &bob_cred).unwrap();
            (c, ep)
        };
        assert_eq!(e2, 2);
        {
            let ap = SqliteProvider::open(&alice_db, &alice_key).unwrap();
            let mut ag = load_group(&ap, &gid).unwrap();
            assert_eq!(process_commit(&ap, &mut ag, &c2).unwrap(), 2);
        }

        // Carol joins (epoch 2 -> 3), then Alice removes Bob (epoch 3 -> 4)
        let carol_kp_bytes = {
            let p = SqliteProvider::open(&carol_db, &carol_key).unwrap();
            let k = generate_signing_keys(&p).unwrap();
            generate_key_package(&p, &k, &carol_cred).unwrap()
        };
        let (c3, w3, _) = {
            let ap = SqliteProvider::open(&alice_db, &alice_key).unwrap();
            let ak = load_signing_keys(&ap, &alice_pk).unwrap();
            let mut ag = load_group(&ap, &gid).unwrap();
            let (kp, _) = parse_key_package(&ap, &carol_kp_bytes).unwrap();
            add_member(&ap, &mut ag, &ak, kp).unwrap()
        };
        {
            let cp = SqliteProvider::open(&carol_db, &carol_key).unwrap();
            let (cg, sender) = join_from_welcome(&cp, &w3).unwrap();
            assert_eq!(sender.member_id, "m-alice");
            assert_eq!(cg.epoch().as_u64(), 3);
            drop(cp);
            let bp = SqliteProvider::open(&bob_db, &bob_key).unwrap();
            let mut bg = load_group(&bp, &gid).unwrap();
            assert_eq!(process_commit(&bp, &mut bg, &c3).unwrap(), 3);
        }

        // Alice removes Bob; Carol processes commit and matches Alice; Bob cannot join epoch 4
        let (c4, e4) = {
            let ap = SqliteProvider::open(&alice_db, &alice_key).unwrap();
            let ak = load_signing_keys(&ap, &alice_pk).unwrap();
            let mut ag = load_group(&ap, &gid).unwrap();
            let bob_idx = roster(&ag)
                .unwrap()
                .into_iter()
                .find(|m| m.member_id == "m-bob")
                .unwrap()
                .index;
            remove_member(&ap, &mut ag, &ak, bob_idx).unwrap()
        };
        assert_eq!(e4, 4);

        let alice_secret = {
            let ap = SqliteProvider::open(&alice_db, &alice_key).unwrap();
            let ag = load_group(&ap, &gid).unwrap();
            export_epoch_secret(&ap, &ag).unwrap()
        };
        let cp = SqliteProvider::open(&carol_db, &carol_key).unwrap();
        let mut cg = load_group(&cp, &gid).unwrap();
        assert_eq!(process_commit(&cp, &mut cg, &c4).unwrap(), 4);
        assert_eq!(alice_secret, export_epoch_secret(&cp, &cg).unwrap());
        assert_eq!(roster(&cg).unwrap().len(), 2);
    }

    #[test]
    fn deterministic_recovery_key_package_recovers_across_epochs() {
        let tmp = tempfile::TempDir::new().unwrap();
        let gid = [0x99u8; 16];
        let alice_db = tmp.path().join("alice.sqlite");
        let scratch_db = tmp.path().join("scratch.sqlite");
        let recovered_db = tmp.path().join("recovered.sqlite");
        let ak_store = Zeroizing::new([0x11u8; 32]);
        let rec_key = [0xabu8; 32];
        let rec_key_str = format_recovery_key(&rec_key);
        assert_eq!(*parse_recovery_key(&rec_key_str).unwrap(), rec_key);

        let alice_cred = MemberCredential { member_id: "m-alice".into(), name: "alice".into() };
        let rec_cred = MemberCredential {
            member_id: "rec-m-alice".into(),
            name: "recovery:alice".into(),
        };

        // Laptop #1 generates recovery KP (non-expiring Lifetime 0..u64::MAX), welcomes it at epoch 1,
        // then advances to epoch 2.
        let (kp1, _) = {
            let sp = SqliteProvider::open(&scratch_db, &ak_store).unwrap();
            generate_recovery_key_package(&sp, &rec_key, &gid, &rec_cred).unwrap()
        };
        let (welcome1, commit2, secret_ep2) = {
            let ap = SqliteProvider::open(&alice_db, &ak_store).unwrap();
            let ak = generate_signing_keys(&ap).unwrap();
            let mut ag = create_group(&ap, &ak, &gid, &alice_cred).unwrap();
            let (kp, _) = parse_key_package(&ap, &kp1).unwrap();
            assert_eq!(kp.life_time().not_before(), 0);
            assert_eq!(kp.life_time().not_after(), u64::MAX);
            let (_, w1, e1) = add_member(&ap, &mut ag, &ak, kp).unwrap();
            assert_eq!(e1, 1);
            let (c2, e2, _) = self_update_with_new_signer(&ap, &mut ag, &ak, &alice_cred).unwrap();
            assert_eq!(e2, 2);
            (w1, c2, export_epoch_secret(&ap, &ag).unwrap())
        };

        // Brand-new Laptop #2 has ZERO local DB — ONLY the 32-byte recovery key!
        // Re-derives bit-for-bit identical X-Wing KP, decrypts welcome1, and replays commit2 -> epoch 2!
        let rp = SqliteProvider::open(&recovered_db, &Zeroizing::new([0x77u8; 32])).unwrap();
        let (kp2, _) = generate_recovery_key_package(&rp, &rec_key, &gid, &rec_cred).unwrap();
        assert_eq!(kp1, kp2, "deterministic X-Wing KeyPackage must be bit-for-bit identical!");
        let (mut rg, sender) = join_from_welcome(&rp, &welcome1).unwrap();
        assert_eq!(sender.member_id, "m-alice");
        assert_eq!(rg.epoch().as_u64(), 1);
        assert_eq!(process_commit(&rp, &mut rg, &commit2).unwrap(), 2);
        assert_eq!(export_epoch_secret(&rp, &rg).unwrap(), secret_ep2);
    }
}
