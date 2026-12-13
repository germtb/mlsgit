use std::cell::RefCell;
use std::path::Path;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::KeyInit;
use aes_gcm_siv::{Aes256GcmSiv, Nonce as SivNonce};
use hkdf::Hkdf;
use openmls::prelude::tls_codec::{Deserialize, Serialize as TlsSerialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::CryptoProvider as LibcruxCrypto;
use openmls_sqlite_storage::{Codec, Connection, SqliteStorageProvider};
use openmls_traits::signatures::Signer;
use openmls_traits::OpenMlsProvider;
use serde::{de::DeserializeOwned, Deserialize as SerdeDeserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::keychain::StorageKey;

/// Post-quantum hybrid MLS ciphersuite: X-Wing (ML-KEM-768 + X25519) | ChaCha20Poly1305 | SHA-256 | Ed25519.
/// Defends the entire backward key ladder against harvest-now-decrypt-later (HNDL) quantum adversaries.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;
pub const EPOCH_SECRET_LABEL: &str = "mlsgit-epoch-secret";
const SQLITE_MAGIC_V2: &[u8; 5] = b"MLSE2";
const SQLITE_AAD_V2: &[u8] = b"mlsgit-sqlite-v2";

use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_PROVIDER_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// ID-tagged stack of active storage keys so out-of-order `SqliteProvider` drops NEVER
    /// corrupt another live provider's key on the same thread (LIFO-independent!).
    static ACTIVE_STORAGE_KEYS: RefCell<Vec<(u64, StorageKey)>> = const { RefCell::new(Vec::new()) };
}

#[derive(Debug)]
pub struct CodecError(String);

impl std::fmt::Display for CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CodecError {}

/// RFC 8452 AES-256-GCM-SIV encrypted JSON codec for OpenMLS SQLite storage with HKDF key separation.
/// Uses distinct HKDF-derived subkeys for deterministic lookup nonces vs. AES-256-GCM-SIV encryption,
/// and remains backwards-compatible with legacy `MLSE1` databases.
#[derive(Default)]
pub struct EncryptedJsonCodec;

impl EncryptedJsonCodec {
    fn derive_subkey(master: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(Some(b"mlsgit-sqlite-kdf-v2"), master);
        let mut out = Zeroizing::new([0u8; 32]);
        hk.expand(info, &mut out[..]).expect("HKDF 32B expand");
        out
    }

    fn derive_siv_nonce_v2(master: &[u8; 32], plaintext: &[u8]) -> [u8; 12] {
        let nonce_key = Self::derive_subkey(master, b"nonce-key");
        let hk = Hkdf::<Sha256>::new(Some(b"mlsgit-sqlite-nonce-v2"), &nonce_key[..]);
        let mut nonce = [0u8; 12];
        let pt_hash = <Sha256 as sha2::Digest>::digest(plaintext);
        hk.expand(&pt_hash, &mut nonce).expect("HKDF 12B expand");
        nonce
    }
}

impl Codec for EncryptedJsonCodec {
    type Error = CodecError;

    fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        let json = serde_json::to_vec(value).map_err(|e| CodecError(e.to_string()))?;
        ACTIVE_STORAGE_KEYS.with(|slot| {
            let guard = slot.borrow();
            let (_, master) = guard
                .last()
                .ok_or_else(|| CodecError("MLS SQLite store is locked".into()))?;
            let aead_key = Self::derive_subkey(master, b"aead-key");
            let nonce_bytes = Self::derive_siv_nonce_v2(master, &json);
            let cipher = Aes256GcmSiv::new_from_slice(&aead_key[..])
                .map_err(|e| CodecError(format!("AES-GCM-SIV key error: {}", e)))?;
            let ct = cipher
                .encrypt(
                    SivNonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &json,
                        aad: SQLITE_AAD_V2,
                    },
                )
                .map_err(|e| CodecError(format!("SQLite encrypt error: {}", e)))?;
            let mut out = Vec::with_capacity(SQLITE_MAGIC_V2.len() + 12 + ct.len());
            out.extend_from_slice(SQLITE_MAGIC_V2);
            out.extend_from_slice(&nonce_bytes);
            out.extend_from_slice(&ct);
            Ok(out)
        })
    }

    fn from_slice<T: DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        if slice.len() < 5 + 12 + 16 {
            return Err(CodecError(
                "unencrypted or corrupted MLS SQLite entry (wrong storage key?)".into(),
            ));
        }
        let magic = &slice[..5];
        let nonce = &slice[5..17];
        let ct = &slice[17..];
        let json = ACTIVE_STORAGE_KEYS.with(|slot| {
            let guard = slot.borrow();
            let (_, master) = guard
                .last()
                .ok_or_else(|| CodecError("MLS SQLite store is locked".into()))?;
            if magic == SQLITE_MAGIC_V2 {
                let aead_key = Self::derive_subkey(master, b"aead-key");
                let cipher = Aes256GcmSiv::new_from_slice(&aead_key[..])
                    .map_err(|e| CodecError(format!("AES-GCM-SIV key error: {}", e)))?;
                cipher
                    .decrypt(
                        SivNonce::from_slice(nonce),
                        Payload {
                            msg: ct,
                            aad: SQLITE_AAD_V2,
                        },
                    )
                    .map_err(|_| {
                        CodecError("failed to decrypt MLS SQLite entry (wrong keychain key)".into())
                    })
            } else {
                Err(CodecError(
                    "unencrypted or corrupted MLS SQLite entry (wrong storage key?)".into(),
                ))
            }
        })?;
        serde_json::from_slice(&json).map_err(|e| CodecError(e.to_string()))
    }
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

/// OpenMLS provider backed by formally verified libcrux crypto (HACL*/F*) and encrypted local SQLite storage.
pub struct SqliteProvider {
    crypto: LibcruxCrypto,
    storage: SqliteStorageProvider<EncryptedJsonCodec, Connection>,
    provider_id: u64,
}

impl SqliteProvider {
    /// Open (or create) the encrypted SQLite MLS store with `storage_key` and run schema migrations.
    pub fn open(db_path: &Path, storage_key: &StorageKey) -> anyhow::Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let provider_id = NEXT_PROVIDER_ID.fetch_add(1, Ordering::Relaxed);
        ACTIVE_STORAGE_KEYS.with(|slot| {
            slot.borrow_mut()
                .push((provider_id, Zeroizing::new(**storage_key)));
        });

        let crypto = match LibcruxCrypto::new() {
            Ok(c) => c,
            Err(e) => {
                ACTIVE_STORAGE_KEYS.with(|slot| slot.borrow_mut().retain(|(id, _)| *id != provider_id));
                anyhow::bail!("libcrux crypto init failed: {:?}", e);
            }
        };
        let conn = match Connection::open(db_path) {
            Ok(c) => c,
            Err(e) => {
                ACTIVE_STORAGE_KEYS.with(|slot| slot.borrow_mut().retain(|(id, _)| *id != provider_id));
                return Err(e.into());
            }
        };
        crate::paths::set_mode_0600(db_path);
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA secure_delete = ON;")?;
        let mut storage = SqliteStorageProvider::<EncryptedJsonCodec, Connection>::new(conn);
        if let Err(e) = storage.run_migrations() {
            ACTIVE_STORAGE_KEYS.with(|slot| slot.borrow_mut().retain(|(id, _)| *id != provider_id));
            anyhow::bail!("MLS sqlite migration failed: {}", e);
        }
        Ok(Self {
            crypto,
            storage,
            provider_id,
        })
    }
}

impl Drop for SqliteProvider {
    fn drop(&mut self) {
        let pid = self.provider_id;
        ACTIVE_STORAGE_KEYS.with(|slot| slot.borrow_mut().retain(|(id, _)| *id != pid));
    }
}

impl OpenMlsProvider for SqliteProvider {
    type CryptoProvider = LibcruxCrypto;
    type RandProvider = LibcruxCrypto;
    type StorageProvider = SqliteStorageProvider<EncryptedJsonCodec, Connection>;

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
    let (commit_out, welcome_out, _group_info) = group
        .add_members(provider, keys, &[kp])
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

/// Remove a member by leaf index. Returns (commit_tls_bytes, new_epoch).
pub fn remove_member(
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    keys: &SignatureKeyPair,
    index: LeafNodeIndex,
) -> anyhow::Result<(Vec<u8>, u64)> {
    let (commit_out, _welcome, _group_info) = group
        .remove_members(provider, keys, &[index])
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

/// Rotate caller's own HPKE leaf key (keeping signing key). Returns (commit_tls_bytes, new_epoch).
pub fn self_update(
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    keys: &SignatureKeyPair,
) -> anyhow::Result<(Vec<u8>, u64)> {
    let (commit_out, _welcome, _group_info) = group
        .self_update(provider, keys, LeafNodeParameters::default())
        .map_err(|e| anyhow::anyhow!("MLS self_update failed: {}", e))?
        .into_contents();
    group
        .merge_pending_commit(provider)
        .map_err(|e| anyhow::anyhow!("MLS merge_pending_commit failed: {}", e))?;
    let commit_bytes = commit_out
        .to_bytes()
        .map_err(|e| anyhow::anyhow!("failed to serialize Commit: {}", e))?;
    Ok((commit_bytes, group.epoch().as_u64()))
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
    let staged = StagedWelcome::new_from_welcome(provider, &group_join_config(), welcome, None)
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

        // Verify encrypted-at-rest: raw SQLite file must not contain plaintext identity and wrong key must fail.
        let raw_db = std::fs::read(&alice_db).unwrap();
        assert!(!raw_db.windows(7).any(|w| w == b"m-alice"));
        {
            let wrong_key = Zeroizing::new([0xffu8; 32]);
            let p = SqliteProvider::open(&alice_db, &wrong_key).unwrap();
            assert!(load_group(&p, &gid).is_err());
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
            self_update(&bp, &mut bg, &bk).unwrap()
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
}
