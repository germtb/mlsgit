use std::path::Path;

use openmls::prelude::tls_codec::{Deserialize, Serialize as TlsSerialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::RustCrypto;
use openmls_sqlite_storage::{Codec, Connection, SqliteStorageProvider};
use openmls_traits::signatures::Signer;
use openmls_traits::OpenMlsProvider;
use serde::{de::DeserializeOwned, Deserialize as SerdeDeserialize, Serialize};

pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
pub const EPOCH_SECRET_LABEL: &str = "mlsgit-epoch-secret";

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

/// JSON codec for OpenMLS SQLite storage.
#[derive(Default)]
pub struct JsonCodec;

impl Codec for JsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

/// OpenMLS provider backed by RustCrypto and local SQLite storage.
pub struct SqliteProvider {
    crypto: RustCrypto,
    storage: SqliteStorageProvider<JsonCodec, Connection>,
}

impl SqliteProvider {
    /// Open (or create) the SQLite MLS store and run schema migrations.
    pub fn open(db_path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let mut storage = SqliteStorageProvider::<JsonCodec, Connection>::new(conn);
        storage
            .run_migrations()
            .map_err(|e| anyhow::anyhow!("MLS sqlite migration failed: {}", e))?;
        Ok(Self {
            crypto: RustCrypto::default(),
            storage,
        })
    }
}

impl OpenMlsProvider for SqliteProvider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = SqliteStorageProvider<JsonCodec, Connection>;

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
    let crypto = RustCrypto::default();
    let kp_in = KeyPackageIn::tls_deserialize_exact(kp_bytes)
        .map_err(|e| anyhow::anyhow!("invalid KeyPackage encoding: {}", e))?;
    let kp = kp_in
        .validate(&crypto, ProtocolVersion::Mls10)
        .map_err(|e| anyhow::anyhow!("KeyPackage validation failed: {}", e))?;
    MemberCredential::from_credential(kp.leaf_node().credential())
}

/// Add a member to the group. Returns (commit_tls_bytes, welcome_tls_bytes, new_epoch).
pub fn add_member(
    provider: &SqliteProvider,
    group: &mut MlsGroup,
    keys: &SignatureKeyPair,
    kp: KeyPackage,
) -> anyhow::Result<(Vec<u8>, Vec<u8>, u64)> {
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

/// Rotate caller's own leaf key (PCS). Returns (commit_tls_bytes, new_epoch).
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

/// Join a group from TLS-encoded Welcome bytes.
pub fn join_from_welcome(
    provider: &SqliteProvider,
    welcome_bytes: &[u8],
) -> anyhow::Result<MlsGroup> {
    let msg_in = MlsMessageIn::tls_deserialize_exact(welcome_bytes)
        .map_err(|e| anyhow::anyhow!("invalid Welcome message: {}", e))?;
    let welcome = match msg_in.extract() {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => anyhow::bail!("MLS message is not a Welcome"),
    };
    let staged = StagedWelcome::new_from_welcome(provider, &group_join_config(), welcome, None)
        .map_err(|e| anyhow::anyhow!("failed to stage Welcome: {}", e))?;
    let group = staged
        .into_group(provider)
        .map_err(|e| anyhow::anyhow!("failed to join group from Welcome: {}", e))?;
    Ok(group)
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
        .map_err(|e| anyhow::anyhow!("MLS process_message failed: {}", e))?;
    match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged) => {
            if staged.self_removed() {
                // Leave local SQLite at the last authorized epoch so `git reset --hard HEAD` works.
                return Err(EvictedError(group.epoch().as_u64() + 1).into());
            }
            group
                .merge_staged_commit(provider, *staged)
                .map_err(|e| anyhow::anyhow!("MLS merge_staged_commit failed: {}", e))?;
            Ok(group.epoch().as_u64())
        }
        other => anyhow::bail!("expected MLS Commit message, got {:?}", other),
    }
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

        // Alice creates group and reloads from SQLite
        let alice_pk = {
            let p = SqliteProvider::open(&alice_db).unwrap();
            let k = generate_signing_keys(&p).unwrap();
            let g = create_group(&p, &k, &gid, &alice_cred).unwrap();
            assert_eq!(g.epoch().as_u64(), 0);
            k.to_public_vec()
        };

        // Bob generates KeyPackage
        let (bob_kp_bytes, bob_pk) = {
            let p = SqliteProvider::open(&bob_db).unwrap();
            let k = generate_signing_keys(&p).unwrap();
            let kp = generate_key_package(&p, &k, &bob_cred).unwrap();
            (kp, k.to_public_vec())
        };

        // Alice adds Bob (epoch 0 -> 1)
        let (_c1, w1, e1) = {
            let p = SqliteProvider::open(&alice_db).unwrap();
            let k = load_signing_keys(&p, &alice_pk).unwrap();
            let mut g = load_group(&p, &gid).unwrap();
            let (kp, cred) = parse_key_package(&p, &bob_kp_bytes).unwrap();
            assert_eq!(cred, bob_cred);
            add_member(&p, &mut g, &k, kp).unwrap()
        };
        assert_eq!(e1, 1);

        // Bob joins from Welcome and exports matching epoch secret
        {
            let bp = SqliteProvider::open(&bob_db).unwrap();
            let bg = join_from_welcome(&bp, &w1).unwrap();
            let ap = SqliteProvider::open(&alice_db).unwrap();
            let ag = load_group(&ap, &gid).unwrap();
            assert_eq!(
                export_epoch_secret(&ap, &ag).unwrap(),
                export_epoch_secret(&bp, &bg).unwrap()
            );
        }

        // Bob performs self_update (epoch 1 -> 2), Alice processes commit
        let (c2, e2) = {
            let bp = SqliteProvider::open(&bob_db).unwrap();
            let bk = load_signing_keys(&bp, &bob_pk).unwrap();
            let mut bg = load_group(&bp, &gid).unwrap();
            self_update(&bp, &mut bg, &bk).unwrap()
        };
        assert_eq!(e2, 2);
        {
            let ap = SqliteProvider::open(&alice_db).unwrap();
            let mut ag = load_group(&ap, &gid).unwrap();
            assert_eq!(process_commit(&ap, &mut ag, &c2).unwrap(), 2);
        }

        // Carol joins (epoch 2 -> 3), then Alice removes Bob (epoch 3 -> 4)
        let carol_kp_bytes = {
            let p = SqliteProvider::open(&carol_db).unwrap();
            let k = generate_signing_keys(&p).unwrap();
            generate_key_package(&p, &k, &carol_cred).unwrap()
        };
        let (c3, w3, _) = {
            let ap = SqliteProvider::open(&alice_db).unwrap();
            let ak = load_signing_keys(&ap, &alice_pk).unwrap();
            let mut ag = load_group(&ap, &gid).unwrap();
            let (kp, _) = parse_key_package(&ap, &carol_kp_bytes).unwrap();
            add_member(&ap, &mut ag, &ak, kp).unwrap()
        };
        {
            let cp = SqliteProvider::open(&carol_db).unwrap();
            let cg = join_from_welcome(&cp, &w3).unwrap();
            assert_eq!(cg.epoch().as_u64(), 3);
            let bp = SqliteProvider::open(&bob_db).unwrap();
            let mut bg = load_group(&bp, &gid).unwrap();
            assert_eq!(process_commit(&bp, &mut bg, &c3).unwrap(), 3);
        }

        // Alice removes Bob; Carol processes commit and matches Alice; Bob cannot join epoch 4
        let (c4, e4) = {
            let ap = SqliteProvider::open(&alice_db).unwrap();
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

        let ap = SqliteProvider::open(&alice_db).unwrap();
        let ag = load_group(&ap, &gid).unwrap();
        let cp = SqliteProvider::open(&carol_db).unwrap();
        let mut cg = load_group(&cp, &gid).unwrap();
        assert_eq!(process_commit(&cp, &mut cg, &c4).unwrap(), 4);
        assert_eq!(
            export_epoch_secret(&ap, &ag).unwrap(),
            export_epoch_secret(&cp, &cg).unwrap()
        );
        assert_eq!(roster(&cg).unwrap().len(), 2);
    }
}
