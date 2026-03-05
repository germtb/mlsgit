use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::identity::SigningIdentity;
use mls_rs::storage_provider::in_memory::{InMemoryGroupStateStorage, InMemoryKeyPackageStorage};
use mls_rs::{CipherSuite, CipherSuiteProvider, Client, CryptoProvider, ExtensionList, MlsMessage};
use mls_rs_codec::{MlsDecode, MlsEncode};
use mls_rs_core::crypto::SignatureSecretKey;
use mls_rs_core::group::GroupStateStorage;
use mls_rs_core::key_package::KeyPackageData;
use mls_rs_crypto_openssl::OpensslCryptoProvider;
use serde::{Deserialize, Serialize};

pub const CIPHERSUITE: CipherSuite = CipherSuite::CURVE25519_AES128;

#[derive(Debug, thiserror::Error)]
pub enum MlsGitError {
    #[error("mls-rs error: {0}")]
    Mls(#[from] mls_rs::error::MlsError),
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("codec error: {0}")]
    Codec(#[from] mls_rs_codec::Error),
    #[error("{0}")]
    Other(String),
}

type Result<T> = std::result::Result<T, MlsGitError>;

// --- JSON request/response types ---

#[derive(Serialize, Deserialize)]
pub struct CreateGroupRequest {
    pub group_id: String,
    pub identity: String,
}

#[derive(Serialize, Deserialize)]
pub struct CreateGroupResponse {
    pub state: String,
    pub signing_key: String,
}

#[derive(Serialize, Deserialize)]
pub struct GenerateKeyPackageRequest {
    pub identity: String,
}

#[derive(Serialize, Deserialize)]
pub struct GenerateKeyPackageResponse {
    pub key_package: String,
    pub key_state: String,
    pub signing_key: String,
}

#[derive(Serialize, Deserialize)]
pub struct AddMemberRequest {
    pub state: String,
    pub key_package: String,
}

#[derive(Serialize, Deserialize)]
pub struct AddMemberResponse {
    pub state: String,
    pub commit: String,
    pub welcome: String,
    pub epoch: u64,
}

#[derive(Serialize, Deserialize)]
pub struct RemoveMemberRequest {
    pub state: String,
    pub member_index: u32,
}

#[derive(Serialize, Deserialize)]
pub struct RemoveMemberResponse {
    pub state: String,
    pub commit: String,
    pub epoch: u64,
}

#[derive(Serialize, Deserialize)]
pub struct ProcessCommitRequest {
    pub state: String,
    pub commit: String,
}

#[derive(Serialize, Deserialize)]
pub struct ProcessCommitResponse {
    pub state: String,
    pub epoch: u64,
}

#[derive(Serialize, Deserialize)]
pub struct JoinFromWelcomeRequest {
    pub welcome: String,
    pub key_state: String,
}

#[derive(Serialize, Deserialize)]
pub struct JoinFromWelcomeResponse {
    pub state: String,
    pub epoch: u64,
    pub member_count: usize,
    pub signing_key: String,
}

#[derive(Serialize, Deserialize)]
pub struct ExportSecretRequest {
    pub state: String,
    pub label: String,
    pub length: usize,
}

#[derive(Serialize, Deserialize)]
pub struct ExportSecretResponse {
    pub secret: String,
    pub epoch: u64,
}

#[derive(Serialize, Deserialize)]
pub struct GroupInfoRequest {
    pub state: String,
}

#[derive(Serialize, Deserialize)]
pub struct MemberInfoEntry {
    pub index: u32,
    pub identity: String,
    pub public_key_b64: String,
}

#[derive(Serialize, Deserialize)]
pub struct GroupInfoResponse {
    pub epoch: u64,
    pub member_count: usize,
    pub members: Vec<MemberInfoEntry>,
}

// --- Persisted state: serialized as JSON for simplicity ---

#[derive(Serialize, Deserialize)]
struct PersistedState {
    group_state_b64: String,
    group_id_b64: String,
    signing_key_b64: String,
    identity: String,
    key_packages: Vec<PersistedKeyPackageEntry>,
}

#[derive(Serialize, Deserialize)]
struct PersistedKeyPackageEntry {
    id_b64: String,
    data_b64: String,
}

#[derive(Serialize, Deserialize)]
struct PersistedKeyState {
    key_packages: Vec<PersistedKeyPackageEntry>,
    signing_key_b64: String,
    identity: String,
}

// --- Helpers ---

fn make_crypto() -> OpensslCryptoProvider {
    OpensslCryptoProvider::default()
}

struct ClientBundle {
    group_storage: InMemoryGroupStateStorage,
    kp_storage: InMemoryKeyPackageStorage,
    signing_key: Vec<u8>,
    identity: String,
}

fn make_client_from_parts(
    crypto: OpensslCryptoProvider,
    identity: &str,
    signing_key_bytes: &[u8],
    group_storage: InMemoryGroupStateStorage,
    kp_storage: InMemoryKeyPackageStorage,
) -> Result<(Client<impl mls_rs::client_builder::MlsConfig + Clone>, ClientBundle)> {
    let cs = crypto
        .cipher_suite_provider(CIPHERSUITE)
        .ok_or_else(|| MlsGitError::Other("cipher suite not available".into()))?;

    let secret_key = SignatureSecretKey::from(signing_key_bytes.to_vec());
    let public_key = cs
        .signature_key_derive_public(&secret_key)
        .map_err(|e| MlsGitError::Other(format!("derive public key failed: {:?}", e)))?;

    let basic_cred = BasicCredential::new(identity.as_bytes().to_vec());
    let signing_id = SigningIdentity::new(basic_cred.into_credential(), public_key);

    // Clone storages so the client and our bundle share the same Arc<Mutex<...>> data.
    let gs_clone = group_storage.clone();
    let kp_clone = kp_storage.clone();

    let client = Client::builder()
        .identity_provider(BasicIdentityProvider)
        .crypto_provider(crypto)
        .signing_identity(signing_id, secret_key, CIPHERSUITE)
        .group_state_storage(gs_clone)
        .key_package_repo(kp_clone)
        .build();

    Ok((
        client,
        ClientBundle {
            group_storage,
            kp_storage,
            signing_key: signing_key_bytes.to_vec(),
            identity: identity.to_string(),
        },
    ))
}

fn make_fresh_client(
    crypto: OpensslCryptoProvider,
    identity: &str,
) -> Result<(Client<impl mls_rs::client_builder::MlsConfig + Clone>, ClientBundle)> {
    let cs = crypto
        .cipher_suite_provider(CIPHERSUITE)
        .ok_or_else(|| MlsGitError::Other("cipher suite not available".into()))?;

    let (secret, public) = cs
        .signature_key_generate()
        .map_err(|e| MlsGitError::Other(format!("keygen failed: {:?}", e)))?;

    let basic_cred = BasicCredential::new(identity.as_bytes().to_vec());
    let signing_id = SigningIdentity::new(basic_cred.into_credential(), public);

    let group_storage = InMemoryGroupStateStorage::new();
    let kp_storage = InMemoryKeyPackageStorage::new();

    let gs_clone = group_storage.clone();
    let kp_clone = kp_storage.clone();

    let sk_bytes: Vec<u8> = secret.as_ref().to_vec();

    let client = Client::builder()
        .identity_provider(BasicIdentityProvider)
        .crypto_provider(crypto)
        .signing_identity(signing_id, secret, CIPHERSUITE)
        .group_state_storage(gs_clone)
        .key_package_repo(kp_clone)
        .build();

    Ok((
        client,
        ClientBundle {
            group_storage,
            kp_storage,
            signing_key: sk_bytes,
            identity: identity.to_string(),
        },
    ))
}

fn serialize_state(bundle: &ClientBundle, group_id: &[u8]) -> Result<Vec<u8>> {
    let group_state_bytes = bundle
        .group_storage
        .state(group_id)
        .map_err(|e| MlsGitError::Other(format!("storage error: {:?}", e)))?
        .ok_or_else(|| MlsGitError::Other("group state not found in storage".into()))?;

    let kp_entries: Vec<PersistedKeyPackageEntry> = bundle
        .kp_storage
        .key_packages()
        .into_iter()
        .map(|(id, data)| {
            let data_bytes = data.mls_encode_to_vec().unwrap_or_default();
            PersistedKeyPackageEntry {
                id_b64: B64.encode(&id),
                data_b64: B64.encode(&data_bytes),
            }
        })
        .collect();

    let persisted = PersistedState {
        group_state_b64: B64.encode(&group_state_bytes[..]),
        group_id_b64: B64.encode(group_id),
        signing_key_b64: B64.encode(&bundle.signing_key),
        identity: bundle.identity.clone(),
        key_packages: kp_entries,
    };

    Ok(serde_json::to_vec(&persisted)?)
}

fn deserialize_and_build_client(
    state_bytes: &[u8],
) -> Result<(Client<impl mls_rs::client_builder::MlsConfig + Clone>, ClientBundle, Vec<u8>)> {
    let persisted: PersistedState = serde_json::from_slice(state_bytes)?;

    let group_id = B64.decode(&persisted.group_id_b64)?;
    let signing_key = B64.decode(&persisted.signing_key_b64)?;
    let group_state_data = B64.decode(&persisted.group_state_b64)?;

    let group_storage = InMemoryGroupStateStorage::new();
    // We need to write the group state into the in-memory storage.
    // Use the GroupStateStorage::write trait method.
    let gs_state = mls_rs_core::group::GroupState {
        id: group_id.clone(),
        data: group_state_data.into(),
    };
    let mut gs_mut = group_storage.clone();
    gs_mut
        .write(gs_state, vec![], vec![])
        .map_err(|e| MlsGitError::Other(format!("storage write error: {:?}", e)))?;

    let kp_storage = InMemoryKeyPackageStorage::new();
    for entry in &persisted.key_packages {
        let id = B64.decode(&entry.id_b64)?;
        let data_bytes = B64.decode(&entry.data_b64)?;
        if let Ok(data) = KeyPackageData::mls_decode(&mut &data_bytes[..]) {
            kp_storage.insert(id, data);
        }
    }

    let crypto = make_crypto();
    let (client, bundle) = make_client_from_parts(
        crypto,
        &persisted.identity,
        &signing_key,
        group_storage,
        kp_storage,
    )?;

    Ok((client, bundle, group_id))
}

fn serialize_key_state(bundle: &ClientBundle) -> Result<Vec<u8>> {
    let entries: Vec<PersistedKeyPackageEntry> = bundle
        .kp_storage
        .key_packages()
        .into_iter()
        .map(|(id, data)| {
            let data_bytes = data.mls_encode_to_vec().unwrap_or_default();
            PersistedKeyPackageEntry {
                id_b64: B64.encode(&id),
                data_b64: B64.encode(&data_bytes),
            }
        })
        .collect();

    let ks = PersistedKeyState {
        key_packages: entries,
        signing_key_b64: B64.encode(&bundle.signing_key),
        identity: bundle.identity.clone(),
    };
    Ok(serde_json::to_vec(&ks)?)
}

fn deserialize_key_state_and_build_client(
    key_state_bytes: &[u8],
) -> Result<(Client<impl mls_rs::client_builder::MlsConfig + Clone>, ClientBundle)> {
    let ks: PersistedKeyState = serde_json::from_slice(key_state_bytes)?;

    let signing_key = B64.decode(&ks.signing_key_b64)?;

    let kp_storage = InMemoryKeyPackageStorage::new();
    for entry in &ks.key_packages {
        let id = B64.decode(&entry.id_b64)?;
        let data_bytes = B64.decode(&entry.data_b64)?;
        if let Ok(data) = KeyPackageData::mls_decode(&mut &data_bytes[..]) {
            kp_storage.insert(id, data);
        }
    }

    let group_storage = InMemoryGroupStateStorage::new();
    let crypto = make_crypto();
    let (client, bundle) =
        make_client_from_parts(crypto, &ks.identity, &signing_key, group_storage, kp_storage)?;

    Ok((client, bundle))
}

fn extract_identity(signing_id: &SigningIdentity) -> String {
    match signing_id.credential.as_basic() {
        Some(c) => String::from_utf8_lossy(&c.identifier).to_string(),
        None => "unknown".into(),
    }
}

// --- Public operations ---

pub fn create_group(req: &CreateGroupRequest) -> Result<CreateGroupResponse> {
    let crypto = make_crypto();
    let group_id = B64.decode(&req.group_id)?;

    let (client, bundle) = make_fresh_client(crypto, &req.identity)?;

    let mut group = client.create_group_with_id(
        group_id.clone(),
        ExtensionList::default(),
        Default::default(),
        None,
    )?;
    group.write_to_storage()?;

    let state_bytes = serialize_state(&bundle, &group_id)?;

    Ok(CreateGroupResponse {
        state: B64.encode(&state_bytes),
        signing_key: B64.encode(&bundle.signing_key),
    })
}

pub fn generate_key_package(req: &GenerateKeyPackageRequest) -> Result<GenerateKeyPackageResponse> {
    let crypto = make_crypto();

    let (client, bundle) = make_fresh_client(crypto, &req.identity)?;

    let kp_msg =
        client.generate_key_package_message(Default::default(), Default::default(), None)?;
    let kp_bytes = kp_msg.to_bytes()?;

    let key_state_bytes = serialize_key_state(&bundle)?;

    Ok(GenerateKeyPackageResponse {
        key_package: B64.encode(&kp_bytes),
        key_state: B64.encode(&key_state_bytes),
        signing_key: B64.encode(&bundle.signing_key),
    })
}

pub fn add_member(req: &AddMemberRequest) -> Result<AddMemberResponse> {
    let state_bytes = B64.decode(&req.state)?;
    let kp_bytes = B64.decode(&req.key_package)?;

    let (client, bundle, group_id) = deserialize_and_build_client(&state_bytes)?;

    let mut group = client.load_group(&group_id)?;

    let kp_msg = MlsMessage::from_bytes(&kp_bytes)?;

    let commit_output = group.commit_builder().add_member(kp_msg)?.build()?;

    group.apply_pending_commit()?;
    group.write_to_storage()?;

    let epoch = group.current_epoch();
    let commit_bytes = commit_output.commit_message.to_bytes()?;
    let welcome_bytes = commit_output
        .welcome_messages
        .first()
        .ok_or_else(|| MlsGitError::Other("no welcome message generated".into()))?
        .to_bytes()?;

    let new_state = serialize_state(&bundle, &group_id)?;

    Ok(AddMemberResponse {
        state: B64.encode(&new_state),
        commit: B64.encode(&commit_bytes),
        welcome: B64.encode(&welcome_bytes),
        epoch,
    })
}

pub fn remove_member(req: &RemoveMemberRequest) -> Result<RemoveMemberResponse> {
    let state_bytes = B64.decode(&req.state)?;

    let (client, bundle, group_id) = deserialize_and_build_client(&state_bytes)?;

    let mut group = client.load_group(&group_id)?;

    let commit_output = group
        .commit_builder()
        .remove_member(req.member_index)?
        .build()?;

    group.apply_pending_commit()?;
    group.write_to_storage()?;

    let epoch = group.current_epoch();
    let commit_bytes = commit_output.commit_message.to_bytes()?;
    let new_state = serialize_state(&bundle, &group_id)?;

    Ok(RemoveMemberResponse {
        state: B64.encode(&new_state),
        commit: B64.encode(&commit_bytes),
        epoch,
    })
}

pub fn process_commit(req: &ProcessCommitRequest) -> Result<ProcessCommitResponse> {
    let state_bytes = B64.decode(&req.state)?;
    let commit_bytes = B64.decode(&req.commit)?;

    let (client, bundle, group_id) = deserialize_and_build_client(&state_bytes)?;

    let mut group = client.load_group(&group_id)?;

    let commit_msg = MlsMessage::from_bytes(&commit_bytes)?;
    group.process_incoming_message(commit_msg)?;
    group.write_to_storage()?;

    let epoch = group.current_epoch();
    let new_state = serialize_state(&bundle, &group_id)?;

    Ok(ProcessCommitResponse {
        state: B64.encode(&new_state),
        epoch,
    })
}

pub fn join_from_welcome(req: &JoinFromWelcomeRequest) -> Result<JoinFromWelcomeResponse> {
    let welcome_bytes = B64.decode(&req.welcome)?;
    let key_state_bytes = B64.decode(&req.key_state)?;

    let (client, bundle) = deserialize_key_state_and_build_client(&key_state_bytes)?;

    let welcome_msg = MlsMessage::from_bytes(&welcome_bytes)?;
    let (mut group, _new_member_info) = client.join_group(None, &welcome_msg, None)?;
    group.write_to_storage()?;

    let epoch = group.current_epoch();
    let member_count = group.roster().members().len();
    let group_id = group.group_id().to_vec();

    let new_state = serialize_state(&bundle, &group_id)?;

    Ok(JoinFromWelcomeResponse {
        state: B64.encode(&new_state),
        epoch,
        member_count,
        signing_key: B64.encode(&bundle.signing_key),
    })
}

pub fn export_secret(req: &ExportSecretRequest) -> Result<ExportSecretResponse> {
    let state_bytes = B64.decode(&req.state)?;

    let (client, _bundle, group_id) = deserialize_and_build_client(&state_bytes)?;

    let group = client.load_group(&group_id)?;
    let epoch = group.current_epoch();
    let secret = group.export_secret(req.label.as_bytes(), b"", req.length)?;
    let secret_bytes: &[u8] = secret.as_ref();

    Ok(ExportSecretResponse {
        secret: B64.encode(secret_bytes),
        epoch,
    })
}

pub fn group_info(req: &GroupInfoRequest) -> Result<GroupInfoResponse> {
    let state_bytes = B64.decode(&req.state)?;

    let (client, _bundle, group_id) = deserialize_and_build_client(&state_bytes)?;

    let group = client.load_group(&group_id)?;
    let epoch = group.current_epoch();
    let members: Vec<MemberInfoEntry> = group
        .roster()
        .members()
        .iter()
        .map(|m| MemberInfoEntry {
            index: m.index,
            identity: extract_identity(&m.signing_identity),
            public_key_b64: B64.encode(m.signing_identity.signature_key.as_ref()),
        })
        .collect();

    Ok(GroupInfoResponse {
        epoch,
        member_count: members.len(),
        members,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_and_export_secret() {
        let group_id = B64.encode(b"test-group-1");
        let req = CreateGroupRequest {
            group_id,
            identity: "alice".into(),
        };
        let resp = create_group(&req).unwrap();
        assert!(!resp.state.is_empty());
        assert!(!resp.signing_key.is_empty());

        let export_req = ExportSecretRequest {
            state: resp.state.clone(),
            label: "mlsgit-epoch-secret".into(),
            length: 32,
        };
        let export_resp = export_secret(&export_req).unwrap();
        assert!(!export_resp.secret.is_empty());
        assert_eq!(export_resp.epoch, 0);

        let info_req = GroupInfoRequest {
            state: resp.state.clone(),
        };
        let info_resp = group_info(&info_req).unwrap();
        assert_eq!(info_resp.epoch, 0);
        assert_eq!(info_resp.member_count, 1);
        assert_eq!(info_resp.members[0].identity, "alice");
    }

    #[test]
    fn test_full_add_member_flow() {
        // Alice creates group
        let group_id = B64.encode(b"test-group-2");
        let alice_create = create_group(&CreateGroupRequest {
            group_id,
            identity: "alice".into(),
        })
        .unwrap();

        // Bob generates key package
        let bob_kp = generate_key_package(&GenerateKeyPackageRequest {
            identity: "bob".into(),
        })
        .unwrap();

        // Alice adds Bob
        let add_resp = add_member(&AddMemberRequest {
            state: alice_create.state,
            key_package: bob_kp.key_package,
        })
        .unwrap();
        assert_eq!(add_resp.epoch, 1);
        assert!(!add_resp.commit.is_empty());
        assert!(!add_resp.welcome.is_empty());

        // Bob joins from welcome
        let join_resp = join_from_welcome(&JoinFromWelcomeRequest {
            welcome: add_resp.welcome,
            key_state: bob_kp.key_state,
        })
        .unwrap();
        assert_eq!(join_resp.epoch, 1);
        assert_eq!(join_resp.member_count, 2);

        // Both export same secret
        let alice_secret = export_secret(&ExportSecretRequest {
            state: add_resp.state,
            label: "mlsgit-epoch-secret".into(),
            length: 32,
        })
        .unwrap();

        let bob_secret = export_secret(&ExportSecretRequest {
            state: join_resp.state,
            label: "mlsgit-epoch-secret".into(),
            length: 32,
        })
        .unwrap();

        assert_eq!(alice_secret.secret, bob_secret.secret);
        assert_eq!(alice_secret.epoch, 1);
    }

    #[test]
    fn test_remove_member_and_process_commit() {
        // Alice creates group
        let group_id = B64.encode(b"test-group-3");
        let alice_create = create_group(&CreateGroupRequest {
            group_id,
            identity: "alice".into(),
        })
        .unwrap();

        // Bob generates key package
        let bob_kp = generate_key_package(&GenerateKeyPackageRequest {
            identity: "bob".into(),
        })
        .unwrap();

        // Charlie generates key package
        let charlie_kp = generate_key_package(&GenerateKeyPackageRequest {
            identity: "charlie".into(),
        })
        .unwrap();

        // Alice adds Bob
        let add_bob = add_member(&AddMemberRequest {
            state: alice_create.state,
            key_package: bob_kp.key_package,
        })
        .unwrap();

        // Alice adds Charlie
        let add_charlie = add_member(&AddMemberRequest {
            state: add_bob.state.clone(),
            key_package: charlie_kp.key_package,
        })
        .unwrap();

        // Bob joins
        let bob_join = join_from_welcome(&JoinFromWelcomeRequest {
            welcome: add_bob.welcome,
            key_state: bob_kp.key_state,
        })
        .unwrap();

        // Bob processes Alice's add-charlie commit
        let bob_after_charlie = process_commit(&ProcessCommitRequest {
            state: bob_join.state,
            commit: add_charlie.commit,
        })
        .unwrap();
        assert_eq!(bob_after_charlie.epoch, 2);

        // Info: should have 3 members
        let info = group_info(&GroupInfoRequest {
            state: add_charlie.state.clone(),
        })
        .unwrap();
        assert_eq!(info.member_count, 3);

        // Alice removes Bob (index 1)
        let remove_resp = remove_member(&RemoveMemberRequest {
            state: add_charlie.state,
            member_index: 1,
        })
        .unwrap();
        assert_eq!(remove_resp.epoch, 3);

        let info_after = group_info(&GroupInfoRequest {
            state: remove_resp.state,
        })
        .unwrap();
        assert_eq!(info_after.member_count, 2);
    }
}
