use crate::crypto::encoding::b64_decode;

/// Thin wrapper around mls_core operations.
/// Carries opaque base64-encoded state.
pub struct MlsGroup {
    /// Opaque MLS state (base64-encoded JSON from mls-rs).
    pub state_b64: String,
    /// Ed25519 signing key from mls-rs (base64-encoded).
    pub signing_key_b64: String,
}

/// Result of adding a member.
pub struct AddResult {
    pub state_b64: String,
    pub commit_b64: String,
    pub welcome_b64: String,
    pub epoch: u64,
}

/// Result of removing a member.
pub struct RemoveResult {
    pub state_b64: String,
    pub commit_b64: String,
    pub epoch: u64,
}

/// Result of processing a commit.
pub struct ProcessCommitResult {
    pub state_b64: String,
    pub epoch: u64,
}

/// Result of joining from a welcome.
pub struct JoinResult {
    pub state_b64: String,
    pub signing_key_b64: String,
    pub epoch: u64,
    pub member_count: usize,
}

/// Result of exporting a secret.
pub struct ExportSecretResult {
    pub secret: Vec<u8>,
    pub epoch: u64,
}

/// Member info from group state.
pub struct MemberInfo {
    pub index: u32,
    pub identity: String,
    pub public_key_b64: String,
}

/// Group info.
pub struct GroupInfo {
    pub epoch: u64,
    pub member_count: usize,
    pub members: Vec<MemberInfo>,
}

impl MlsGroup {
    /// Create a new MLS group.
    pub fn create(group_id: &str, identity: &str) -> anyhow::Result<Self> {
        let req = crate::mls_core::CreateGroupRequest {
            group_id: crate::crypto::encoding::b64_encode(group_id.as_bytes(), false),
            identity: identity.to_string(),
        };
        let resp = crate::mls_core::create_group(&req)?;
        Ok(Self {
            state_b64: resp.state,
            signing_key_b64: resp.signing_key,
        })
    }

    /// Generate a key package for joining.
    /// Returns (key_package_b64, key_state_b64, signing_key_b64).
    pub fn generate_key_package(identity: &str) -> anyhow::Result<(String, String, String)> {
        let req = crate::mls_core::GenerateKeyPackageRequest {
            identity: identity.to_string(),
        };
        let resp = crate::mls_core::generate_key_package(&req)?;
        Ok((resp.key_package, resp.key_state, resp.signing_key))
    }

    /// Add a member to the group using their key package.
    pub fn add_member(&self, key_package_b64: &str) -> anyhow::Result<AddResult> {
        let req = crate::mls_core::AddMemberRequest {
            state: self.state_b64.clone(),
            key_package: key_package_b64.to_string(),
        };
        let resp = crate::mls_core::add_member(&req)?;
        Ok(AddResult {
            state_b64: resp.state,
            commit_b64: resp.commit,
            welcome_b64: resp.welcome,
            epoch: resp.epoch,
        })
    }

    /// Remove a member by their index in the group.
    pub fn remove_member(&self, member_index: u32) -> anyhow::Result<RemoveResult> {
        let req = crate::mls_core::RemoveMemberRequest {
            state: self.state_b64.clone(),
            member_index,
        };
        let resp = crate::mls_core::remove_member(&req)?;
        Ok(RemoveResult {
            state_b64: resp.state,
            commit_b64: resp.commit,
            epoch: resp.epoch,
        })
    }

    /// Process an incoming commit message.
    pub fn process_commit(&self, commit_b64: &str) -> anyhow::Result<ProcessCommitResult> {
        let req = crate::mls_core::ProcessCommitRequest {
            state: self.state_b64.clone(),
            commit: commit_b64.to_string(),
        };
        let resp = crate::mls_core::process_commit(&req)?;
        Ok(ProcessCommitResult {
            state_b64: resp.state,
            epoch: resp.epoch,
        })
    }

    /// Join a group from a Welcome message.
    pub fn join_from_welcome(welcome_b64: &str, key_state_b64: &str) -> anyhow::Result<JoinResult> {
        let req = crate::mls_core::JoinFromWelcomeRequest {
            welcome: welcome_b64.to_string(),
            key_state: key_state_b64.to_string(),
        };
        let resp = crate::mls_core::join_from_welcome(&req)?;
        Ok(JoinResult {
            state_b64: resp.state,
            signing_key_b64: resp.signing_key,
            epoch: resp.epoch,
            member_count: resp.member_count,
        })
    }

    /// Export a secret from the group state.
    pub fn export_secret(&self, label: &str, length: usize) -> anyhow::Result<ExportSecretResult> {
        let req = crate::mls_core::ExportSecretRequest {
            state: self.state_b64.clone(),
            label: label.to_string(),
            length,
        };
        let resp = crate::mls_core::export_secret(&req)?;
        let secret = b64_decode(&resp.secret, false)?;
        Ok(ExportSecretResult {
            secret,
            epoch: resp.epoch,
        })
    }

    /// Get group info (epoch, member count, members).
    pub fn group_info(&self) -> anyhow::Result<GroupInfo> {
        let req = crate::mls_core::GroupInfoRequest {
            state: self.state_b64.clone(),
        };
        let resp = crate::mls_core::group_info(&req)?;
        Ok(GroupInfo {
            epoch: resp.epoch,
            member_count: resp.member_count,
            members: resp
                .members
                .into_iter()
                .map(|m| MemberInfo {
                    index: m.index,
                    identity: m.identity,
                    public_key_b64: m.public_key_b64,
                })
                .collect(),
        })
    }

    /// Export the epoch secret used for file encryption.
    /// Uses the label "mlsgit-epoch-secret" with 32-byte output.
    pub fn export_epoch_secret(&self) -> anyhow::Result<ExportSecretResult> {
        self.export_secret("mlsgit-epoch-secret", 32)
    }

    /// Get the raw signing key bytes (from base64).
    pub fn signing_key_bytes(&self) -> anyhow::Result<Vec<u8>> {
        b64_decode(&self.signing_key_b64, false)
    }

    /// Create an MlsGroup from existing state.
    pub fn from_state(state_b64: String, signing_key_b64: String) -> Self {
        Self {
            state_b64,
            signing_key_b64,
        }
    }

    /// Update state after a mutation (add/remove/process_commit).
    pub fn update_state(&mut self, new_state_b64: String) {
        self.state_b64 = new_state_b64;
    }
}
