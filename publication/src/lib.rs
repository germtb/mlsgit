//! Signed first-parent publication history. No access to MLS private state or key storage.
use anyhow::{ensure, Result};
use mlsgit_tcb::{
    archive::EpochMeta,
    protocol::publication_step,
    seal::{is_valid_git_oid_bytes, verify_ed25519},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const LOG: &str = "refs/mlsgit/publications";
pub const EPOCH: &str = "refs/mlsgit/epoch";
pub const REQUESTS: &str = "refs/heads/welcome/";
pub type Chain = [(String, EpochMeta)];

/// A verified suffix includes its authenticated predecessor at position zero.
pub fn at(chain: &Chain, epoch: u64) -> Option<&(String, EpochMeta)> {
    let i = epoch.checked_sub(chain.first()?.1.epoch)?;
    chain
        .get(usize::try_from(i).ok()?)
        .filter(|(_, m)| m.epoch == epoch)
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    pub group: String,
    pub parent: String,
    pub epoch: String,
    pub signer: String,
    pub destination: String,
    pub old: Option<String>,
    pub new: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub transition: Transition,
    pub signature: Vec<u8>,
}

impl Transition {
    pub fn payload(&self) -> Result<Vec<u8>> {
        let mut message = b"mlsgit-publication-v1\0".to_vec();
        serde_json::to_writer(&mut message, self)?;
        Ok(message)
    }
}

impl Signed {
    // First parent orders transitions; second parent retains the exact object, including after deletion.
    pub fn commit(&self, empty_tree: &str) -> Result<Vec<u8>> {
        let t = &self.transition;
        let mut raw = format!("tree {empty_tree}\nparent {}\n", t.parent);
        if let Some(oid) = &t.new {
            raw.push_str(&format!("parent {oid}\n"));
        }
        raw.push_str(
            "author mlsgit <mlsgit@local> 0 +0000\ncommitter mlsgit <mlsgit@local> 0 +0000\n\n",
        );
        raw.push_str(&serde_json::to_string(self)?);
        raw.push('\n');
        Ok(raw.into_bytes())
    }

    pub fn parse(raw: &[u8], empty_tree: &str) -> Result<Self> {
        let (_, json) = std::str::from_utf8(raw)?
            .split_once("\n\n")
            .ok_or_else(|| anyhow::anyhow!("missing publication body"))?;
        let entry: Self = serde_json::from_str(json)?;
        ensure!(entry.commit(empty_tree)? == raw, "noncanonical publication");
        Ok(entry)
    }
}

pub struct View {
    pub tip: String,
    pub epoch: usize,
    pub heads: BTreeMap<String, String>,
}

fn digest(value: Option<&str>) -> [u8; 32] {
    Sha256::digest(value.unwrap_or_default().as_bytes()).into()
}

impl View {
    pub fn genesis(oid: &str) -> Self {
        Self {
            tip: oid.to_owned(),
            epoch: 0,
            heads: BTreeMap::new(),
        }
    }

    /// Apply only after the caller has verified the epoch chain and supplied immutable Git objects.
    pub fn apply(
        &mut self,
        chain: &Chain,
        oid: &str,
        entry: Signed,
        validate_import: impl FnOnce(&str, &str, usize) -> Result<()>,
    ) -> Result<()> {
        let t = entry.transition;
        let (epoch, meta) = at(chain, self.epoch as u64)
            .ok_or_else(|| anyhow::anyhow!("unknown publication epoch"))?;
        let key = meta
            .roster
            .iter()
            .find(|m| m.member_id == t.signer)
            .ok_or_else(|| anyhow::anyhow!("inactive publication signer"))?;
        let verified = verify_ed25519(&key.signature_key, &t.payload()?, &entry.signature)?;
        let name = &t.destination;
        let membership = name == EPOCH;
        let (next, author) = if membership {
            let (oid, successor) = at(chain, self.epoch as u64 + 1)
                .ok_or_else(|| anyhow::anyhow!("missing epoch successor"))?;
            (oid.as_bytes(), successor.author_id.as_bytes())
        } else {
            (b"".as_slice(), b"".as_slice())
        };
        let authorized = mlsgit_tcb::protocol::publication_evidence(
            t.group.as_bytes(),
            meta.group_id.as_bytes(),
            t.signer.as_bytes(),
            key.member_id.as_bytes(),
            verified,
            membership,
            t.new.as_deref().unwrap_or_default().as_bytes(),
            next,
            author,
        );
        let current = if membership {
            Some(epoch.as_str())
        } else {
            self.heads.get(name).map(String::as_str)
        };
        for id in t
            .old
            .iter()
            .chain(t.new.iter())
            .chain([&t.epoch, &t.parent])
        {
            ensure!(
                id.len() == epoch.len() && is_valid_git_oid_bytes(id.as_bytes()),
                "invalid publication OID"
            );
        }
        ensure!(
            publication_step(
                &digest(Some(&t.parent)),
                &digest(Some(&self.tip)),
                &digest(Some(&t.epoch)),
                &digest(Some(epoch)),
                &digest(t.old.as_deref()),
                &digest(current),
                &digest(t.new.as_deref()),
                authorized
            ),
            "unauthorized or stale publication for {name}"
        );
        if membership {
            self.epoch += 1;
        } else {
            ensure!(is_code_ref(name), "invalid publication destination");
            if let Some(new) = t.new {
                validate_import(&self.tip, &new, self.epoch)?;
                self.heads.insert(t.destination, new);
            } else {
                self.heads.remove(name);
            }
        }
        self.tip = oid.to_owned();
        Ok(())
    }
}

pub fn is_code_ref(name: &str) -> bool {
    (name.starts_with("refs/heads/") || name.starts_with("refs/tags/"))
        && !name.starts_with(REQUESTS)
}

impl Transition {
    /// Derive the transaction exclusively from the signed intent. Use immutable sources, never HEAD.
    pub fn push_args(&self, url: &str, oid: &str, bootstrap: bool) -> Result<Vec<String>> {
        use mlsgit_tcb::protocol::{push_plan, RefEdit};
        let edit = RefEdit {
            name: self.destination.as_str(),
            old: self.old.as_deref(),
            new: self.new.as_deref(),
        };
        let plan = push_plan(
            LOG,
            EPOCH,
            self.parent.as_str(),
            oid,
            self.epoch.as_str(),
            edit,
            self.destination == EPOCH,
            bootstrap,
        )
        .ok_or_else(|| anyhow::anyhow!("bootstrap requires a new code publication"))?;
        let edits = [Some(plan.log), Some(plan.destination), plan.genesis];
        let mut args = vec![
            "push".into(),
            "--atomic".into(),
            "--no-verify".into(),
            "--no-follow-tags".into(),
            "--quiet".into(),
        ];
        for e in edits.iter().flatten() {
            args.push(format!(
                "--force-with-lease={}:{}",
                e.name,
                e.old.unwrap_or_default()
            ));
        }
        args.extend(["--".into(), url.into()]);
        for e in edits.iter().flatten() {
            args.push(format!("{}:{}", e.new.unwrap_or_default(), e.name));
        }
        Ok(args)
    }
}
