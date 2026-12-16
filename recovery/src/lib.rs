//! Read-only content recovery. No membership state, signing credentials or MLS database.
use anyhow::{ensure, Context, Result};
use mlsgit_tcb::{aead, archive::compute_secret_commitment, delta, seal::is_valid_git_oid_bytes};
use std::io::{IsTerminal, Read};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"MLSR1";
const SERVICE: &str = "mlsgit-recovery-v1";

/// Use a dedicated OS Keychain entry, or a 32-byte random key encoded as hex on a pipe.
pub fn recovery_key(account: Option<&str>) -> Result<Zeroizing<[u8; 32]>> {
    let mut hex = Zeroizing::new(String::new());
    if let Some(name) = account {
        *hex = keyring::Entry::new(SERVICE, name)?.get_password()?;
    } else {
        ensure!(
            !std::io::stdin().is_terminal(),
            "pipe a recovery key or specify --keychain"
        );
        std::io::stdin().take(67).read_to_string(&mut hex)?;
    }
    ensure!(hex.len() <= 66, "invalid recovery key length");
    let key = aead::parse_hex_32(hex.trim_end_matches(['\r', '\n']).as_bytes())
        .map_err(anyhow::Error::msg)?;
    Ok(Zeroizing::new(key))
}

/// Use a fresh account so an existing backup key is never rotated in place.
pub fn remember(key: &[u8; 32]) -> Result<String> {
    let account = aead::generate_member_id();
    let hex = Zeroizing::new(aead::hex_encode(key));
    keyring::Entry::new(SERVICE, &account)?.set_password(&hex)?;
    ensure!(
        *recovery_key(Some(&account))? == *key,
        "Keychain readback failed"
    );
    Ok(account)
}

#[derive(PartialEq, Eq)]
pub struct Archive {
    group: [u8; 16],
    genesis: String,
    tip: String,
    secrets: Zeroizing<Vec<u8>>,
}

impl Archive {
    pub fn new(group: &[u8], genesis: &str, tip: &str) -> Result<Self> {
        ensure!(
            is_valid_git_oid_bytes(genesis.as_bytes())
                && is_valid_git_oid_bytes(tip.as_bytes())
                && genesis.len() == tip.len(),
            "invalid epoch pins"
        );
        Ok(Self {
            group: group.try_into().context("expected 16-byte group ID")?,
            genesis: genesis.into(),
            tip: tip.into(),
            secrets: Zeroizing::new(Vec::new()),
        })
    }

    pub fn append(&mut self, epoch: u64, secret: &[u8], commitment: &[u8]) -> Result<()> {
        ensure!(
            mlsgit_tcb::protocol::append_archive_key(
                &mut self.secrets,
                epoch,
                secret,
                &compute_secret_commitment(secret, &self.group, epoch),
                commitment,
            ),
            "invalid epoch secret at {epoch}"
        );
        Ok(())
    }

    pub fn seal(&self, key: &[u8; 32]) -> Result<Vec<u8>> {
        ensure!(!self.secrets.is_empty(), "empty archive");
        let mut bytes = MAGIC.to_vec();
        bytes.extend(self.group);
        bytes.push(self.genesis.len() as u8);
        bytes.extend(self.genesis.as_bytes());
        bytes.extend(self.tip.as_bytes());
        let (nonce, ciphertext) = aead::aead_siv_encrypt(key, &self.secrets, &bytes)?;
        bytes.extend(nonce);
        bytes.extend(ciphertext);
        Ok(bytes)
    }

    pub fn open(bytes: &[u8], key: &[u8; 32]) -> Result<Self> {
        ensure!(
            bytes.starts_with(MAGIC) && bytes.len() >= 22,
            "invalid recovery archive version"
        );
        let width = bytes[21] as usize;
        let end = 22 + 2 * width;
        ensure!(
            bytes.len() >= end + 12 + 16 + 32,
            "truncated recovery archive"
        );
        let secrets = Zeroizing::new(aead::aead_siv_decrypt(
            key,
            &bytes[end..end + 12],
            &bytes[end + 12..],
            &bytes[..end],
        )?);
        ensure!(secrets.len() % 32 == 0, "invalid recovery key set");
        let mut archive = Self::new(
            &bytes[5..21],
            std::str::from_utf8(&bytes[22..22 + width])?,
            std::str::from_utf8(&bytes[22 + width..end])?,
        )?;
        archive.secrets = secrets;
        Ok(archive)
    }

    pub fn coverage(&self) -> String {
        if self.secrets.is_empty() {
            return "no epochs".into();
        }
        format!(
            "group={} genesis={} tip={} epochs=0..{}",
            aead::hex_encode(&self.group),
            self.genesis,
            self.tip,
            self.secrets.len() / 32 - 1
        )
    }

    pub fn decrypt(&self, path: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
        delta::decrypt_chain(
            ciphertext,
            &|epoch| {
                let offset = mlsgit_tcb::protocol::archive_offset(self.secrets.len(), epoch)
                    .with_context(|| format!("archive does not cover epoch {epoch}"))?;
                Ok(self.secrets[offset..offset + 32].to_vec())
            },
            &self.group,
            path,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejected_appends_preserve_all_prior_slots() {
        let group = [1; 16];
        let pin = "a".repeat(40);
        let mut archive = Archive::new(&group, &pin, &pin).unwrap();
        let mut expected = Vec::new();
        for epoch in 0..4 {
            let secret: [u8; 32] = std::array::from_fn(|i| (epoch * 32) as u8 + i as u8);
            let commitment = compute_secret_commitment(&secret, &group, epoch);
            assert!(archive.append(epoch + 1, &secret, &commitment).is_err());
            assert!(archive.append(epoch, &secret[..31], &commitment).is_err());
            assert!(archive.append(epoch, &[99; 32], &commitment).is_err());
            assert!(*archive.secrets == expected);
            archive.append(epoch, &secret, &commitment).unwrap();
            expected.extend(secret);
        }
        let key = [8; 32];
        let restored = Archive::open(&archive.seal(&key).unwrap(), &key).unwrap();
        assert!(*restored.secrets == expected);
    }

    #[test]
    fn reject_modified_archives() {
        for width in [40, 64] {
            let pin = "a".repeat(width);
            let mut archive = Archive::new(&[1; 16], &pin, &pin).unwrap();
            let commitment = compute_secret_commitment(&[2; 32], &[1; 16], 0);
            archive.append(0, &[2; 32], &commitment).unwrap();
            let key = [4; 32];
            let mut sealed = archive.seal(&key).unwrap();
            assert!(Archive::open(&sealed, &key).unwrap() == archive);
            for i in 0..sealed.len() {
                sealed[i] ^= 1;
                assert!(
                    Archive::open(&sealed, &key).is_err(),
                    "accepted modified byte {i}"
                );
                sealed[i] ^= 1;
            }
        }
    }
}
