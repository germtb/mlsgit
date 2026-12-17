use crate::{git, seal::MerkleLeaf};
use mlsgit_tcb::radix::Trie;
use sha2::{Digest, Sha256};

/// The seal binds mode and kind inside the leaf. Its routing key is only the path.
pub(super) struct Snapshot {
    pub tree: String,
    pub ceiling: u64,
    pub files: usize,
    pub trie: Trie,
}

impl Snapshot {
    pub fn build(
        tree: &str,
        ceiling: u64,
        files: usize,
        leaves: Vec<MerkleLeaf>,
    ) -> anyhow::Result<Self> {
        let mut trie = Trie::default();
        for leaf in leaves {
            anyhow::ensure!(
                !trie.set(Sha256::digest(leaf.path.as_bytes()).into(), Some(leaf.hash))?,
                "duplicate Merkle path"
            );
        }
        anyhow::ensure!(
            trie.root().is_some(),
            "empty tree: nothing to seal or verify"
        );
        Ok(Self {
            tree: tree.to_owned(),
            ceiling,
            files,
            trie,
        })
    }

    pub fn update(
        mut self,
        tree: &str,
        ceiling: u64,
        edits: Vec<MerkleLeaf>,
        removed: std::collections::HashSet<String>,
    ) -> anyhow::Result<Self> {
        for path in removed {
            anyhow::ensure!(
                self.trie
                    .set(Sha256::digest(path.as_bytes()).into(), None)?,
                "unknown removed Merkle path"
            );
            if git::is_content_file(&path) {
                self.files = self
                    .files
                    .checked_sub(1)
                    .ok_or_else(|| anyhow::anyhow!("invalid file count"))?;
            }
        }
        for leaf in edits {
            if !self
                .trie
                .set(Sha256::digest(leaf.path.as_bytes()).into(), Some(leaf.hash))?
                && git::is_content_file(&leaf.path)
            {
                self.files += 1;
            }
        }
        anyhow::ensure!(
            self.trie.root().is_some(),
            "empty tree: nothing to seal or verify"
        );
        self.tree = tree.to_owned();
        self.ceiling = ceiling;
        Ok(self)
    }

    pub fn root(&self) -> String {
        crate::crypto::hex_encode(&self.trie.root().unwrap())
    }
}
#[test]
fn layout_changes_preserve_bound_leaves() -> anyhow::Result<()> {
    use crate::seal::{
        self, compute_leaf_with_mode as leaf,
        LeafKind::{File, Meta},
    };
    let config = || leaf(Meta, "100644", ".gitignore", b"settings");
    let file = |i: usize, step: usize| leaf(File, "100644", &i.to_string(), &[step as u8]);
    let mut snapshot = Snapshot::build("base", 0, 0, vec![config()])?;
    let mut live = [None; 8];
    // Mix replacements, insertions and deletions, then remove everything.
    for (step, bits) in [0xf0u8, 0x55, 0xaa, 0xff, 0x7f, 0x7f, 0x05, 0]
        .into_iter()
        .enumerate()
    {
        let mut removed = std::collections::HashSet::new();
        let mut edits = Vec::new();
        let mut expected = vec![config()];
        for (i, version) in live.iter_mut().enumerate() {
            if bits & (1 << i) != 0 {
                if version.is_none() || i == step {
                    edits.push(file(i, step));
                    *version = Some(step);
                }
                expected.push(file(i, version.unwrap()));
            } else if version.take().is_some() {
                removed.insert(i.to_string());
            }
        }
        snapshot = snapshot.update("next", 0, edits, removed)?;
        assert_eq!(snapshot.files, expected.len() - 1);
        assert_eq!(snapshot.root(), seal::compute_merkle_root(expected));
    }
    Ok(())
}
