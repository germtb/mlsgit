use crate::seal::{self, MerkleLeaf};
use sha2::{Digest, Sha256};

type Hash = [u8; 32];

fn pair(left: &Hash, right: &Hash) -> Hash {
    Sha256::digest(seal::merkle_node_preimage(left, right)).into()
}

// The input order is fixed at (kind, mode:path). An unpaired node is its own sibling.
pub(crate) fn levels(leaves: &[MerkleLeaf]) -> Vec<Vec<Hash>> {
    let mut tree: Vec<Vec<Hash>> = vec![leaves.iter().map(|l| l.hash).collect()];
    while tree.last().unwrap().len() > 1 {
        let next = tree
            .last()
            .unwrap()
            .chunks(2)
            .map(|p| pair(&p[0], p.last().unwrap()))
            .collect();
        tree.push(next);
    }
    tree
}

pub(crate) fn replace(tree: &mut [Vec<Hash>], mut i: usize, mut hash: Hash) -> Hash {
    for layer in tree {
        layer[i] = hash;
        let Some((left, right, parent)) = crate::protocol::merkle_step(layer.len(), i) else {
            break;
        };
        hash = pair(&layer[left], &layer[right]);
        i = parent;
    }
    hash
}

/// One verified layout, indexed by the same ordering used for CommitSeal.
pub(super) struct Snapshot {
    pub tree: String,
    pub ceiling: u64,
    pub files: usize,
    keys: Vec<(seal::LeafKind, String)>,
    levels: Vec<Vec<Hash>>,
}

impl Snapshot {
    pub fn build(
        tree: &str,
        ceiling: u64,
        files: usize,
        mut leaves: Vec<MerkleLeaf>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(!leaves.is_empty(), "empty tree: nothing to seal or verify");
        leaves.sort_by(|a, b| (a.kind, &a.path).cmp(&(b.kind, &b.path)));
        let levels = levels(&leaves);
        let keys: Vec<_> = leaves.into_iter().map(|l| (l.kind, l.path)).collect();
        anyhow::ensure!(
            keys.windows(2).all(|w| w[0] != w[1]),
            "duplicate Merkle position"
        );
        Ok(Self {
            tree: tree.to_owned(),
            ceiling,
            files,
            keys,
            levels,
        })
    }

    pub fn update(
        mut self,
        tree: &str,
        ceiling: u64,
        edits: Vec<MerkleLeaf>,
        mut removed: std::collections::HashSet<String>,
    ) -> anyhow::Result<Self> {
        let mut added = Vec::new();
        for leaf in edits {
            let key = (leaf.kind, &leaf.path);
            match self
                .keys
                .binary_search_by(|(kind, path)| (*kind, path).cmp(&key))
            {
                Ok(i) => {
                    replace(&mut self.levels, i, leaf.hash);
                }
                Err(_) => added.push(leaf),
            }
        }
        if !added.is_empty() || !removed.is_empty() {
            // Positions moved. Rebuild from the already bound leaf hashes, never the file bytes.
            for ((kind, path), hash) in self.keys.into_iter().zip(self.levels.remove(0)) {
                if !removed.remove(&path) {
                    added.push(MerkleLeaf { kind, path, hash });
                }
            }
            anyhow::ensure!(removed.is_empty(), "unknown removed Merkle position");
            let files = added
                .iter()
                .filter(|l| l.kind == seal::LeafKind::File)
                .count();
            return Self::build(tree, ceiling, files, added);
        }
        self.tree = tree.to_owned();
        self.ceiling = ceiling;
        Ok(self)
    }

    pub fn root(&self) -> String {
        crate::crypto::hex_encode(&self.levels.last().unwrap()[0])
    }
}

#[test]
fn layout_changes_preserve_bound_leaves() -> anyhow::Result<()> {
    use seal::{
        compute_leaf_with_mode as leaf,
        LeafKind::{File, Meta},
    };
    let config = || leaf(Meta, "100644", ".gitignore", b"settings");
    let file = |i: usize, step: usize| leaf(File, "100644", &i.to_string(), &[step as u8]);
    let mut snapshot = Snapshot::build("base", 0, 0, vec![config()])?;
    let mut live = [None; 8];
    // Exercise mixed replacements, shifts across odd/even widths, then remove everything.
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
                removed.insert(format!("100644:{i}"));
            }
        }
        snapshot = snapshot.update("next", 0, edits, removed)?;
        assert_eq!(snapshot.files, expected.len() - 1);
        assert_eq!(snapshot.root(), seal::compute_merkle_root(expected));
    }
    Ok(())
}
