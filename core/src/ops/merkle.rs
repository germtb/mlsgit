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
        &mut self,
        tree: &str,
        ceiling: u64,
        edits: Vec<MerkleLeaf>,
    ) -> anyhow::Result<()> {
        for leaf in edits {
            let index = self
                .keys
                .binary_search(&(leaf.kind, leaf.path))
                .map_err(|_| anyhow::anyhow!("unknown Merkle position"))?;
            replace(&mut self.levels, index, leaf.hash);
        }
        self.tree = tree.to_owned();
        self.ceiling = ceiling;
        Ok(())
    }

    pub fn root(&self) -> String {
        crate::crypto::hex_encode(&self.levels.last().unwrap()[0])
    }
}
