//! Compare the extracted production traversal against full transitive closure, without Git.
use mlsgit_core::protocol::{walk_import, ImportGraph};

const N: usize = 5;
const MASKS: u8 = 1 << N;

struct Graph<'a> {
    edges: &'a [u8; N],
    seen: u8,
    allowed: u8,
}

impl ImportGraph<usize, usize> for Graph<'_> {
    fn known(&self, id: &usize) -> bool {
        self.seen & (1 << id) != 0
    }

    fn verify(&self, id: &usize) -> Result<Vec<usize>, usize> {
        assert!(!self.known(id), "rechecked old authorization");
        if self.allowed & (1 << id) == 0 {
            return Err(*id);
        }
        Ok((0..N).filter(|p| self.edges[*id] & (1 << p) != 0).collect())
    }

    fn mark(&mut self, id: usize) {
        self.seen |= 1 << id;
    }
}

#[test]
fn every_five_vertex_dag() {
    // Number vertices in any topological order; enumerate all subsets of possible edges.
    for bits in 0u16..1 << (N * (N - 1) / 2) {
        let mut bits = bits;
        let edges = std::array::from_fn(|i| {
            let row = bits as u8 & ((1 << i) - 1);
            bits >>= i;
            row
        });
        // Warshall: compute all ancestor pairs independently of the worklist.
        let mut closure = edges;
        for k in 0..N {
            closure[k] |= 1 << k;
            for i in 0..N {
                if closure[i] & (1 << k) != 0 {
                    closure[i] |= closure[k];
                }
            }
        }
        for roots in 0..MASKS {
            let mut prior = 0;
            for (i, row) in closure.iter().enumerate() {
                if roots & (1 << i) != 0 {
                    prior |= row;
                }
            }
            for (tip, ancestors) in closure.iter().enumerate() {
                for allowed in 0..MASKS {
                    let mut graph = Graph {
                        edges: &edges,
                        seen: prior,
                        allowed,
                    };
                    let denied = ancestors & !prior & !allowed;
                    match walk_import(&mut graph, tip) {
                        Ok(()) => {
                            assert_eq!(denied, 0);
                            assert_eq!(graph.seen, prior | ancestors);
                        }
                        Err(id) => assert_ne!(denied & (1 << id), 0),
                    }
                }
            }
        }
    }
}
