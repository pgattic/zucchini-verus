//! Port of `targets_affinity.{h,cc}`: infers associations between old and new
//! targets of a pool from an equivalence map, and assigns labels.

use super::equivalence_map::EquivalenceMap;
use crate::target_pool::Key;
use crate::types::Offset;

const NO_LABEL: u32 = 0;

#[derive(Debug, Default, Clone, Copy)]
struct Association {
    other: Key,
    affinity: f64,
}

/// Affinities between old and new targets of one pool.
#[derive(Debug, Default, Clone)]
pub struct TargetsAffinity {
    forward_association: Vec<Association>,
    backward_association: Vec<Association>,
}

impl TargetsAffinity {
    pub fn new() -> Self {
        Self::default()
    }

    /// Infers affinity between sorted `old_targets` and `new_targets` (same
    /// pool) using similarities of `equivalences` (sorted by `dst_offset`).
    pub fn infer_from_similarities(
        &mut self,
        equivalences: &EquivalenceMap,
        old_targets: &[Offset],
        new_targets: &[Offset],
    ) {
        self.forward_association.clear();
        self.forward_association.resize(old_targets.len(), Association::default());
        self.backward_association.clear();
        self.backward_association.resize(new_targets.len(), Association::default());

        if old_targets.is_empty() || new_targets.is_empty() {
            return;
        }

        let mut new_key: usize = 0;
        for candidate in equivalences.iter() {
            debug_assert!(candidate.similarity > 0.0);
            while new_key < new_targets.len() && new_targets[new_key] < candidate.eq.dst_offset {
                new_key += 1;
            }
            let dst_end = candidate.eq.dst_end();
            while new_key < new_targets.len() && new_targets[new_key] < dst_end {
                if self.backward_association[new_key].affinity >= candidate.similarity {
                    new_key += 1;
                    continue;
                }
                debug_assert!(new_targets[new_key] >= candidate.eq.dst_offset);
                let old_target = new_targets[new_key]
                    .wrapping_sub(candidate.eq.dst_offset)
                    .wrapping_add(candidate.eq.src_offset);
                let old_pos = old_targets.partition_point(|&t| t < old_target);
                if old_pos < old_targets.len() && old_targets[old_pos] == old_target {
                    let old_key = old_pos;
                    if candidate.similarity > self.forward_association[old_key].affinity {
                        // Reset other associations.
                        if self.forward_association[old_key].affinity > 0.0 {
                            let o = self.forward_association[old_key].other as usize;
                            self.backward_association[o] = Association::default();
                        }
                        if self.backward_association[new_key].affinity > 0.0 {
                            let o = self.backward_association[new_key].other as usize;
                            self.forward_association[o] = Association::default();
                        }
                        self.forward_association[old_key] =
                            Association { other: new_key as Key, affinity: candidate.similarity };
                        self.backward_association[new_key] =
                            Association { other: old_key as Key, affinity: candidate.similarity };
                    }
                }
                new_key += 1;
            }
        }
    }

    /// Assigns labels using associations with affinity >= `min_affinity`;
    /// label 0 is for unassociated targets. Returns the label upper bound.
    pub fn assign_labels(
        &self,
        min_affinity: f64,
        old_labels: &mut Vec<u32>,
        new_labels: &mut Vec<u32>,
    ) -> u32 {
        old_labels.clear();
        old_labels.resize(self.forward_association.len(), NO_LABEL);
        new_labels.clear();
        new_labels.resize(self.backward_association.len(), NO_LABEL);

        let mut label = NO_LABEL + 1;
        let mut old_key = 0;
        while old_key < self.forward_association.len() {
            let association = self.forward_association[old_key];
            if association.affinity >= min_affinity {
                old_labels[old_key] = label;
                debug_assert_eq!(new_labels[association.other as usize], 0);
                new_labels[association.other as usize] = label;
                label += 1;
            }
            old_key += 1;
        }
        label
    }

    /// Whether both keys index into the association tables.
    pub fn keys_in_range(&self, old_key: Key, new_key: Key) -> bool {
        (old_key as usize) < self.forward_association.len()
            && (new_key as usize) < self.backward_association.len()
    }

    /// Affinity between `old_key` and `new_key`: > 0 likely association,
    /// < 0 incompatible, 0 neither is associated.
    pub fn affinity_between(&self, old_key: Key, new_key: Key) -> f64 {
        debug_assert!((old_key as usize) < self.forward_association.len());
        debug_assert!((new_key as usize) < self.backward_association.len());
        let fwd = self.forward_association[old_key as usize];
        let bwd = self.backward_association[new_key as usize];
        if fwd.affinity > 0.0 && fwd.other == new_key {
            debug_assert_eq!(bwd.other, old_key);
            debug_assert_eq!(fwd.affinity, bwd.affinity);
            return fwd.affinity;
        }
        // std::max(a, b): a unless a < b.
        -(if fwd.affinity < bwd.affinity { bwd.affinity } else { fwd.affinity })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Equivalence, EquivalenceCandidate};

    fn emap(v: &[(u32, u32, u32, f64)]) -> EquivalenceMap {
        EquivalenceMap::from_candidates(
            v.iter()
                .map(|&(s, d, l, sim)| EquivalenceCandidate {
                    eq: Equivalence { src_offset: s, dst_offset: d, length: l },
                    similarity: sim,
                })
                .collect(),
        )
    }

    fn affinities(
        ta: &mut TargetsAffinity,
        m: &EquivalenceMap,
        old: &[u32],
        new: &[u32],
    ) -> Vec<Vec<f64>> {
        ta.infer_from_similarities(m, old, new);
        let mut out = vec![];
        for i in 0..old.len() {
            let mut row = vec![];
            for j in 0..new.len() {
                row.push(ta.affinity_between(i as u32, j as u32));
            }
            out.push(row);
        }
        out
    }

    #[test]
    fn affinity_between() {
        let mut ta = TargetsAffinity::new();
        let e: Vec<Vec<f64>> = vec![];
        assert_eq!(affinities(&mut ta, &emap(&[]), &[], &[]), e);
        assert_eq!(affinities(&mut ta, &emap(&[(0, 0, 8, 1.0)]), &[], &[]), e);
        assert_eq!(
            affinities(&mut ta, &emap(&[]), &[0, 10], &[0, 5]),
            vec![vec![0.0, 0.0], vec![0.0, 0.0]]
        );
        assert_eq!(
            affinities(&mut ta, &emap(&[(0, 0, 1, 1.0)]), &[0, 10], &[0, 5]),
            vec![vec![1.0, -1.0], vec![-1.0, 0.0]]
        );
        assert_eq!(
            affinities(&mut ta, &emap(&[(0, 0, 2, 1.0)]), &[1, 10], &[1, 5]),
            vec![vec![1.0, -1.0], vec![-1.0, 0.0]]
        );
        assert_eq!(
            affinities(&mut ta, &emap(&[(0, 1, 2, 1.0)]), &[1, 10], &[1, 5]),
            vec![vec![0.0, 0.0], vec![0.0, 0.0]]
        );
        assert_eq!(
            affinities(&mut ta, &emap(&[(0, 1, 2, 1.0)]), &[0, 10], &[1, 5]),
            vec![vec![1.0, -1.0], vec![-1.0, 0.0]]
        );
        assert_eq!(
            affinities(&mut ta, &emap(&[(0, 0, 1, 2.0)]), &[0, 10], &[0, 5]),
            vec![vec![2.0, -2.0], vec![-2.0, 0.0]]
        );
        assert_eq!(
            affinities(&mut ta, &emap(&[(0, 0, 6, 1.0)]), &[0, 5, 10], &[0, 5]),
            vec![vec![1.0, -1.0], vec![-1.0, 1.0], vec![-1.0, -1.0]]
        );
        assert_eq!(
            affinities(&mut ta, &emap(&[(5, 0, 2, 1.0), (0, 5, 2, 2.0)]), &[0, 5, 10], &[0, 5]),
            vec![vec![-2.0, 2.0], vec![1.0, -2.0], vec![-1.0, -2.0]]
        );
        assert_eq!(
            affinities(&mut ta, &emap(&[(0, 0, 2, 1.0), (0, 5, 2, 2.0)]), &[0, 5, 10], &[0, 5]),
            vec![vec![-2.0, 2.0], vec![0.0, -2.0], vec![0.0, -2.0]]
        );
    }

    #[test]
    fn assign_labels() {
        let mut ta = TargetsAffinity::new();
        let mut run = |m: EquivalenceMap,
                       old: &[u32],
                       new: &[u32],
                       min: f64,
                       eo: &[u32],
                       en: &[u32]|
         -> u32 {
            ta.infer_from_similarities(&m, old, new);
            let (mut ol, mut nl) = (vec![], vec![]);
            let bound = ta.assign_labels(min, &mut ol, &mut nl);
            assert_eq!(ol, eo);
            assert_eq!(nl, en);
            bound
        };
        assert_eq!(run(emap(&[]), &[], &[], 1.0, &[], &[]), 1);
        assert_eq!(run(emap(&[(0, 0, 8, 1.0)]), &[], &[], 1.0, &[], &[]), 1);
        assert_eq!(run(emap(&[]), &[0, 10], &[0, 5], 1.0, &[0, 0], &[0, 0]), 1);
        assert_eq!(run(emap(&[(0, 0, 1, 1.0)]), &[0, 10], &[0, 5], 1.0, &[1, 0], &[1, 0]), 2);
        assert_eq!(run(emap(&[(0, 0, 1, 0.99)]), &[0, 10], &[0, 5], 1.0, &[0, 0], &[0, 0]), 1);
        assert_eq!(run(emap(&[(0, 0, 1, 1.0)]), &[0, 10], &[0, 5], 1.01, &[0, 0], &[0, 0]), 1);
        assert_eq!(run(emap(&[(0, 0, 1, 1.0)]), &[0, 10], &[0, 5], 15.0, &[0, 0], &[0, 0]), 1);
        assert_eq!(run(emap(&[(0, 0, 1, 15.0)]), &[0, 10], &[0, 5], 15.0, &[1, 0], &[1, 0]), 2);
        assert_eq!(run(emap(&[(0, 1, 2, 1.0)]), &[0, 10], &[1, 5], 1.0, &[1, 0], &[1, 0]), 2);
        assert_eq!(
            run(emap(&[(0, 0, 6, 1.0)]), &[0, 5, 10], &[0, 5], 1.0, &[1, 2, 0], &[1, 2]),
            3
        );
        assert_eq!(
            run(emap(&[(5, 0, 2, 1.0), (0, 5, 2, 2.0)]), &[0, 5, 10], &[0, 5], 1.0, &[1, 2, 0], &[2, 1]),
            3
        );
        assert_eq!(
            run(emap(&[(0, 0, 2, 1.0), (0, 5, 2, 2.0)]), &[0, 5, 10], &[0, 5], 1.0, &[1, 0, 0], &[0, 1]),
            2
        );
    }
}
