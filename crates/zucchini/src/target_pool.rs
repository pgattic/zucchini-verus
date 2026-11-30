//! Port of `target_pool.{h,cc}`.

use crate::offset_mapper::OffsetMapper;
use crate::patch::reader::TargetSource;
use crate::types::{Offset, Reference, TypeTag};

/// Key identifying a target in a pool (`key_t` in C++).
pub type Key = u32;

/// Ordered container of distinct targets with the same semantics, plus the
/// reference types associated with the pool.
#[derive(Debug, Clone, Default)]
pub struct TargetPool {
    types: Vec<TypeTag>,
    targets: Vec<Offset>,
}

impl TargetPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// From sorted and unique `targets`.
    pub fn from_sorted(targets: Vec<Offset>) -> Self {
        debug_assert!(targets.windows(2).all(|w| w[0] <= w[1]));
        TargetPool { types: Vec::new(), targets }
    }

    fn sort_and_uniquify(&mut self) {
        self.targets.sort_unstable();
        self.targets.dedup();
    }

    pub fn insert_targets(&mut self, targets: &[Offset]) {
        self.targets.extend_from_slice(targets);
        self.sort_and_uniquify();
    }

    pub fn insert_targets_from_source(&mut self, source: &mut TargetSource<'_>) {
        while let Some(t) = source.get_next() {
            self.targets.push(t);
        }
        self.sort_and_uniquify();
    }

    pub fn insert_targets_from_references(&mut self, references: &[Reference]) {
        let mut i = 0;
        while i < references.len() {
            self.targets.push(references[i].target);
            i += 1;
        }
        self.sort_and_uniquify();
    }

    pub fn add_type(&mut self, t: TypeTag) {
        self.types.push(t);
    }

    pub fn types(&self) -> &[TypeTag] {
        &self.types
    }

    pub fn targets(&self) -> &[Offset] {
        &self.targets
    }

    pub fn size(&self) -> usize {
        self.targets.len()
    }

    /// First index whose target is >= `offset`.
    fn lower_bound(&self, offset: Offset) -> usize {
        let mut lo = 0usize;
        let mut hi = self.targets.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.targets[mid] < offset {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// Key of the target at `offset`, which must be present.
    pub fn key_for_offset(&self, offset: Offset) -> Key {
        let pos = self.lower_bound(offset);
        debug_assert!(pos < self.targets.len() && self.targets[pos] == offset);
        pos as Key
    }

    /// Key of the target nearest to `offset`; ties prefer the lower key.
    pub fn key_for_nearest_offset(&self, offset: Offset) -> Key {
        let mut pos = self.lower_bound(offset);
        if pos != 0
            && (pos == self.targets.len()
                || self.targets[pos].wrapping_sub(offset)
                    >= offset.wrapping_sub(self.targets[pos - 1]))
        {
            pos -= 1;
        }
        pos as Key
    }

    /// Target for `key`; the key must be valid.
    pub fn offset_for_key(&self, key: Key) -> Offset {
        self.targets[key as usize]
    }

    pub fn key_is_valid(&self, key: Key) -> bool {
        (key as usize) < self.targets.len()
    }

    /// Maps "old" targets to "new" targets, resulting in sorted unique targets.
    pub fn filter_and_project(&mut self, offset_mapper: &OffsetMapper) {
        offset_mapper.forward_project_all(&mut self.targets);
        self.targets.sort_unstable();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insert(refs: &[(u32, u32)]) -> Vec<u32> {
        let r: Vec<Reference> =
            refs.iter().map(|&(l, t)| Reference { location: l, target: t }).collect();
        let mut p = TargetPool::new();
        p.insert_targets_from_references(&r);
        p.targets().to_vec()
    }

    #[test]
    fn insert_targets_from_references() {
        assert_eq!(insert(&[]), Vec::<u32>::new());
        assert_eq!(insert(&[(0, 0), (10, 1)]), vec![0, 1]);
        assert_eq!(insert(&[(0, 1), (10, 0)]), vec![0, 1]);
        assert_eq!(insert(&[(0, 1), (10, 0), (20, 2)]), vec![0, 1, 2]);
        assert_eq!(insert(&[(0, 0), (10, 0)]), vec![0]);
        assert_eq!(insert(&[(0, 0), (10, 0), (20, 1)]), vec![0, 1]);
    }

    #[test]
    fn insert_offsets_and_types() {
        let mut p = TargetPool::new();
        p.insert_targets(&[5, 1, 5]);
        p.insert_targets(&[3, 1]);
        assert_eq!(p.targets(), &[1, 3, 5]);
        p.add_type(TypeTag(2));
        assert_eq!(p.types(), &[TypeTag(2)]);
        assert!(p.key_is_valid(2));
        assert!(!p.key_is_valid(3));
    }

    fn key_offset(nearest: &str, targets: &[u32]) {
        let p = TargetPool::from_sorted(targets.to_vec());
        for &o in p.targets() {
            let k = p.key_for_offset(o);
            assert!((k as usize) < p.size());
            assert_eq!(p.offset_for_key(k), o);
        }
        for (offset, c) in nearest.bytes().enumerate() {
            assert_eq!(p.key_for_nearest_offset(offset as u32), (c - b'0') as u32);
        }
    }

    #[test]
    fn key_offset_tests() {
        key_offset("0000000000000000", &[]);
        key_offset("0000000000000000", &[0]);
        key_offset("0000000000000000", &[1]);
        key_offset("0111111111111111", &[0, 1]);
        key_offset("0011111111111111", &[0, 2]);
        key_offset("0011111111111111", &[1, 2]);
        key_offset("0001111111111111", &[1, 3]);
        key_offset("0001112223334444", &[1, 3, 7, 9, 13]);
        key_offset("0000011112223333", &[1, 7, 9, 13]);
    }

    #[test]
    fn filter_and_project() {
        let m = OffsetMapper::new(
            vec![
                Equivalence { src_offset: 0, dst_offset: 13, length: 2 },
                Equivalence { src_offset: 4, dst_offset: 2, length: 2 },
            ],
            10,
            20,
        );
        let mut p = TargetPool::from_sorted(vec![0, 1, 3, 5]);
        p.filter_and_project(&m);
        assert_eq!(p.targets(), &[3, 13, 14]);
    }

    use crate::types::Equivalence;
}
