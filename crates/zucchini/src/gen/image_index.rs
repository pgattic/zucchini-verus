//! Port of `image_index.{h,cc}`: an annotated view of an image recording which
//! bytes belong to which reference type, plus per-type reference sets and
//! per-pool target pools.
//!
//! Deviation from C++: `ReferenceSet` does not point to its `TargetPool`; use
//! [`ImageIndex::pool`] with the set's pool tag. Out-of-bounds references are
//! reported as an initialization failure instead of being `DCHECK`ed.

use std::collections::BTreeMap;

use super::reference_set::ReferenceSet;
use crate::disasm::{Disassembler, ReferenceTypeTraits};
use crate::target_pool::TargetPool;
use crate::types::{NO_POOL_TAG, NO_TYPE_TAG, Offset, PoolTag, Reference, TypeTag};

/// Annotated view of an image: which bytes belong to which reference type.
#[derive(Debug)]
pub struct ImageIndex<'a> {
    image: &'a [u8],
    /// Reference type of every byte of `image`; `NO_TYPE_TAG` for raw bytes.
    type_tags: Vec<TypeTag>,
    target_pools: BTreeMap<PoolTag, TargetPool>,
    reference_sets: BTreeMap<TypeTag, ReferenceSet>,
}

impl<'a> ImageIndex<'a> {
    /// Creates an index with no references (all bytes raw).
    pub fn new(image: &'a [u8]) -> Self {
        ImageIndex {
            image,
            type_tags: vec![NO_TYPE_TAG; image.len()],
            target_pools: BTreeMap::new(),
            reference_sets: BTreeMap::new(),
        }
    }

    /// Inserts all references read from `disasm`; call exactly once. Returns
    /// false (leaving the index invalid) if references overlap.
    pub fn initialize(&mut self, disasm: &mut Disassembler) -> bool {
        let size = self.image.len() as Offset;
        let mut groups = Vec::new();
        for traits in disasm.reference_groups() {
            let refs = disasm.read_references(traits.type_tag, 0, size);
            groups.push((traits, refs));
        }
        self.initialize_with_references(groups)
    }

    /// Like [`Self::initialize`] but takes each reference group's traits and
    /// (location-sorted) references directly. Also the entry point for tests.
    pub fn initialize_with_references(
        &mut self,
        groups: Vec<(ReferenceTypeTraits, Vec<Reference>)>,
    ) -> bool {
        for (traits, refs) in &groups {
            if traits.pool_tag == NO_POOL_TAG || traits.type_tag == NO_TYPE_TAG {
                return false;
            }
            let pool = self.target_pools.entry(traits.pool_tag).or_default();
            pool.add_type(traits.type_tag);
            pool.insert_targets_from_references(refs);
        }
        for (traits, refs) in &groups {
            if !self.insert_references(traits, refs) {
                return false;
            }
        }
        true
    }

    fn insert_references(&mut self, traits: &ReferenceTypeTraits, refs: &[Reference]) -> bool {
        if self.reference_sets.contains_key(&traits.type_tag) {
            return false; // Duplicate type tag (C++ DCHECK).
        }
        let mut set = ReferenceSet::new(*traits);
        set.init_references(refs);
        let width = traits.width as usize;
        for r in set.iter() {
            let begin = r.location as usize;
            let end = match begin.checked_add(width) {
                Some(e) if e <= self.type_tags.len() => e,
                _ => return false,
            };
            let mut i = begin;
            while i < end {
                if self.type_tags[i] != NO_TYPE_TAG {
                    return false; // Overlap.
                }
                i += 1;
            }
            let mut i = begin;
            while i < end {
                self.type_tags[i] = traits.type_tag;
                i += 1;
            }
        }
        self.reference_sets.insert(traits.type_tag, set);
        true
    }

    /// Array size needed to accommodate all reference type values (0: none).
    pub fn type_count(&self) -> usize {
        match self.reference_sets.keys().next_back() {
            None => 0,
            Some(t) => t.value() as usize + 1,
        }
    }

    /// Array size needed to accommodate all pool values (0: none).
    pub fn pool_count(&self) -> usize {
        match self.target_pools.keys().next_back() {
            None => 0,
            Some(p) => p.value() as usize + 1,
        }
    }

    /// Whether `image[location]` is a raw value or the first byte of a
    /// reference.
    pub fn is_token(&self, location: Offset) -> bool {
        let ty = self.lookup_type(location);
        if ty == NO_TYPE_TAG {
            return true;
        }
        match self.reference_sets.get(&ty) {
            Some(set) => location == set.at(location).location,
            None => false,
        }
    }

    /// Whether `image[location]` is part of a reference.
    pub fn is_reference(&self, location: Offset) -> bool {
        self.lookup_type(location) != NO_TYPE_TAG
    }

    /// Type tag of the reference covering `location`, or `NO_TYPE_TAG`.
    pub fn lookup_type(&self, location: Offset) -> TypeTag {
        debug_assert!((location as usize) < self.size());
        self.type_tags[location as usize]
    }

    /// Raw byte at `location`.
    pub fn get_raw_value(&self, location: Offset) -> u8 {
        debug_assert!((location as usize) < self.size());
        self.image[location as usize]
    }

    pub fn target_pools(&self) -> &BTreeMap<PoolTag, TargetPool> {
        &self.target_pools
    }

    pub fn reference_sets(&self) -> &BTreeMap<TypeTag, ReferenceSet> {
        &self.reference_sets
    }

    /// Pool for `pool_tag` (C++ `pool()`, which throws if absent).
    pub fn pool(&self, pool_tag: PoolTag) -> Option<&TargetPool> {
        self.target_pools.get(&pool_tag)
    }

    /// Reference set for `type_tag` (C++ `refs()`, which throws if absent).
    pub fn refs(&self, type_tag: TypeTag) -> Option<&ReferenceSet> {
        self.reference_sets.get(&type_tag)
    }

    /// Size of the image.
    pub fn size(&self) -> usize {
        self.image.len()
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    pub fn tr(width: u32, t: u8, p: u8) -> ReferenceTypeTraits {
        ReferenceTypeTraits { width, type_tag: TypeTag(t), pool_tag: PoolTag(p) }
    }

    pub fn r(location: u32, target: u32) -> Reference {
        Reference { location, target }
    }

    /// The C++ tests' default `TestDisassembler` data (20-byte image).
    pub fn default_groups() -> Vec<(ReferenceTypeTraits, Vec<Reference>)> {
        vec![
            (tr(2, 0, 0), vec![r(1, 0), r(8, 1), r(10, 2)]),
            (tr(4, 1, 0), vec![r(3, 3)]),
            (tr(3, 2, 1), vec![r(12, 4), r(17, 5)]),
        ]
    }

    pub fn default_buffer() -> Vec<u8> {
        (0..20).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    #[test]
    fn raw_index() {
        let buf: Vec<u8> = (0..20).collect();
        let idx = ImageIndex::new(&buf);
        assert_eq!(idx.size(), 20);
        assert_eq!(idx.type_count(), 0);
        assert_eq!(idx.pool_count(), 0);
        for i in 0..20u32 {
            assert_eq!(idx.lookup_type(i), NO_TYPE_TAG);
            assert!(idx.is_token(i));
            assert!(!idx.is_reference(i));
            assert_eq!(idx.get_raw_value(i), i as u8);
        }
    }

    #[test]
    fn empty_index() {
        let idx = ImageIndex::new(&[]);
        assert_eq!(idx.size(), 0);
    }

    #[test]
    fn type_and_pool() {
        let buf = default_buffer();
        let mut idx = ImageIndex::new(&buf);
        let groups = vec![(tr(2, 0, 0), vec![]), (tr(4, 1, 0), vec![]), (tr(3, 2, 1), vec![])];
        assert!(idx.initialize_with_references(groups));
        assert_eq!(idx.type_count(), 3);
        assert_eq!(idx.pool_count(), 2);
        for t in 0..3u8 {
            assert_eq!(idx.refs(TypeTag(t)).unwrap().type_tag(), TypeTag(t));
        }
        assert_eq!(idx.refs(TypeTag(0)).unwrap().pool_tag(), PoolTag(0));
        assert_eq!(idx.refs(TypeTag(1)).unwrap().pool_tag(), PoolTag(0));
        assert_eq!(idx.refs(TypeTag(2)).unwrap().pool_tag(), PoolTag(1));
        assert_eq!(idx.pool(PoolTag(0)).unwrap().types(), &[TypeTag(0), TypeTag(1)]);
    }

    #[test]
    fn invalid_initialize_same_group() {
        let buf = default_buffer();
        let mut idx = ImageIndex::new(&buf);
        let groups = vec![
            (tr(2, 0, 0), vec![r(1, 0), r(2, 0)]),
            (tr(4, 1, 0), vec![]),
            (tr(3, 2, 1), vec![]),
        ];
        assert!(!idx.initialize_with_references(groups));
    }

    #[test]
    fn invalid_initialize_across_groups() {
        let buf = default_buffer();
        let mut idx = ImageIndex::new(&buf);
        let groups = vec![
            (tr(2, 0, 0), vec![r(1, 0), r(8, 1), r(10, 2)]),
            (tr(4, 1, 0), vec![r(3, 3)]),
            (tr(3, 2, 1), vec![r(11, 0)]),
        ];
        assert!(!idx.initialize_with_references(groups));
    }

    #[test]
    fn invalid_initialize_out_of_bounds() {
        let buf = default_buffer();
        let mut idx = ImageIndex::new(&buf);
        assert!(!idx.initialize_with_references(vec![(tr(4, 0, 0), vec![r(18, 0)])]));
    }

    #[test]
    fn lookup_type_is_token_is_reference() {
        let buf = default_buffer();
        let mut idx = ImageIndex::new(&buf);
        assert!(idx.initialize_with_references(default_groups()));
        let expected: [i32; 20] =
            [-1, 0, 0, 1, 1, 1, 1, -1, 0, 0, 0, 0, 2, 2, 2, -1, -1, 2, 2, 2];
        let tok = [
            true, true, false, true, false, false, false, true, true, false, true, false, true,
            false, false, true, true, true, false, false,
        ];
        for i in 0..20u32 {
            let e = if expected[i as usize] < 0 {
                NO_TYPE_TAG
            } else {
                TypeTag(expected[i as usize] as u8)
            };
            assert_eq!(idx.lookup_type(i), e);
            assert_eq!(idx.is_token(i), tok[i as usize]);
            assert_eq!(idx.is_reference(i), e != NO_TYPE_TAG);
        }
    }

    #[test]
    fn initialize_from_disassembler() {
        let buf = [0u8; 8];
        let mut idx = ImageIndex::new(&buf);
        let mut d = Disassembler::make(&buf, crate::types::ExecutableType::NoOp).unwrap();
        assert!(idx.initialize(&mut d));
        assert_eq!(idx.type_count(), 0);
    }
}
