//! Port of `reference_set.{h,cc}`.
//!
//! Unlike C++, the set does not hold a pointer to its `TargetPool`; the pool
//! is reached through `ImageIndex::pool(set.pool_tag())` instead.

use crate::disasm::ReferenceTypeTraits;
use crate::types::{Offset, PoolTag, Reference, TypeTag};

/// All references of one type, sorted by location.
#[derive(Debug, Clone)]
pub struct ReferenceSet {
    traits: ReferenceTypeTraits,
    references: Vec<Reference>,
}

impl ReferenceSet {
    pub fn new(traits: ReferenceTypeTraits) -> Self {
        ReferenceSet { traits, references: Vec::new() }
    }

    /// Inserts all of `refs` (sorted by location); call exactly once.
    pub fn init_references(&mut self, refs: &[Reference]) {
        debug_assert!(self.references.is_empty());
        debug_assert!(refs.windows(2).all(|w| w[0].location <= w[1].location));
        self.references.clear();
        self.references.extend_from_slice(refs);
    }

    pub fn references(&self) -> &[Reference] {
        &self.references
    }

    pub fn traits(&self) -> &ReferenceTypeTraits {
        &self.traits
    }

    pub fn type_tag(&self) -> TypeTag {
        self.traits.type_tag
    }

    pub fn pool_tag(&self) -> PoolTag {
        self.traits.pool_tag
    }

    pub fn width(&self) -> Offset {
        self.traits.width
    }

    /// The reference spanning `offset`, which must be spanned by one. If none
    /// is (a C++ DCHECK), returns a default reference instead of panicking.
    pub fn at(&self, offset: Offset) -> Reference {
        // upper_bound on location.
        let mut lo = 0usize;
        let mut hi = self.references.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if offset < self.references[mid].location {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        debug_assert!(lo != 0);
        if lo == 0 {
            return Reference::default();
        }
        let r = self.references[lo - 1];
        debug_assert!((offset as u64) < r.location as u64 + self.width() as u64);
        r
    }

    pub fn size(&self) -> usize {
        self.references.len()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Reference> {
        self.references.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make() -> ReferenceSet {
        ReferenceSet::new(ReferenceTypeTraits { width: 2, type_tag: TypeTag(0), pool_tag: PoolTag(0) })
    }

    fn r(location: u32, target: u32) -> Reference {
        Reference { location, target }
    }

    #[test]
    fn init_references() {
        let mut set = make();
        assert!(set.references().is_empty());
        assert_eq!(set.size(), 0);
        let refs = vec![r(10, 0), r(12, 2), r(14, 5)];
        set.init_references(&refs);
        assert_eq!(set.references(), &refs[..]);
    }

    #[test]
    fn at() {
        let mut set = make();
        set.init_references(&[r(10, 0), r(12, 2), r(15, 5)]);
        assert_eq!(set.at(10), r(10, 0));
        assert_eq!(set.at(11), r(10, 0));
        assert_eq!(set.at(12), r(12, 2));
        assert_eq!(set.at(13), r(12, 2));
        assert_eq!(set.at(15), r(15, 5));
        assert_eq!(set.at(16), r(15, 5));
    }
}
