//! Port of `image_index.{h,cc}`, restricted to what the raw (no-disassembler)
//! path needs: an index in which every byte is a raw token and no references
//! exist.
//!
//! TODO(disassemblers): add `reference_sets` / `target_pools` maps
//! (`BTreeMap<TypeTag, ReferenceSet>`, `BTreeMap<PoolTag, TargetPool>`), the
//! `initialize(&mut dyn Disassembler)` / `insert_references` logic, and make
//! `type_count`/`pool_count` derive from those maps (max key + 1). The
//! accessors below already have the C++ shape so callers need not change.

use crate::types::{NO_TYPE_TAG, Offset, TypeTag};

/// Annotated view of an image: which bytes belong to which reference type.
#[derive(Debug)]
pub struct ImageIndex<'a> {
    image: &'a [u8],
    /// Reference type of every byte of `image`; `NO_TYPE_TAG` for raw bytes.
    type_tags: Vec<TypeTag>,
}

impl<'a> ImageIndex<'a> {
    /// Creates an index with no references (all bytes raw).
    pub fn new(image: &'a [u8]) -> Self {
        ImageIndex { image, type_tags: vec![NO_TYPE_TAG; image.len()] }
    }

    // TODO(disassemblers): `initialize(disasm)` (C++ `ImageIndex::Initialize`).

    /// Array size needed to accommodate all reference type values (0: none).
    pub fn type_count(&self) -> usize {
        0
    }

    /// Array size needed to accommodate all pool values (0: none).
    pub fn pool_count(&self) -> usize {
        0
    }

    /// Whether `image[location]` is a raw value or the first byte of a
    /// reference.
    pub fn is_token(&self, location: Offset) -> bool {
        let ty = self.lookup_type(location);
        if ty == NO_TYPE_TAG {
            return true;
        }
        // TODO(disassemblers): true iff `location == refs(ty).at(location).location`.
        debug_assert!(false, "reference sets not implemented");
        false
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

    /// Size of the image.
    pub fn size(&self) -> usize {
        self.image.len()
    }
}

#[cfg(test)]
mod tests {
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
}
