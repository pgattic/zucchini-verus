//! Port of `encoded_view.{h,cc}`: projects each image location to a scalar
//! describing its content at a higher level of abstraction. Implements
//! [`Text`] so it can be suffix-sorted directly.

use super::image_index::ImageIndex;
use super::suffix_array::Text;
use crate::types::{NO_TYPE_TAG, Offset, PoolTag};

/// Projection shared by all trailing bytes of a reference.
pub const REFERENCE_PADDING_PROJECTION: usize = 256;
/// Base of projections for reference tokens (avoids collision with raw bytes).
pub const BASE_REFERENCE_PROJECTION: usize = 257;

#[derive(Debug, Default, Clone)]
#[allow(dead_code)] // TODO(disassemblers): read by reference projection.
struct PoolInfo {
    /// Translates target key to label.
    labels: Vec<u32>,
    bound: usize,
}

#[derive(Debug)]
pub struct EncodedView<'a> {
    image_index: &'a ImageIndex<'a>,
    pool_infos: Vec<PoolInfo>,
}

impl<'a> EncodedView<'a> {
    pub fn new(image_index: &'a ImageIndex<'a>) -> Self {
        EncodedView {
            image_index,
            pool_infos: vec![PoolInfo::default(); image_index.pool_count()],
        }
    }

    /// Projects `location` to a scalar value.
    pub fn projection(&self, location: Offset) -> usize {
        debug_assert!((location as usize) < self.image_index.size());
        let ty = self.image_index.lookup_type(location);
        if ty == NO_TYPE_TAG {
            // Identity on raw content.
            return self.image_index.get_raw_value(location) as usize;
        }
        // TODO(disassemblers): reference projection:
        //   if location != ref.location -> REFERENCE_PADDING_PROJECTION
        //   else label(target) * type_count + type + BASE_REFERENCE_PROJECTION.
        debug_assert!(false, "reference sets not implemented");
        REFERENCE_PADDING_PROJECTION
    }

    pub fn is_token(&self, location: Offset) -> bool {
        self.image_index.is_token(location)
    }

    /// Upper bound (exclusive) on values returned by [`Self::projection`].
    pub fn cardinality(&self) -> usize {
        let mut max_width = 0usize;
        for p in &self.pool_infos {
            max_width = max_width.max(p.bound);
        }
        max_width * self.image_index.type_count() + BASE_REFERENCE_PROJECTION
    }

    /// Associates `labels` to targets of `pool`, replacing previous labels.
    pub fn set_labels(&mut self, pool: PoolTag, labels: Vec<u32>, bound: usize) {
        debug_assert!(labels.iter().all(|&l| (l as usize) < bound));
        let idx = pool.value() as usize;
        if idx >= self.pool_infos.len() {
            self.pool_infos.resize(idx + 1, PoolInfo::default());
        }
        self.pool_infos[idx] = PoolInfo { labels, bound };
    }

    pub fn image_index(&self) -> &'a ImageIndex<'a> {
        self.image_index
    }

    pub fn size(&self) -> Offset {
        self.image_index.size() as Offset
    }
}

impl Text for EncodedView<'_> {
    fn len(&self) -> usize {
        self.image_index.size()
    }
    fn at(&self, i: usize) -> u32 {
        self.projection(i as Offset) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_view_is_identity() {
        let buf: Vec<u8> = (0..=255u8).collect();
        let idx = ImageIndex::new(&buf);
        let view = EncodedView::new(&idx);
        assert_eq!(view.cardinality(), 257);
        assert_eq!(view.size(), 256);
        for i in 0..256u32 {
            assert_eq!(view.projection(i), i as usize);
            assert!(view.is_token(i));
            assert_eq!(view.at(i as usize), i);
        }
    }

    #[test]
    fn set_labels_updates_bound() {
        let buf = [1u8, 2, 3];
        let idx = ImageIndex::new(&buf);
        let mut view = EncodedView::new(&idx);
        view.set_labels(PoolTag(0), vec![], 5);
        // type_count is 0 for a raw index, so cardinality stays 257.
        assert_eq!(view.cardinality(), 257);
    }
}
