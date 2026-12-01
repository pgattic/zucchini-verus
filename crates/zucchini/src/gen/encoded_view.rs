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
        let Some(ref_set) = self.image_index.refs(ty) else {
            return REFERENCE_PADDING_PROJECTION;
        };
        let r = ref_set.at(location);
        debug_assert!(location >= r.location);
        if location != r.location {
            // Trailing bytes of a reference all project to the same value.
            return REFERENCE_PADDING_PROJECTION;
        }
        let pool_tag = ref_set.pool_tag();
        let (Some(pool), Some(info)) =
            (self.image_index.pool(pool_tag), self.pool_infos.get(pool_tag.value() as usize))
        else {
            return REFERENCE_PADDING_PROJECTION;
        };
        debug_assert_eq!(pool.size(), info.labels.len());
        // Targets with an associated label project via that label. Missing
        // labels (C++ UB: labels never set) are treated as label 0.
        let label = info.labels.get(pool.key_for_offset(r.target) as usize).copied().unwrap_or(0);
        // Projection is on (label, type), shifted to avoid raw bytes.
        (label as usize) * self.image_index.type_count()
            + ty.value() as usize
            + BASE_REFERENCE_PROJECTION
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

#[cfg(test)]
mod reference_tests {
    use super::super::image_index::test_support::*;
    use super::*;

    const PAD: usize = REFERENCE_PADDING_PROJECTION;
    const BASE: usize = BASE_REFERENCE_PROJECTION;

    fn check(expected: &[usize], view: &EncodedView<'_>) {
        assert_eq!(view.size() as usize, expected.len());
        for (i, &e) in expected.iter().enumerate() {
            assert_eq!(view.projection(i as Offset), e, "{i}");
            assert_eq!(view.at(i), e as u32);
        }
    }

    #[test]
    fn unlabeled() {
        let buf = default_buffer();
        let mut idx = ImageIndex::new(&buf);
        assert!(idx.initialize_with_references(default_groups()));
        let mut view = EncodedView::new(&idx);
        view.set_labels(PoolTag(0), vec![0, 0, 0, 0], 1);
        view.set_labels(PoolTag(1), vec![0, 0], 1);
        let expected = [
            0, BASE, PAD, BASE + 1, PAD, PAD, PAD, 7, BASE, PAD, BASE, PAD, BASE + 2, PAD, PAD,
            15, 16, BASE + 2, PAD, PAD,
        ];
        assert_eq!(view.cardinality(), BASE + 3);
        check(&expected, &view);
    }

    #[test]
    fn labeled() {
        let buf = default_buffer();
        let mut idx = ImageIndex::new(&buf);
        assert!(idx.initialize_with_references(default_groups()));
        let mut view = EncodedView::new(&idx);
        view.set_labels(PoolTag(0), vec![0, 2, 1, 2], 3);
        view.set_labels(PoolTag(1), vec![0, 0], 1);
        let expected = [
            0,
            BASE,
            PAD,
            BASE + 1 + 2 * 3,
            PAD,
            PAD,
            PAD,
            7,
            BASE + 2 * 3,
            PAD,
            BASE + 3,
            PAD,
            BASE + 2,
            PAD,
            PAD,
            15,
            16,
            BASE + 2,
            PAD,
            PAD,
        ];
        assert_eq!(view.cardinality(), BASE + 3 * 3);
        check(&expected, &view);
    }
}
