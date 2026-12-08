//! Port of `encoded_view.{h,cc}`: projects each image location to a scalar
//! describing its content at a higher level of abstraction. Implements
//! [`Text`] so it can be suffix-sorted directly.

use super::image_index::ImageIndex;
use super::suffix_array::Text;
use std::sync::OnceLock;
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
    /// Lazily materialized projections (as `u32`, what [`Text::at`] returns); reset by `set_labels`.
    cache: OnceLock<Vec<u32>>,
}

impl<'a> EncodedView<'a> {
    pub fn new(image_index: &'a ImageIndex<'a>) -> Self {
        EncodedView {
            image_index,
            pool_infos: vec![PoolInfo::default(); image_index.pool_count()],
            cache: OnceLock::new(),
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

    /// `projection(i) as u32` for every location, computed per reference instead of per byte
    /// (same values: only the first byte of a reference of the byte's own type is a label).
    fn materialize(&self) -> Vec<u32> {
        let idx = self.image_index;
        let n = idx.size();
        let mut out: Vec<u32> = (0..n as Offset)
            .map(|i| if idx.lookup_type(i) == NO_TYPE_TAG { idx.get_raw_value(i) as u32 } else { REFERENCE_PADDING_PROJECTION as u32 })
            .collect();
        let type_count = idx.type_count();
        for (&ty, ref_set) in idx.reference_sets() {
            let pool_tag = ref_set.pool_tag();
            let (Some(pool), Some(info)) = (idx.pool(pool_tag), self.pool_infos.get(pool_tag.value() as usize)) else {
                continue;
            };
            for r in ref_set.iter() {
                let loc = r.location as usize;
                if loc >= n || idx.lookup_type(r.location) != ty {
                    continue;
                }
                let label = info.labels.get(pool.key_for_offset(r.target) as usize).copied().unwrap_or(0);
                out[loc] = ((label as usize) * type_count + ty.value() as usize + BASE_REFERENCE_PROJECTION) as u32;
            }
        }
        out
    }

    /// All projections as a slice (what [`Text::at`] returns); built on first use.
    pub fn projections(&self) -> &[u32] {
        self.cache.get_or_init(|| self.materialize())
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
        self.cache = OnceLock::new();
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
        self.cache.get_or_init(|| self.materialize())[i]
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

/// The materialized projection cache (`projections`) must equal the per-byte `projection` on
/// real executables with references, before and after labels are set.
#[cfg(test)]
mod cache_tests {
    use super::super::targets_affinity::TargetsAffinity;
    use super::super::{create_equivalence_map, MIN_LABEL_AFFINITY};
    use super::*;
    use crate::element_detection::make_disassembler_without_fallback;

    fn assert_cache_matches(view: &EncodedView<'_>, what: &str) {
        let cache = view.projections();
        assert_eq!(cache.len(), view.size() as usize);
        for (i, &c) in cache.iter().enumerate() {
            assert_eq!(c, view.projection(i as Offset) as u32, "{what}: projection mismatch at {i}");
            assert_eq!(c, view.at(i), "{what}: Text::at mismatch at {i}");
        }
    }

    fn check_pair(old: &[u8], new: &[u8], name: &str) {
        let (Some(mut od), Some(mut nd)) =
            (make_disassembler_without_fallback(old), make_disassembler_without_fallback(new))
        else {
            panic!("{name}: no disassembler");
        };
        let (mut oi, mut ni) = (ImageIndex::new(old), ImageIndex::new(new));
        assert!(oi.initialize(&mut od) && ni.initialize(&mut nd), "{name}: image index");
        assert!(oi.pool_count() > 0 && !oi.target_pools().is_empty());

        // A real equivalence map, so that affinities (and labels) are non-trivial.
        let eqmap = create_equivalence_map(&oi, &ni, 1).unwrap();

        let (mut old_view, mut new_view) = (EncodedView::new(&oi), EncodedView::new(&ni));
        // Trivial labels first (`projection` requires one label per target), which fills the
        // cache; `set_labels` with the real labels must then invalidate it.
        for (pool_tag, pool) in oi.target_pools() {
            old_view.set_labels(*pool_tag, vec![0; pool.size()], 1);
        }
        for (pool_tag, pool) in ni.target_pools() {
            new_view.set_labels(*pool_tag, vec![0; pool.size()], 1);
        }
        assert_cache_matches(&old_view, &format!("{name} old zero labels"));
        assert_cache_matches(&new_view, &format!("{name} new zero labels"));
        let (old_before, new_before) = (old_view.projections().to_vec(), new_view.projections().to_vec());

        let mut affinities = vec![TargetsAffinity::new(); oi.pool_count()];
        let mut max_label_bound = 0;
        for (pool_tag, old_pool) in oi.target_pools() {
            let new_pool = ni.pool(*pool_tag).unwrap();
            let aff = &mut affinities[pool_tag.value() as usize];
            aff.infer_from_similarities(&eqmap, old_pool.targets(), new_pool.targets());
            let (mut ol, mut nl) = (Vec::new(), Vec::new());
            let bound = aff.assign_labels(MIN_LABEL_AFFINITY, &mut ol, &mut nl) as usize;
            max_label_bound = max_label_bound.max(bound);
            old_view.set_labels(*pool_tag, ol, bound);
            new_view.set_labels(*pool_tag, nl, bound);
        }
        assert!(max_label_bound > 1, "{name}: expected some labels");
        assert_cache_matches(&old_view, &format!("{name} old labeled"));
        assert_cache_matches(&new_view, &format!("{name} new labeled"));
        // The stale cache was dropped: labels changed the projections.
        assert_ne!(old_view.projections(), &old_before[..], "{name}: cache not invalidated (old)");
        assert_ne!(new_view.projections(), &new_before[..], "{name}: cache not invalidated (new)");
        // Re-labelling (all zero) invalidates again and matches the per-byte projection.
        for (pool_tag, old_pool) in oi.target_pools() {
            old_view.set_labels(*pool_tag, vec![0; old_pool.size()], 1);
        }
        assert_eq!(old_view.projections(), &old_before[..], "{name}: zero labels == unlabeled");
        assert_cache_matches(&old_view, &format!("{name} old relabeled"));
    }

    fn refdata(name: &str) -> Vec<u8> {
        let dir = std::env::var("ZUCCHINI_REFERENCE_DIR").expect("ZUCCHINI_REFERENCE_DIR unset: run through `nix develop`");
        std::fs::read(format!("{dir}/testdata/{name}")).unwrap()
    }

    #[test]
    fn projection_cache_matches_projection_pe() {
        check_pair(&refdata("setup1.exe"), &refdata("setup2.exe"), "setup1->2");
    }

    #[test]
    fn projection_cache_matches_projection_elf() {
        let Ok(root) = std::env::var("ZUCCHINI_ELF_TESTDATA") else {
            eprintln!("ZUCCHINI_ELF_TESTDATA unset: skipping");
            return;
        };
        let rd = |p: &str| std::fs::read(format!("{root}/{p}")).unwrap();
        check_pair(
            &rd("x86_64/coreutils/bin/coreutils"),
            &rd("x86_64/coreutils-full/bin/coreutils"),
            "x86_64 coreutils",
        );
    }
}
