//! Port of the generation-side parts of `equivalence_map.{h,cc}`: token and
//! equivalence similarity, equivalence extension, and `EquivalenceMap`.
//! (`OffsetMapper` lives in `crate::offset_mapper`.)

use super::encoded_view::EncodedView;
use super::image_index::ImageIndex;
use super::suffix_array::{Text, suffix_lower_bound};
use super::targets_affinity::TargetsAffinity;
use crate::types::{Equivalence, EquivalenceCandidate, Offset};

pub const MISMATCH_FATAL: f64 = f64::NEG_INFINITY;

/// Quota for the total length of equivalences seed selection may try, to avoid
/// O(n^2) behavior in pathological cases.
const SEED_SELECTION_TOTAL_VISIT_LENGTH_QUOTA: u64 = 1 << 18; // 256 KiB

/// Cap on `extend_equivalence_backward` exploration.
const BACKWARDS_EXTEND_LIMIT: Offset = 1 << 16; // 64 KiB

/// Similarity between the tokens at `src` (old) and `dst` (new).
pub fn get_token_similarity(
    old_image_index: &ImageIndex<'_>,
    new_image_index: &ImageIndex<'_>,
    targets_affinities: &[TargetsAffinity],
    src: Offset,
    dst: Offset,
) -> f64 {
    debug_assert!(old_image_index.is_token(src));
    debug_assert!(new_image_index.is_token(dst));

    let old_type = old_image_index.lookup_type(src);
    let new_type = new_image_index.lookup_type(dst);
    if old_type != new_type {
        return MISMATCH_FATAL;
    }

    // Raw comparison.
    if !old_image_index.is_reference(src) && !new_image_index.is_reference(dst) {
        return if old_image_index.get_raw_value(src) == new_image_index.get_raw_value(dst) {
            1.0
        } else {
            -1.5
        };
    }

    // Reference comparison via target affinities. Anything inconsistent (which
    // C++ would index out of bounds on) is reported as a fatal mismatch.
    let (Some(old_ref_set), Some(new_ref_set)) =
        (old_image_index.refs(old_type), new_image_index.refs(new_type))
    else {
        return MISMATCH_FATAL;
    };
    let old_reference = old_ref_set.at(src);
    let new_reference = new_ref_set.at(dst);
    let pool_tag = old_ref_set.pool_tag();
    let (Some(old_pool), Some(new_pool), Some(affinities)) = (
        old_image_index.pool(pool_tag),
        new_image_index.pool(new_ref_set.pool_tag()),
        targets_affinities.get(pool_tag.value() as usize),
    ) else {
        return MISMATCH_FATAL;
    };
    let (Ok(old_key), Ok(new_key)) = (
        old_pool.targets().binary_search(&old_reference.target),
        new_pool.targets().binary_search(&new_reference.target),
    ) else {
        return MISMATCH_FATAL;
    };
    if !affinities.keys_in_range(old_key as u32, new_key as u32) {
        return MISMATCH_FATAL;
    }
    let affinity = affinities.affinity_between(old_key as u32, new_key as u32);

    // Both targets are not associated, which implies a weak match.
    if affinity == 0.0 {
        return 0.5 * old_ref_set.width() as f64;
    }

    // At least one target is associated, so values are compared.
    if affinity > 0.0 { old_ref_set.width() as f64 } else { -2.0 }
}

/// Sum of token similarities over `equivalence`.
pub fn get_equivalence_similarity(
    old_image_index: &ImageIndex<'_>,
    new_image_index: &ImageIndex<'_>,
    targets_affinities: &[TargetsAffinity],
    equivalence: &Equivalence,
) -> f64 {
    let mut similarity = 0.0f64;
    let mut k: Offset = 0;
    while k < equivalence.length {
        // Non-tokens are joined with the nearest previous token.
        if new_image_index.is_token(equivalence.dst_offset.wrapping_add(k)) {
            similarity += get_token_similarity(
                old_image_index,
                new_image_index,
                targets_affinities,
                equivalence.src_offset.wrapping_add(k),
                equivalence.dst_offset.wrapping_add(k),
            );
            if similarity == MISMATCH_FATAL {
                return MISMATCH_FATAL;
            }
        }
        k += 1;
    }
    similarity
}

/// Extends `candidate` forward as long as it is worthwhile.
pub fn extend_equivalence_forward(
    old_image_index: &ImageIndex<'_>,
    new_image_index: &ImageIndex<'_>,
    targets_affinities: &[TargetsAffinity],
    candidate: &EquivalenceCandidate,
    min_similarity: f64,
) -> EquivalenceCandidate {
    let mut equivalence = candidate.eq;
    let mut best_k = equivalence.length;
    let mut current_similarity = candidate.similarity;
    let mut best_similarity = current_similarity;
    let mut current_penalty = min_similarity;
    let old_size = old_image_index.size() as u64;
    let new_size = new_image_index.size() as u64;
    let mut k = best_k;
    while (equivalence.src_offset as u64 + k as u64) < old_size
        && (equivalence.dst_offset as u64 + k as u64) < new_size
    {
        let src = equivalence.src_offset + k;
        let dst = equivalence.dst_offset + k;
        // Mismatch in type, `candidate` cannot be extended further.
        if old_image_index.lookup_type(src) != new_image_index.lookup_type(dst) {
            break;
        }
        if !new_image_index.is_token(dst) {
            // Non-tokens are joined with the nearest previous token.
            if best_k == k {
                best_k = k + 1;
            }
            k += 1;
            continue;
        }

        let similarity =
            get_token_similarity(old_image_index, new_image_index, targets_affinities, src, dst);
        current_similarity += similarity;
        current_penalty = 0.0f64.max(current_penalty) - similarity;

        if current_similarity < 0.0 || current_penalty >= min_similarity {
            break;
        }
        if current_similarity >= best_similarity {
            best_similarity = current_similarity;
            best_k = k + 1;
        }
        k += 1;
    }
    equivalence.length = best_k;
    EquivalenceCandidate { eq: equivalence, similarity: best_similarity }
}

/// Extends `candidate` backward as long as it is worthwhile.
pub fn extend_equivalence_backward(
    old_image_index: &ImageIndex<'_>,
    new_image_index: &ImageIndex<'_>,
    targets_affinities: &[TargetsAffinity],
    candidate: &EquivalenceCandidate,
    min_similarity: f64,
) -> EquivalenceCandidate {
    let mut equivalence = candidate.eq;
    let mut best_k: Offset = 0;
    let mut current_similarity = candidate.similarity;
    let mut best_similarity = current_similarity;
    let mut current_penalty = 0.0f64;
    let k_min = equivalence.dst_offset.min(equivalence.src_offset).min(BACKWARDS_EXTEND_LIMIT);
    let mut k: Offset = 1;
    while k <= k_min {
        let src = equivalence.src_offset - k;
        let dst = equivalence.dst_offset - k;
        if old_image_index.lookup_type(src) != new_image_index.lookup_type(dst) {
            break;
        }
        // Non-tokens are joined with the nearest previous token: skip.
        if !new_image_index.is_token(dst) {
            k += 1;
            continue;
        }
        let similarity =
            get_token_similarity(old_image_index, new_image_index, targets_affinities, src, dst);
        current_similarity += similarity;
        current_penalty = 0.0f64.max(current_penalty) - similarity;

        if current_similarity < 0.0 || current_penalty >= min_similarity {
            break;
        }
        if current_similarity >= best_similarity {
            best_similarity = current_similarity;
            best_k = k;
        }
        k += 1;
    }
    equivalence.dst_offset -= best_k;
    equivalence.src_offset -= best_k;
    equivalence.length += best_k;
    EquivalenceCandidate { eq: equivalence, similarity: best_similarity }
}

/// Tries to grow an equivalence from the seed `(src, dst)`.
pub fn visit_equivalence_seed(
    old_image_index: &ImageIndex<'_>,
    new_image_index: &ImageIndex<'_>,
    targets_affinities: &[TargetsAffinity],
    src: Offset,
    dst: Offset,
    min_similarity: f64,
) -> EquivalenceCandidate {
    let mut candidate = EquivalenceCandidate {
        eq: Equivalence { src_offset: src, dst_offset: dst, length: 0 },
        similarity: 0.0,
    };
    if !old_image_index.is_token(src) {
        return candidate;
    }
    candidate = extend_equivalence_forward(
        old_image_index,
        new_image_index,
        targets_affinities,
        &candidate,
        min_similarity,
    );
    if candidate.similarity < min_similarity {
        return candidate; // Not worth exploring any more.
    }
    extend_equivalence_backward(
        old_image_index,
        new_image_index,
        targets_affinities,
        &candidate,
        min_similarity,
    )
}

/// A `Text` view of the suffix of `inner` starting at `start`.
struct SuffixOf<'a, T: Text + ?Sized> {
    inner: &'a T,
    start: usize,
}

impl<T: Text + ?Sized> Text for SuffixOf<'_, T> {
    fn len(&self) -> usize {
        self.inner.len() - self.start
    }
    fn at(&self, i: usize) -> u32 {
        self.inner.at(self.start + i)
    }
}

/// Equivalences from old to new, sorted by destination, non-overlapping in
/// new (once built).
#[derive(Debug, Default, Clone)]
pub struct EquivalenceMap {
    candidates: Vec<EquivalenceCandidate>,
}

impl EquivalenceMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Initializes with `candidates`, sorting them by destination.
    pub fn from_candidates(candidates: Vec<EquivalenceCandidate>) -> Self {
        let mut m = EquivalenceMap { candidates };
        m.sort_by_destination();
        m
    }

    /// Finds relevant equivalences between `old_view` and `new_view`, using
    /// suffix array `old_sa` computed from `old_view`.
    pub fn build(
        &mut self,
        old_sa: &[Offset],
        old_view: &EncodedView<'_>,
        new_view: &EncodedView<'_>,
        targets_affinities: &[TargetsAffinity],
        min_similarity: f64,
    ) {
        debug_assert_eq!(old_sa.len(), old_view.len());
        self.create_candidates(old_sa, old_view, new_view, targets_affinities, min_similarity);
        self.sort_by_destination();
        self.prune(old_view, new_view, targets_affinities, min_similarity);
    }

    pub fn len(&self) -> usize {
        self.candidates.len()
    }

    pub fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, EquivalenceCandidate> {
        self.candidates.iter()
    }

    pub fn candidates(&self) -> &[EquivalenceCandidate] {
        &self.candidates
    }

    fn create_candidates(
        &mut self,
        old_sa: &[Offset],
        old_view: &EncodedView<'_>,
        new_view: &EncodedView<'_>,
        targets_affinities: &[TargetsAffinity],
        min_similarity: f64,
    ) {
        self.candidates.clear();
        let new_size = new_view.size();
        let mut dst_offset: Offset = 0;
        while dst_offset < new_size {
            if !new_view.is_token(dst_offset) {
                dst_offset += 1;
                continue;
            }
            let key = SuffixOf { inner: new_view, start: dst_offset as usize };
            let match_pos = suffix_lower_bound(old_sa, old_view, &key);

            let mut next_dst_offset = dst_offset + 1;
            let mut best_similarity = min_similarity;
            let mut total_visit_length: u64 = 0;
            let mut best_candidate = EquivalenceCandidate::default();
            let mut it = match_pos;
            while it < old_sa.len() {
                let candidate = visit_equivalence_seed(
                    old_view.image_index(),
                    new_view.image_index(),
                    targets_affinities,
                    old_sa[it],
                    dst_offset,
                    min_similarity,
                );
                if candidate.similarity > best_similarity {
                    best_candidate = candidate;
                    best_similarity = candidate.similarity;
                    next_dst_offset = candidate.eq.dst_end();
                    total_visit_length += candidate.eq.length as u64;
                    if total_visit_length > SEED_SELECTION_TOTAL_VISIT_LENGTH_QUOTA {
                        break;
                    }
                } else {
                    break;
                }
                it += 1;
            }
            total_visit_length = 0;
            let mut it = match_pos;
            while it > 0 {
                let candidate = visit_equivalence_seed(
                    old_view.image_index(),
                    new_view.image_index(),
                    targets_affinities,
                    old_sa[it - 1],
                    dst_offset,
                    min_similarity,
                );
                if candidate.similarity > best_similarity {
                    best_candidate = candidate;
                    best_similarity = candidate.similarity;
                    next_dst_offset = candidate.eq.dst_end();
                    total_visit_length += candidate.eq.length as u64;
                    if total_visit_length > SEED_SELECTION_TOTAL_VISIT_LENGTH_QUOTA {
                        break;
                    }
                } else {
                    break;
                }
                it -= 1;
            }
            if best_candidate.similarity >= min_similarity {
                self.candidates.push(best_candidate);
            }
            dst_offset = next_dst_offset;
        }
    }

    fn sort_by_destination(&mut self) {
        // C++ `std::sort` without tie-break: replicate libstdc++ (see `std_sort`).
        super::std_sort::std_sort_by(&mut self.candidates, |a, b| a.eq.dst_offset < b.eq.dst_offset);
    }

    /// Removes destination overlaps among `candidates` (sorted by
    /// destination); low-similarity candidates are shrunk or removed.
    #[allow(clippy::neg_cmp_op_on_partial_ord)] // NaN-preserving, as in C++.
    fn prune(
        &mut self,
        old_view: &EncodedView<'_>,
        new_view: &EncodedView<'_>,
        targets_affinities: &[TargetsAffinity],
        min_similarity: f64,
    ) {
        let old_index = old_view.image_index();
        let new_index = new_view.image_index();
        let c = &mut self.candidates;
        let n = c.len();
        let mut current = 0usize;
        while current < n {
            if c[current].similarity < min_similarity {
                current += 1;
                continue; // This candidate will be discarded anyways.
            }
            let mut next_is_reaper = false;
            let mut next = current + 1;
            while next < n {
                debug_assert!(c[next].eq.dst_offset >= c[current].eq.dst_offset);
                if c[next].eq.dst_offset
                    >= c[current].eq.dst_offset.wrapping_add(c[current].eq.length)
                {
                    break; // No more overlap.
                }
                if c[current].similarity < c[next].similarity {
                    // `next` is better: a reaper that shrinks `current`.
                    let delta = c[current].eq.dst_end().wrapping_sub(c[next].eq.dst_offset);
                    c[current].eq.length = c[current].eq.length.wrapping_sub(delta);
                    c[current].similarity = get_equivalence_similarity(
                        old_index,
                        new_index,
                        targets_affinities,
                        &c[current].eq,
                    );
                    next_is_reaper = true;
                    break;
                }
                next += 1;
            }

            if next_is_reaper {
                // Discard all equivalences strictly between `current` and `next`.
                for reduced in c[current + 1..next].iter_mut() {
                    reduced.eq.length = 0;
                    reduced.similarity = 0.0;
                }
                current = next;
            } else {
                // Shrink all overlapping candidates following and worse than `current`.
                let cur_end = c[current].eq.dst_end();
                for r in c[current + 1..next].iter_mut() {
                    let delta = cur_end.wrapping_sub(r.eq.dst_offset);
                    r.eq.length -= r.eq.length.min(delta);
                    r.eq.src_offset = r.eq.src_offset.wrapping_add(delta);
                    r.eq.dst_offset = r.eq.dst_offset.wrapping_add(delta);
                    r.similarity =
                        get_equivalence_similarity(old_index, new_index, targets_affinities, &r.eq);
                    debug_assert_eq!(r.eq.dst_offset, cur_end);
                }
                current += 1;
            }
        }

        // Discard all candidates with similarity smaller than `min_similarity`.
        c.retain(|cand| !(cand.similarity < min_similarity));
    }
}

#[cfg(test)]
mod tests {
    use super::super::suffix_array::make_suffix_array;
    use super::*;

    fn eq(src: u32, dst: u32, len: u32) -> Equivalence {
        Equivalence { src_offset: src, dst_offset: dst, length: len }
    }

    fn cand(src: u32, dst: u32, len: u32, sim: f64) -> EquivalenceCandidate {
        EquivalenceCandidate { eq: eq(src, dst, len), similarity: sim }
    }

    #[test]
    fn token_similarity_raw() {
        let old = ImageIndex::new(b"ab1122334455");
        let new = ImageIndex::new(b"a11b33224455");
        let aff: [TargetsAffinity; 0] = [];
        assert!(get_token_similarity(&old, &new, &aff, 0, 0) > 0.0);
        assert!(get_token_similarity(&old, &new, &aff, 0, 1) < 0.0);
        assert!(get_token_similarity(&old, &new, &aff, 1, 0) < 0.0);
        assert_eq!(get_token_similarity(&old, &new, &aff, 0, 0), 1.0);
        assert_eq!(get_token_similarity(&old, &new, &aff, 0, 1), -1.5);
    }

    #[test]
    fn equivalence_similarity_raw() {
        let idx = ImageIndex::new(b"abcdef1122");
        let aff: [TargetsAffinity; 0] = [];
        let sim = |e: Equivalence| get_equivalence_similarity(&idx, &idx, &aff, &e);
        assert_eq!(sim(eq(0, 0, 0)), 0.0);
        assert_eq!(sim(eq(0, 3, 0)), 0.0);
        assert_eq!(sim(eq(3, 0, 0)), 0.0);
        assert!(sim(eq(0, 0, 3)) > 0.0);
        assert!(sim(eq(0, 3, 3)) <= 0.0);
        assert!(sim(eq(3, 0, 3)) <= 0.0);
        assert!(sim(eq(6, 6, 4)) > 0.0);
    }

    fn fwd(old: &[u8], new: &[u8], c: EquivalenceCandidate, min: f64) -> Equivalence {
        let (o, n) = (ImageIndex::new(old), ImageIndex::new(new));
        extend_equivalence_forward(&o, &n, &[], &c, min).eq
    }

    fn bwd(old: &[u8], new: &[u8], c: EquivalenceCandidate, min: f64) -> Equivalence {
        let (o, n) = (ImageIndex::new(old), ImageIndex::new(new));
        extend_equivalence_backward(&o, &n, &[], &c, min).eq
    }

    #[test]
    fn extend_forward() {
        assert_eq!(fwd(b"", b"", cand(0, 0, 0, 0.0), 8.0), eq(0, 0, 0));
        assert_eq!(fwd(b"banana", b"zzzz", cand(0, 0, 0, 0.0), 8.0), eq(0, 0, 0));
        assert_eq!(fwd(b"banana", b"banana", cand(0, 0, 0, 0.0), 8.0), eq(0, 0, 6));
        assert_eq!(fwd(b"banana", b"banana", cand(2, 2, 0, 0.0), 8.0), eq(2, 2, 4));
        assert_eq!(fwd(b"bananaxx", b"bananayy", cand(0, 0, 0, 0.0), 8.0), eq(0, 0, 6));
        assert_eq!(
            fwd(b"bananaxxpineapple", b"bananayypineapple", cand(0, 0, 0, 0.0), 8.0),
            eq(0, 0, 17)
        );
        assert_eq!(
            fwd(
                b"foobanana11xxpineapplexx",
                b"banana11yypineappleyy",
                cand(3, 0, 0, 0.0),
                8.0
            ),
            eq(3, 0, 19)
        );
    }

    #[test]
    fn extend_backward() {
        assert_eq!(bwd(b"", b"", cand(0, 0, 0, 0.0), 8.0), eq(0, 0, 0));
        assert_eq!(bwd(b"banana", b"zzzz", cand(6, 4, 0, 0.0), 8.0), eq(6, 4, 0));
        assert_eq!(bwd(b"banana", b"banana", cand(6, 6, 0, 0.0), 8.0), eq(0, 0, 6));
        assert_eq!(bwd(b"xxbanana", b"yybanana", cand(8, 8, 0, 0.0), 8.0), eq(2, 2, 6));
        assert_eq!(
            bwd(b"bananaxxpineapple", b"bananayypineapple", cand(8, 8, 9, 9.0), 8.0),
            eq(0, 0, 17)
        );
        assert_eq!(
            bwd(
                b"foobanana11xxpineapplexx",
                b"banana11yypineappleyy",
                cand(22, 19, 0, 0.0),
                8.0
            ),
            eq(3, 0, 19)
        );
    }

    fn build_coverage(old: &[u8], new: &[u8], min: f64) -> u32 {
        let (oi, ni) = (ImageIndex::new(old), ImageIndex::new(new));
        let (ov, nv) = (EncodedView::new(&oi), EncodedView::new(&ni));
        let sa = make_suffix_array(&ov, ov.cardinality() as u32);
        let mut map = EquivalenceMap::new();
        map.build(&sa, &ov, &nv, &[], min);
        let mut cur = 0;
        let mut coverage = 0;
        for c in map.iter() {
            assert!(c.eq.dst_offset >= cur);
            assert!(c.eq.length > 0);
            assert!(c.eq.src_offset as usize + c.eq.length as usize <= old.len());
            assert!(c.eq.dst_offset as usize + c.eq.length as usize <= new.len());
            assert!(c.similarity >= min);
            cur = c.eq.dst_end();
            coverage += c.eq.length;
        }
        coverage
    }

    #[test]
    fn build() {
        assert_eq!(build_coverage(b"", b"", 4.0), 0);
        assert_eq!(build_coverage(b"", b"banana", 4.0), 0);
        assert_eq!(build_coverage(b"banana", b"", 4.0), 0);
        assert_eq!(build_coverage(b"banana", b"zzzz", 4.0), 0);
        assert_eq!(build_coverage(b"banana", b"banana", 4.0), 6);
        assert_eq!(build_coverage(b"bananaxx", b"bananayy", 4.0), 6);
        assert_eq!(build_coverage(b"bananaxxxxxxxxpineapple", b"bananayyyyyyyypineapple", 4.0), 15);
        assert_eq!(build_coverage(b"foobanana11xxpineapplexx", b"banana11yypineappleyy", 4.0), 19);
    }

    #[test]
    fn prune_resolves_overlaps() {
        let old = vec![7u8; 64];
        let new = vec![7u8; 64];
        let (oi, ni) = (ImageIndex::new(&old), ImageIndex::new(&new));
        let (ov, nv) = (EncodedView::new(&oi), EncodedView::new(&ni));
        let mut map = EquivalenceMap::from_candidates(vec![
            cand(0, 20, 20, 20.0),
            cand(0, 0, 30, 30.0),
            cand(5, 45, 15, 15.0),
        ]);
        map.prune(&ov, &nv, &[], 4.0);
        let mut end = 0;
        for c in map.iter() {
            assert!(c.eq.dst_offset >= end);
            end = c.eq.dst_end();
        }
        assert!(!map.is_empty());
    }
}
