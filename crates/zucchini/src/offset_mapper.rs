//! Port of `OffsetMapper` in `equivalence_map.{h,cc}`.

use crate::patch::reader::EquivalenceSource;
use crate::types::{Equivalence, INVALID_OFFSET, OFFSET_BOUND, Offset};

/// Maps "old" offsets to "new" offsets using a pruned list of equivalences
/// sorted by `src_offset`.
#[derive(Debug, Clone)]
pub struct OffsetMapper {
    equivalences: Vec<Equivalence>,
    old_image_size: Offset,
    new_image_size: Offset,
}

impl OffsetMapper {
    /// From equivalences that are already sorted by `src_offset` and pruned
    /// (useful for tests).
    pub fn new(equivalences: Vec<Equivalence>, old_image_size: Offset, new_image_size: Offset) -> Self {
        debug_assert!(equivalences.windows(2).all(|w| w[0].src_offset <= w[1].src_offset));
        OffsetMapper { equivalences, old_image_size, new_image_size }
    }

    /// From a patch equivalence source (apply). Prunes and sorts.
    pub fn from_source(
        mut source: EquivalenceSource<'_>,
        old_image_size: Offset,
        new_image_size: Offset,
    ) -> Self {
        let mut equivalences = Vec::new();
        while let Some(e) = source.get_next() {
            equivalences.push(e);
        }
        Self::prune_equivalences_and_sort_by_source(&mut equivalences);
        OffsetMapper { equivalences, old_image_size, new_image_size }
    }

    /// From unpruned equivalences (gen passes candidates' `.eq`). Prunes and sorts.
    pub fn from_equivalences(
        equivalences: &[Equivalence],
        old_image_size: Offset,
        new_image_size: Offset,
    ) -> Self {
        let mut v = equivalences.to_vec();
        Self::prune_equivalences_and_sort_by_source(&mut v);
        OffsetMapper { equivalences: v, old_image_size, new_image_size }
    }

    pub fn size(&self) -> usize {
        self.equivalences.len()
    }

    pub fn equivalences(&self) -> &[Equivalence] {
        &self.equivalences
    }

    /// `offset - unit.src_offset + unit.dst_offset` in signed arithmetic,
    /// clamped to `[0, new_image_size - 1]`.
    pub fn naive_extended_forward_project(&self, unit: &Equivalence, offset: Offset) -> Offset {
        let v = offset as i64 - unit.src_offset as i64 + unit.dst_offset as i64;
        let max = (self.new_image_size as i64 - 1).max(0);
        v.max(0).min(max) as Offset
    }

    /// Projects an "old" offset (possibly a "fake" one >= old size) to "new".
    ///
    /// Deviation: with no equivalences (C++ requires non-empty), a zero-delta
    /// unit is used instead of undefined behavior.
    pub fn extended_forward_project(&self, offset: Offset) -> Offset {
        if offset < self.old_image_size {
            let eqs = &self.equivalences;
            // upper_bound on src_offset.
            let mut lo = 0usize;
            let mut hi = eqs.len();
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                if eqs[mid].src_offset <= offset {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            let mut pos = lo;
            if pos > 0
                && (pos == eqs.len()
                    || offset < eqs[pos - 1].src_end()
                    || offset.wrapping_sub(eqs[pos - 1].src_end())
                        < eqs[pos].src_offset.wrapping_sub(offset))
            {
                pos -= 1;
            }
            if pos >= eqs.len() {
                return self.naive_extended_forward_project(&Equivalence::default(), offset);
            }
            return self.naive_extended_forward_project(&eqs[pos], offset);
        }
        // Fake offsets.
        let delta = offset - self.old_image_size;
        if delta < OFFSET_BOUND.wrapping_sub(self.new_image_size) {
            self.new_image_size.wrapping_add(delta)
        } else {
            OFFSET_BOUND - 1
        }
    }

    /// Projects sorted `offsets` in place; offsets not covered by an
    /// equivalence are removed.
    pub fn forward_project_all(&self, offsets: &mut Vec<Offset>) {
        debug_assert!(offsets.windows(2).all(|w| w[0] <= w[1]));
        let eqs = &self.equivalences;
        let mut cur = 0usize;
        let mut i = 0usize;
        while i < offsets.len() {
            let src = offsets[i];
            while cur < eqs.len() && eqs[cur].src_end() <= src {
                cur += 1;
            }
            if cur < eqs.len() && eqs[cur].src_offset <= src {
                offsets[i] = src.wrapping_sub(eqs[cur].src_offset).wrapping_add(eqs[cur].dst_offset);
            } else {
                offsets[i] = INVALID_OFFSET;
            }
            i += 1;
        }
        offsets.retain(|&o| o != INVALID_OFFSET);
        offsets.shrink_to_fit();
    }

    /// Sorts by `(src_offset, -length, dst_offset)` (with `-length` computed
    /// as in C++ on `u32`) and removes source overlaps; empties are dropped.
    pub fn prune_equivalences_and_sort_by_source(equivalences: &mut Vec<Equivalence>) {
        equivalences.sort_unstable_by_key(|e| (e.src_offset, e.length.wrapping_neg(), e.dst_offset));

        let n = equivalences.len();
        let mut cur = 0usize;
        while cur < n {
            if equivalences[cur].length == 0 {
                cur += 1;
                continue;
            }
            let current_src_end = equivalences[cur].src_end();
            let mut next_is_reaper = false;
            let mut next = cur + 1;
            while next < n {
                debug_assert!(equivalences[next].src_offset >= equivalences[cur].src_offset);
                if equivalences[next].src_offset >= current_src_end {
                    break;
                }
                if equivalences[cur].length < equivalences[next].length {
                    let delta = current_src_end.wrapping_sub(equivalences[next].src_offset);
                    equivalences[cur].length = equivalences[cur].length.wrapping_sub(delta);
                    next_is_reaper = true;
                    break;
                }
                next += 1;
            }
            if next_is_reaper {
                let mut r = cur + 1;
                while r < next {
                    equivalences[r].length = 0;
                    r += 1;
                }
                cur = next;
            } else {
                let mut r = cur + 1;
                while r < next {
                    let e = &mut equivalences[r];
                    let delta = current_src_end.wrapping_sub(e.src_offset);
                    let capped_delta = e.length.min(delta);
                    e.length -= capped_delta;
                    e.src_offset = current_src_end;
                    e.dst_offset = e.dst_offset.wrapping_add(capped_delta);
                    r += 1;
                }
                cur += 1;
            }
        }
        equivalences.retain(|e| e.length != 0);
        equivalences.shrink_to_fit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::collections::VecDeque;

    fn eq(s: u32, d: u32, l: u32) -> Equivalence {
        Equivalence { src_offset: s, dst_offset: d, length: l }
    }
    fn eqs(v: &[(u32, u32, u32)]) -> Vec<Equivalence> {
        v.iter().map(|&(s, d, l)| eq(s, d, l)).collect()
    }
    fn prune(v: &[(u32, u32, u32)]) -> Vec<Equivalence> {
        let mut e = eqs(v);
        OffsetMapper::prune_equivalences_and_sort_by_source(&mut e);
        e
    }

    #[test]
    fn prune_and_sort() {
        assert_eq!(prune(&[]), eqs(&[]));
        assert_eq!(prune(&[(0, 10, 1)]), eqs(&[(0, 10, 1)]));
        assert_eq!(prune(&[(0, 10, 0)]), eqs(&[]));
        assert_eq!(prune(&[(0, 10, 1), (1, 11, 1)]), eqs(&[(0, 10, 1), (1, 11, 1)]));
        assert_eq!(prune(&[(0, 10, 2), (1, 12, 2)]), eqs(&[(0, 10, 2), (2, 13, 1)]));
        assert_eq!(prune(&[(0, 10, 2), (1, 12, 1)]), eqs(&[(0, 10, 2)]));
        assert_eq!(prune(&[(0, 10, 2), (1, 13, 2)]), eqs(&[(0, 10, 2), (2, 14, 1)]));
        assert_eq!(prune(&[(0, 10, 2), (1, 12, 3)]), eqs(&[(0, 10, 1), (1, 12, 3)]));
        assert_eq!(
            prune(&[(0, 10, 3), (1, 13, 3), (3, 16, 2)]),
            eqs(&[(0, 10, 3), (3, 16, 2)])
        );
        assert_eq!(
            prune(&[(0, 10, 6), (3, 20, 5), (3, 30, 1)]),
            eqs(&[(0, 10, 6), (6, 23, 2)])
        );
    }

    #[test]
    fn prune_large_pattern() {
        let mut v = vec![eq(0, 10, 300000)];
        for i in 0..100000u32 {
            v.push(eq(200000 + i, 20, 200000 - 2 * i));
        }
        v.push(eq(300000, 30, 300000));
        OffsetMapper::prune_equivalences_and_sort_by_source(&mut v);
        assert_eq!(v, eqs(&[(0, 10, 300000), (300000, 30, 300000)]));
    }

    #[test]
    fn prune_sort_stability_permutations() {
        let sorted = eqs(&[(0, 10, 2), (0, 19, 2), (0, 24, 2), (0, 26, 2)]);
        let mut order = [0usize, 1, 2, 3];
        // Heap's algorithm over all 24 permutations.
        fn permute(k: usize, order: &mut [usize; 4], sorted: &[Equivalence]) {
            if k == 1 {
                let mut v: Vec<Equivalence> = order.iter().map(|&i| sorted[i]).collect();
                OffsetMapper::prune_equivalences_and_sort_by_source(&mut v);
                assert_eq!(v, vec![eq(0, 10, 2)]);
                return;
            }
            for i in 0..k {
                permute(k - 1, order, sorted);
                if k.is_multiple_of(2) {
                    order.swap(i, k - 1);
                } else {
                    order.swap(0, k - 1);
                }
            }
        }
        permute(4, &mut order, &sorted);
    }

    #[test]
    fn zero_length_sorts_first() {
        // Documented quirk: length 0 has key 0 and sorts before nonzero lengths.
        let mut v = eqs(&[(5, 1, 3), (5, 2, 0)]);
        v.sort_unstable_by_key(|e| (e.src_offset, e.length.wrapping_neg(), e.dst_offset));
        assert_eq!(v[0].length, 0);
    }

    #[test]
    fn naive_extended_forward_project() {
        let m = OffsetMapper::new(vec![], 1000, 1000);
        let p = |e: Equivalence, o: u32| m.naive_extended_forward_project(&e, o);
        let stay = eq(10, 10, 5);
        for o in 0..1000 {
            assert_eq!(p(stay, o), o);
        }
        assert_eq!(p(stay, 1000), 999);
        assert_eq!(p(stay, 2000), 999);
        assert_eq!(p(stay, OFFSET_BOUND - 1), 999);

        let dec = eq(20, 10, 12);
        assert_eq!(p(dec, 20), 10);
        assert_eq!(p(dec, 21), 11);
        assert_eq!(p(dec, 31), 21);
        assert_eq!(p(dec, 19), 9);
        assert_eq!(p(dec, 11), 1);
        assert_eq!(p(dec, 10), 0);
        assert_eq!(p(dec, 9), 0);
        assert_eq!(p(dec, 5), 0);
        assert_eq!(p(dec, 0), 0);
        assert_eq!(p(dec, 30), 20);
        assert_eq!(p(dec, 74), 64);
        assert_eq!(p(dec, 100), 90);
        assert_eq!(p(dec, 500), 490);
        assert_eq!(p(dec, 1009), 999);
        assert_eq!(p(dec, 1010), 999);
        assert_eq!(p(dec, 2000), 999);
        assert_eq!(p(dec, OFFSET_BOUND - 1), 999);

        let inc = eq(7, 17, 80);
        assert_eq!(p(inc, 7), 17);
        assert_eq!(p(inc, 50), 60);
        assert_eq!(p(inc, 86), 96);
        assert_eq!(p(inc, 6), 16);
        assert_eq!(p(inc, 0), 10);
        assert_eq!(p(inc, 87), 97);
        assert_eq!(p(inc, 500), 510);
        assert_eq!(p(inc, 989), 999);
        assert_eq!(p(inc, 990), 999);
        assert_eq!(p(inc, 2000), 999);
        assert_eq!(p(inc, OFFSET_BOUND - 1), 999);
    }

    #[test]
    fn extended_forward_project() {
        let m1 = OffsetMapper::new(eqs(&[(0, 10, 2), (2, 13, 1), (4, 16, 2)]), 20, 25);
        for (i, o) in [(0, 10), (1, 11), (2, 13), (3, 14), (4, 16), (5, 17), (6, 18)] {
            assert_eq!(m1.extended_forward_project(i), o);
        }
        assert_eq!(m1.extended_forward_project(20), 25);
        assert_eq!(m1.extended_forward_project(21), 26);
        assert_eq!(m1.extended_forward_project(1000), 1005);
        assert_eq!(m1.extended_forward_project(OFFSET_BOUND - 1), OFFSET_BOUND - 1);

        let m2 = OffsetMapper::new(eqs(&[(0, 10, 2), (13, 2, 1), (16, 4, 2)]), 25, 20);
        for (i, o) in [(0, 10), (1, 11), (13, 2), (14, 3), (16, 4), (17, 5), (18, 6)] {
            assert_eq!(m2.extended_forward_project(i), o);
        }
        assert_eq!(m2.extended_forward_project(25), 20);
        assert_eq!(m2.extended_forward_project(26), 21);
        assert_eq!(m2.extended_forward_project(1000), 995);
        assert_eq!(m2.extended_forward_project(OFFSET_BOUND - 1), OFFSET_BOUND - 1 - 5);
    }

    #[test]
    fn extended_forward_project_empty_no_panic() {
        let m = OffsetMapper::new(vec![], 10, 10);
        assert_eq!(m.extended_forward_project(3), 3);
        assert_eq!(m.extended_forward_project(50), 50);
    }

    fn run_encoding(equivalences: Vec<Equivalence>, old_spec: &str, new_spec: &str) {
        let old: Vec<char> = old_spec.chars().collect();
        let mut expected: BTreeMap<char, VecDeque<u32>> = BTreeMap::new();
        let mut cur_new_offset = 0u32;
        let mut state = ')';
        for ch in new_spec.chars() {
            if ch == '(' || ch == ')' {
                state = ch;
            } else {
                expected.entry(ch).or_default().push_back(cur_new_offset);
            }
            if state == ')' {
                cur_new_offset += 1;
            }
        }
        let new_size = cur_new_offset;
        let m = OffsetMapper::new(equivalences, old.len() as u32, new_size);
        for (old_offset, &ch) in old.iter().enumerate() {
            let new_offset = m.extended_forward_project(old_offset as u32);
            if ch == '<' {
                assert_eq!(new_offset, 0);
            } else if ch == '>' {
                assert_eq!(new_offset, new_size - 1);
            } else {
                let q = expected.get_mut(&ch).unwrap();
                assert_eq!(q.pop_front().unwrap(), new_offset, "old {old_offset} ({ch})");
                if q.is_empty() {
                    expected.remove(&ch);
                }
            }
        }
        expected.remove(&'.');
        assert!(expected.is_empty());
    }

    #[test]
    fn extended_forward_project_encoding() {
        let t = |v: &[(u32, u32, u32)], o: &str, n: &str| run_encoding(eqs(v), o, n);
        t(&[(5, 5, 4)], "aaaaaAAAAaaaaa", "aaaaaAAAAaaaaa");
        t(&[(0, 6, 4), (4, 0, 6)], "AAAABBBBBB", "BBBBBBAAAA");
        t(&[(0, 2, 4), (4, 3, 6)], "AAAABBBBBB", "..A(AB)(AB)(AB)BBB.");
        t(&[(1, 2, 2), (7, 6, 1)], "aAAaabbBbb", ".aAA(ab)(ab)Bbb.");
        t(&[(1, 2, 2), (8, 7, 1)], "aAAaaabbBb", ".aAAa(ab)(ab)Bb.");
        t(&[(6, 2, 2)], "<<<<aaAAaa", "aaAAaa....");
        t(&[(2, 6, 3)], "aaAAAa>>>>", "....aaAAAa");
        t(&[(3, 1, 2), (7, 9, 2)], "<<aAAabBBb>>", "aAAa....bBBb");
        t(
            &[(0, 7, 2), (9, 9, 2), (18, 11, 2)],
            "AAaaaabbbBBbbbbcccCC",
            "......b(Ab)(Abc)(Bac)(Bac)(Cab)(Cab)bb.....",
        );
        t(
            &[(7, 0, 2), (9, 9, 2), (11, 18, 2)],
            "<<<<<<<AABBCC>>>>>>>",
            "AA.......BB.......CC",
        );
        t(
            &[(3, 10, 1), (10, 17, 1), (17, 3, 1)],
            "aaaAaaabbbBbbbcccCccc",
            "cccCcccaaaAaaabbbBbbb",
        );
        t(&[(2, 10, 2), (12, 3, 4)], "aaAAaa>><bbbBBBBbb", "bbbBBBBb(ab)aAAaa");
        t(
            &[(6, 3, 2), (10, 11, 1), (14, 16, 3)],
            "<<<aaaAAabBbbcCCCc>>>>>",
            "aaaAAa....bBbb.cCCCc",
        );
        t(
            &[(1, 0, 1), (5, 10, 1), (6, 3, 2), (11, 12, 2), (14, 6, 2), (17, 17, 1)],
            "<AaabBCCccdDDdEEeFf>",
            "AaaCCc(Ec)EebBdDDd..Ff",
        );
    }

    #[test]
    fn forward_project_all() {
        let f = |m: &OffsetMapper, o: &[u32]| {
            let mut v = o.to_vec();
            m.forward_project_all(&mut v);
            v
        };
        let m1 = OffsetMapper::new(eqs(&[(0, 10, 2), (2, 13, 1), (4, 16, 2)]), 100, 100);
        assert_eq!(f(&m1, &[0]), vec![10]);
        assert_eq!(f(&m1, &[2]), vec![13]);
        assert_eq!(f(&m1, &[3]), Vec::<u32>::new());
        assert_eq!(f(&m1, &[0, 2]), vec![10, 13]);
        assert_eq!(f(&m1, &[1, 2, 5]), vec![11, 13, 17]);
        assert_eq!(f(&m1, &[1, 3, 5]), vec![11, 17]);
        assert_eq!(f(&m1, &[0, 1, 2, 3, 4, 5, 6]), vec![10, 11, 13, 16, 17]);
        let m2 = OffsetMapper::new(eqs(&[(0, 10, 2), (13, 2, 1), (16, 4, 2)]), 100, 100);
        assert_eq!(f(&m2, &[13]), vec![2]);
        assert_eq!(f(&m2, &[0, 13]), vec![10, 2]);
        assert_eq!(f(&m2, &[1, 13, 17]), vec![11, 2, 5]);
        assert_eq!(f(&m2, &[1, 14, 17]), vec![11, 5]);
        assert_eq!(f(&m2, &[0, 1, 13, 14, 16, 17, 18]), vec![10, 11, 2, 4, 5]);
    }

    #[test]
    fn from_equivalences_prunes() {
        let m = OffsetMapper::from_equivalences(&eqs(&[(1, 12, 2), (0, 10, 2)]), 10, 20);
        assert_eq!(m.equivalences(), &eqs(&[(0, 10, 2), (2, 13, 1)])[..]);
        assert_eq!(m.size(), 2);
    }
}
