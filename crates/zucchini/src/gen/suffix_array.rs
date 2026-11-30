//! Port of `suffix_array.h`: SA-IS suffix sorting, a naive reference sort and
//! `SuffixLowerBound`.
//!
//! Strings are abstracted by the [`Text`] trait so that large images (and
//! encoded views over them) need not be copied into a `Vec<u32>`.

use crate::types::Offset;

/// A random-access string of unsigned characters.
pub trait Text {
    fn len(&self) -> usize;
    fn at(&self, i: usize) -> u32;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Text for [u8] {
    fn len(&self) -> usize {
        <[u8]>::len(self)
    }
    fn at(&self, i: usize) -> u32 {
        self[i] as u32
    }
}

impl Text for [u32] {
    fn len(&self) -> usize {
        <[u32]>::len(self)
    }
    fn at(&self, i: usize) -> u32 {
        self[i]
    }
}

/// Naive suffix sort (reference only). `suffix_array.len()` must be at least
/// `text.len()`; only the first `text.len()` entries are written.
pub fn naive_suffix_sort<T: Text + ?Sized>(text: &T, suffix_array: &mut [Offset]) {
    let n = text.len();
    for (i, slot) in suffix_array[..n].iter_mut().enumerate() {
        *slot = i as Offset;
    }
    suffix_array[..n].sort_by(|&a, &b| {
        let (mut i, mut j) = (a as usize, b as usize);
        while i < n && j < n {
            let (x, y) = (text.at(i), text.at(j));
            if x != y {
                return x.cmp(&y);
            }
            i += 1;
            j += 1;
        }
        // Shorter suffix (reached the end first) is smaller.
        (n - a as usize).cmp(&(n - b as usize))
    });
}

/// SL-type of a suffix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlType {
    SType,
    LType,
}

use SlType::{LType, SType};

/// Builds the SL partition of `text`; returns `(partition, lms_count)`.
pub(crate) fn build_sl_partition<T: Text + ?Sized>(
    text: &T,
    length: usize,
    key_bound: u32,
) -> (Vec<SlType>, usize) {
    let mut part = vec![LType; length];
    let mut lms_count = 0usize;
    let mut previous_type = LType;
    // Dummy impossible key (u32::MAX cannot be a key when key_bound is used
    // as sentinel, so track "no previous" explicitly).
    let mut previous_key = key_bound;
    let mut i = length;
    while i > 0 {
        i -= 1;
        let current_key = text.at(i);
        if current_key > previous_key || previous_key == key_bound {
            if previous_type == SType {
                lms_count += 1;
            }
            previous_type = LType;
        } else if current_key < previous_key {
            previous_type = SType;
        }
        part[i] = previous_type;
        previous_key = current_key;
    }
    (part, lms_count)
}

/// Indices of LMS suffixes in increasing order.
pub(crate) fn find_lms_suffixes(part: &[SlType], out: &mut [u32]) {
    let mut previous_type = SType;
    let mut j = 0;
    for (i, &t) in part.iter().enumerate() {
        if t == SType && previous_type == LType {
            out[j] = i as u32;
            j += 1;
        }
        previous_type = t;
    }
}

pub(crate) fn make_bucket_count<T: Text + ?Sized>(
    text: &T,
    length: usize,
    key_bound: u32,
) -> Vec<u32> {
    let mut buckets = vec![0u32; key_bound as usize];
    for i in 0..length {
        buckets[text.at(i) as usize] += 1;
    }
    buckets
}

/// Bucket bounds as a running sum of `buckets` (end of each bucket).
fn fill_bucket_ends(buckets: &[u32], bounds: &mut [u32]) {
    let mut sum = 0u32;
    for (b, o) in buckets.iter().zip(bounds.iter_mut()) {
        sum = sum.wrapping_add(*b);
        *o = sum;
    }
}

pub(crate) fn induced_sort<T: Text + ?Sized>(
    text: &T,
    length: usize,
    part: &[SlType],
    lms_indices: &[u32],
    buckets: &[u32],
    sa: &mut [u32],
) {
    let unset = length as u32;
    for s in sa[..length].iter_mut() {
        *s = unset;
    }
    debug_assert!(!buckets.is_empty());
    let mut bounds = vec![0u32; buckets.len()];

    // Step 1: LMS suffixes at the end of their buckets, keeping order.
    fill_bucket_ends(buckets, &mut bounds);
    for &lms in lms_indices.iter().rev() {
        let key = text.at(lms as usize) as usize;
        bounds[key] -= 1;
        sa[bounds[key] as usize] = lms;
    }

    // Step 2: induce L-type suffixes, scanning forward.
    bounds[0] = 0;
    let mut sum = 0u32;
    for k in 1..buckets.len() {
        sum += buckets[k - 1];
        bounds[k] = sum;
    }
    if part[length - 1] == LType {
        let key = text.at(length - 1) as usize;
        sa[bounds[key] as usize] = (length - 1) as u32;
        bounds[key] += 1;
    }
    for i in 0..length {
        let suffix_index = sa[i];
        if suffix_index != unset && suffix_index > 0 && part[(suffix_index - 1) as usize] == LType {
            let idx = suffix_index - 1;
            let key = text.at(idx as usize) as usize;
            sa[bounds[key] as usize] = idx;
            bounds[key] += 1;
        }
    }

    // Step 3: induce S-type suffixes, scanning backward.
    fill_bucket_ends(buckets, &mut bounds);
    let mut i = length;
    while i > 0 {
        i -= 1;
        let suffix_index = sa[i];
        if suffix_index != unset && suffix_index > 0 && part[(suffix_index - 1) as usize] == SType {
            let idx = suffix_index - 1;
            let key = text.at(idx as usize) as usize;
            bounds[key] -= 1;
            sa[bounds[key] as usize] = idx;
        }
    }
    if part[length - 1] == SType {
        let key = text.at(length - 1) as usize;
        bounds[key] -= 1;
        sa[bounds[key] as usize] = (length - 1) as u32;
    }
}

/// Labels LMS substrings; returns the number of unique labels.
fn label_lms_substrings<T: Text + ?Sized>(
    text: &T,
    length: usize,
    part: &[SlType],
    sa: &[u32],
    lms_indices: &mut [u32],
    lms_str: &mut [u32],
) -> u32 {
    let mut label = 0u32;
    let mut previous_lms = 0usize;
    let mut out = 0usize;
    for &s in &sa[..length] {
        let s = s as usize;
        if s > 0 && part[s] == SType && part[s - 1] == LType {
            let current_lms = s;
            if previous_lms != 0 {
                let mut current_lms_type = SType;
                let mut previous_lms_type = SType;
                let mut k = 0usize;
                loop {
                    let mut current_lms_end = false;
                    let mut previous_lms_end = false;
                    if current_lms + k >= length
                        || (current_lms_type == LType && part[current_lms + k] == SType)
                    {
                        current_lms_end = true;
                    }
                    if previous_lms + k >= length
                        || (previous_lms_type == LType && part[previous_lms + k] == SType)
                    {
                        previous_lms_end = true;
                    }
                    if current_lms_end && previous_lms_end {
                        break;
                    } else if current_lms_end != previous_lms_end
                        || text.at(current_lms + k) != text.at(previous_lms + k)
                    {
                        label += 1;
                        break;
                    }
                    current_lms_type = part[current_lms + k];
                    previous_lms_type = part[previous_lms + k];
                    k += 1;
                }
            }
            lms_indices[out] = s as u32;
            lms_str[out] = label;
            out += 1;
            previous_lms = current_lms;
        }
    }
    label + 1
}

fn suffix_sort_impl<T: Text + ?Sized>(text: &T, length: usize, key_bound: u32, sa: &mut [u32]) {
    if length == 1 {
        sa[0] = 0;
    }
    if length < 2 {
        return;
    }
    let (part, lms_count) = build_sl_partition(text, length, key_bound);
    let mut lms_indices = vec![0u32; lms_count];
    find_lms_suffixes(&part, &mut lms_indices);
    let buckets = make_bucket_count(text, length, key_bound);

    if lms_indices.len() > 1 {
        induced_sort(text, length, &part, &lms_indices, &buckets, sa);
        let mut lms_str = vec![0u32; lms_indices.len()];
        let label_count =
            label_lms_substrings(text, length, &part, sa, &mut lms_indices, &mut lms_str);

        if (label_count as usize) < lms_str.len() {
            for i in 0..lms_indices.len() {
                sa[lms_indices[i] as usize] = lms_str[i];
            }
            let mut previous_type = SType;
            let mut j = 0;
            for i in 0..part.len() {
                if part[i] == SType && previous_type == LType {
                    lms_str[j] = sa[i];
                    lms_indices[j] = i as u32;
                    j += 1;
                }
                previous_type = part[i];
            }

            let m = lms_str.len();
            suffix_sort_impl(lms_str.as_slice(), m, label_count, &mut sa[..m]);

            for i in 0..lms_indices.len() {
                sa[i] = lms_indices[sa[i] as usize];
            }
            let m = lms_indices.len();
            lms_indices.copy_from_slice(&sa[..m]);
        }
    }
    induced_sort(text, length, &part, &lms_indices, &buckets, sa);
}

/// SA-IS suffix sort. Characters of `text` must be in `[0, key_bound)`.
/// `suffix_array.len()` must be at least `text.len()` (only that prefix is
/// written). Text length must fit in `u32`.
pub fn induced_suffix_sort<T: Text + ?Sized>(
    text: &T,
    key_bound: u32,
    suffix_array: &mut [Offset],
) {
    let n = text.len();
    assert!(n <= u32::MAX as usize && suffix_array.len() >= n);
    suffix_sort_impl(text, n, key_bound, suffix_array);
}

/// Builds a suffix array with SA-IS.
pub fn make_suffix_array<T: Text + ?Sized>(text: &T, key_bound: u32) -> Vec<Offset> {
    let mut sa = vec![0; text.len()];
    induced_suffix_sort(text, key_bound, &mut sa);
    sa
}

/// Lexicographic lower bound of `key` among the suffixes of `text` listed in
/// `suffix_array` (which must have `text.len()` entries). Returns an index in
/// `[0, suffix_array.len()]` *near* the longest prefix match.
pub fn suffix_lower_bound<T: Text + ?Sized, K: Text + ?Sized>(
    suffix_array: &[Offset],
    text: &T,
    key: &K,
) -> usize {
    let n = suffix_array.len();
    let m = key.len();
    if n == 0 {
        return 0;
    }
    // Compares suffix at |suffix_offset| with key, skipping |lcp| characters.
    let compare_suffix = |suffix_offset: Offset, mut lcp: usize| -> (i32, usize) {
        let off = suffix_offset as usize;
        let suffix_len = n - off;
        let lcp_lim = m.min(suffix_len);
        while lcp < lcp_lim {
            let (a, b) = (text.at(off + lcp), key.at(lcp));
            if a != b {
                return (if a < b { -1 } else { 1 }, lcp);
            }
            lcp += 1;
        }
        if lcp == m {
            return (if m < suffix_len { 1 } else { 0 }, lcp);
        }
        (-1, lcp)
    };

    let cmp_first = compare_suffix(suffix_array[0], 0);
    if cmp_first.0 >= 0 {
        return 0;
    }
    let cmp_last = compare_suffix(suffix_array[n - 1], 0);
    if cmp_last.0 < 0 {
        return n;
    }
    let mut lo = 0usize;
    let mut hi = n - 1;
    let mut lcp_lo = cmp_first.1;
    let mut lcp_hi = cmp_last.1;
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        let cmp_mid = compare_suffix(suffix_array[mid], lcp_lo.min(lcp_hi));
        if cmp_mid.0 < 0 {
            lo = mid;
            lcp_lo = cmp_mid.1;
        } else {
            hi = mid;
            lcp_hi = cmp_mid.1;
        }
    }
    hi
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) struct Rng(pub u64);
    impl Rng {
        pub fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    const NUM_CHAR: u32 = 256;

    fn sl(s: &str) -> (Vec<SlType>, usize) {
        build_sl_partition(s.as_bytes(), s.len(), NUM_CHAR)
    }

    fn check_sl(expected: &str, lms: &[u32], s: &str) {
        // expected: string of 'S'/'L'
        let want: Vec<SlType> =
            expected.chars().map(|c| if c == 'S' { SType } else { LType }).collect();
        let (part, count) = sl(s);
        assert_eq!(part, want, "{s}");
        assert_eq!(count, lms.len(), "{s}");
        let mut out = vec![0u32; lms.len()];
        find_lms_suffixes(&want, &mut out);
        assert_eq!(out, lms, "{s}");
    }

    #[test]
    fn build_sl_partition_cases() {
        check_sl("", &[], "");
        check_sl("L", &[], "a");
        check_sl("LL", &[], "ba");
        check_sl("SL", &[], "ab");
        check_sl("SSL", &[], "aab");
        check_sl("LLL", &[], "bba");
        check_sl("LSL", &[1], "bab");
        check_sl("LSSL", &[1], "baab");
        check_sl("LLSSSSLL", &[2], "zucchini");
    }

    #[test]
    fn bucket_count() {
        assert_eq!(make_bucket_count(&[][..] as &[u8], 0, 4), vec![0, 0, 0, 0]);
        assert_eq!(make_bucket_count(&[0u8][..], 1, 4), vec![1, 0, 0, 0]);
        assert_eq!(make_bucket_count(&[1u8, 1, 3][..], 3, 4), vec![0, 2, 0, 1]);
    }

    fn induced_sort_substring(s: &str) -> Vec<u32> {
        let b = s.as_bytes();
        let n = b.len();
        if n == 0 {
            return vec![];
        }
        let (part, lms_count) = build_sl_partition(b, n, NUM_CHAR);
        let mut lms = vec![0u32; lms_count];
        find_lms_suffixes(&part, &mut lms);
        let buckets = make_bucket_count(b, n, NUM_CHAR);
        let mut sa = vec![0u32; n];
        induced_sort(b, n, &part, &lms, &buckets, &mut sa);
        sa
    }

    #[test]
    fn induced_sort_substring_cases() {
        assert_eq!(induced_sort_substring("a"), vec![0]);
        assert_eq!(induced_sort_substring("ab"), vec![0, 1]);
        assert_eq!(induced_sort_substring("ba"), vec![1, 0]);
        assert_eq!(induced_sort_substring("aba"), vec![2, 0, 1]);
        assert_eq!(induced_sort_substring("bab"), vec![1, 2, 0]);
        assert_eq!(induced_sort_substring("aab"), vec![0, 1, 2]);
        assert_eq!(induced_sort_substring("baab"), vec![1, 2, 3, 0]);
    }

    const TEST_STRS: &[&[u8]] = &[
        b"",
        b"a",
        b"aa",
        b"za",
        b"CACAO",
        b"aaaaa",
        b"banana",
        b"tobeornottobe",
        b"The quick brown fox jumps over the lazy dog.",
        b"elephantelephantelephantelephantelephant",
        b"walawalawashington",
        b"-------------------------",
        b"011010011001011010010110011010010",
        b"3141592653589793238462643383279502884197169399375105",
        b"\xFF\xFE\xFF\xFE\xFD\x80\x30\x31\x32\x80\x30\xFF\x01\xAB\xCD",
        b"abccbaabccbaabccbaabccbaabccbaabccbaabccbaabccba",
        b"0123456789876543210",
        b"9876543210123456789",
        b"aababcabcdabcdeabcdefabcdefg",
        b"asdhklgalksdjghalksdjghalksdjgh",
    ];

    fn check_sorted(s: &[u8], sa: &[u32]) {
        assert_eq!(sa.len(), s.len());
        let mut sorted = sa.to_vec();
        sorted.sort();
        for (i, v) in sorted.iter().enumerate() {
            assert_eq!(*v as usize, i);
        }
        for i in 1..s.len() {
            assert!(s[sa[i - 1] as usize..] < s[sa[i] as usize..]);
        }
    }

    #[test]
    fn sort_known_strings() {
        for s in TEST_STRS {
            let mut naive = vec![0u32; s.len()];
            naive_suffix_sort(*s, &mut naive);
            check_sorted(s, &naive);
            let sa = make_suffix_array(*s, NUM_CHAR);
            check_sorted(s, &sa);
            assert_eq!(sa, naive);
        }
    }

    #[test]
    fn all_char() {
        let all: Vec<u8> = (0..=255u8).collect();
        let sa = make_suffix_array(all.as_slice(), NUM_CHAR);
        for (i, v) in sa.iter().enumerate() {
            assert_eq!(*v as usize, i);
        }
        let rev: Vec<u8> = all.iter().rev().cloned().collect();
        let sa = make_suffix_array(rev.as_slice(), NUM_CHAR);
        for (i, v) in sa.iter().enumerate() {
            assert_eq!(*v as usize, 255 - i);
        }
    }

    #[test]
    fn random_vs_naive() {
        let mut rng = Rng(0x1234_5678_9abc_def1);
        for &alpha in &[1u32, 2, 3, 4, 256] {
            for len in 0..=300usize {
                for _ in 0..3 {
                    let s: Vec<u8> = (0..len).map(|_| (rng.next() % alpha as u64) as u8).collect();
                    let mut naive = vec![0u32; len];
                    naive_suffix_sort(s.as_slice(), &mut naive);
                    let sa = make_suffix_array(s.as_slice(), alpha.max(1));
                    assert_eq!(sa, naive, "alpha {alpha} s {s:?}");
                }
            }
        }
    }

    #[test]
    fn random_u32_text() {
        let mut rng = Rng(77);
        for len in 0..200usize {
            let s: Vec<u32> = (0..len).map(|_| (rng.next() % 5) as u32).collect();
            let mut naive = vec![0u32; len];
            naive_suffix_sort(s.as_slice(), &mut naive);
            assert_eq!(make_suffix_array(s.as_slice(), 5), naive);
        }
    }

    fn lex_less(a: &[u8], b: &[u8]) -> bool {
        a < b
    }

    fn test_lower_bound(base: &[u8], search: &[u8]) {
        let mut sa = vec![0u32; base.len()];
        naive_suffix_sort(base, &mut sa);
        let pos = suffix_lower_bound(&sa, base, search);
        if pos != 0 {
            assert!(lex_less(&base[sa[pos - 1] as usize..], search));
        }
        if pos != sa.len() {
            assert!(!lex_less(&base[sa[pos] as usize..], search));
        }
    }

    #[test]
    fn lower_bound() {
        test_lower_bound(b"", b"");
        test_lower_bound(b"", b"a");
        test_lower_bound(b"b", b"");
        test_lower_bound(b"b", b"a");
        test_lower_bound(b"b", b"c");
        test_lower_bound(b"b", b"bc");
        test_lower_bound(b"aa", b"a");
        test_lower_bound(b"aa", b"aa");
        let sentence = b"the quick brown fox jumps over the lazy dog.";
        test_lower_bound(sentence, sentence);
        for q in [
            &b""[..], b".", b"the lazy dog.", b"quick", b"the quick", b"fox jumps with the hosps",
            b"xyz", b"the", b" ", b"the apple", b"the opera", b"the zebra",
            b"over quick brown fox", b",", b"1234", b"THE QUICK BROWN FOX", b"(the",
        ] {
            test_lower_bound(sentence, q);
        }
    }

    #[test]
    fn lower_bound_exact() {
        for s in TEST_STRS {
            let sa = make_suffix_array(*s, NUM_CHAR);
            for lo in 0..s.len() {
                for hi in lo + 1..=s.len() {
                    let q = &s[lo..hi];
                    let pos = suffix_lower_bound(&sa, *s, q);
                    assert!(s[sa[pos] as usize..].starts_with(q));
                }
            }
        }
    }

    #[test]
    fn lower_bound_random() {
        let mut rng = Rng(99);
        for _ in 0..300 {
            let len = (rng.next() % 60) as usize;
            let s: Vec<u8> = (0..len).map(|_| (rng.next() % 3) as u8).collect();
            let qlen = (rng.next() % 8) as usize;
            let q: Vec<u8> = (0..qlen).map(|_| (rng.next() % 3) as u8).collect();
            test_lower_bound(&s, &q);
        }
    }
}
