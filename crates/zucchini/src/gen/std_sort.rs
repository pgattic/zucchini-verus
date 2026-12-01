//! A port of libstdc++'s `std::sort` (introsort + final insertion sort).
//!
//! C++ Zucchini calls `std::sort` on `EquivalenceCandidate`s keyed by destination only
//! ("values should be distinct; no tiebreaker is needed"). When two candidates do tie (e.g. both
//! extended backwards to the same destination with equal similarity), the order of the unstable
//! sort decides which candidate survives `Prune`. The reference oracle is built against
//! libstdc++, so reproducing its exact algorithm makes the output byte-identical there. Where
//! keys are distinct the result is identical to any correct sort.

const THRESHOLD: usize = 16;

fn lg(n: usize) -> usize {
    (usize::BITS - 1 - n.leading_zeros()) as usize
}

/// `std::sort(v.begin(), v.end(), less)` as implemented by libstdc++.
pub fn std_sort_by<T: Clone>(v: &mut [T], less: impl Fn(&T, &T) -> bool) {
    if v.len() < 2 {
        return;
    }
    introsort_loop(v, 0, v.len(), lg(v.len()) * 2, &less);
    final_insertion_sort(v, &less);
}

fn introsort_loop<T: Clone>(v: &mut [T], first: usize, mut last: usize, mut depth: usize, less: &impl Fn(&T, &T) -> bool) {
    while last - first > THRESHOLD {
        if depth == 0 {
            heap_sort(&mut v[first..last], less);
            return;
        }
        depth -= 1;
        let cut = partition_pivot(v, first, last, less);
        introsort_loop(v, cut, last, depth, less);
        last = cut;
    }
}

fn partition_pivot<T: Clone>(v: &mut [T], first: usize, last: usize, less: &impl Fn(&T, &T) -> bool) -> usize {
    let mid = first + (last - first) / 2;
    move_median_to_first(v, first, first + 1, mid, last - 1, less);
    // Unguarded partition of [first + 1, last) around the pivot at `first`.
    let mut lo = first + 1;
    let mut hi = last;
    loop {
        while less(&v[lo], &v[first]) {
            lo += 1;
        }
        hi -= 1;
        while less(&v[first], &v[hi]) {
            hi -= 1;
        }
        if lo >= hi {
            return lo;
        }
        v.swap(lo, hi);
        lo += 1;
    }
}

fn move_median_to_first<T>(v: &mut [T], result: usize, a: usize, b: usize, c: usize, less: &impl Fn(&T, &T) -> bool) {
    if less(&v[a], &v[b]) {
        if less(&v[b], &v[c]) {
            v.swap(result, b);
        } else if less(&v[a], &v[c]) {
            v.swap(result, c);
        } else {
            v.swap(result, a);
        }
    } else if less(&v[a], &v[c]) {
        v.swap(result, a);
    } else if less(&v[b], &v[c]) {
        v.swap(result, c);
    } else {
        v.swap(result, b);
    }
}

fn final_insertion_sort<T: Clone>(v: &mut [T], less: &impl Fn(&T, &T) -> bool) {
    let n = v.len();
    if n > THRESHOLD {
        insertion_sort(v, 0, THRESHOLD, less);
        let mut i = THRESHOLD;
        while i < n {
            unguarded_linear_insert(v, i, less);
            i += 1;
        }
    } else {
        insertion_sort(v, 0, n, less);
    }
}

fn insertion_sort<T: Clone>(v: &mut [T], first: usize, last: usize, less: &impl Fn(&T, &T) -> bool) {
    if first == last {
        return;
    }
    let mut i = first + 1;
    while i < last {
        if less(&v[i], &v[first]) {
            let val = v[i].clone();
            let mut j = i;
            while j > first {
                v[j] = v[j - 1].clone();
                j -= 1;
            }
            v[first] = val;
        } else {
            unguarded_linear_insert(v, i, less);
        }
        i += 1;
    }
}

fn unguarded_linear_insert<T: Clone>(v: &mut [T], last: usize, less: &impl Fn(&T, &T) -> bool) {
    let val = v[last].clone();
    let mut last = last;
    while less(&val, &v[last - 1]) {
        v[last] = v[last - 1].clone();
        last -= 1;
    }
    v[last] = val;
}

// ---- heap sort fallback (`std::partial_sort(first, last, last)`) ----

fn heap_sort<T: Clone>(v: &mut [T], less: &impl Fn(&T, &T) -> bool) {
    let len = v.len();
    // make_heap
    if len >= 2 {
        let mut parent = (len - 2) / 2;
        loop {
            let value = v[parent].clone();
            adjust_heap(v, parent, len, value, less);
            if parent == 0 {
                break;
            }
            parent -= 1;
        }
    }
    // sort_heap
    let mut last = len;
    while last > 1 {
        last -= 1;
        let value = v[last].clone();
        v[last] = v[0].clone();
        adjust_heap(v, 0, last, value, less);
    }
}

fn adjust_heap<T: Clone>(v: &mut [T], hole: usize, len: usize, value: T, less: &impl Fn(&T, &T) -> bool) {
    let top = hole;
    let mut hole = hole;
    let mut second = hole;
    while second < len.saturating_sub(1) / 2 {
        second = 2 * (second + 1);
        if less(&v[second], &v[second - 1]) {
            second -= 1;
        }
        v[hole] = v[second].clone();
        hole = second;
    }
    if len & 1 == 0 && second == (len - 2) / 2 {
        second = 2 * (second + 1);
        v[hole] = v[second - 1].clone();
        hole = second - 1;
    }
    // push_heap
    while hole > top {
        let parent = (hole - 1) / 2;
        if !less(&v[parent], &value) {
            break;
        }
        v[hole] = v[parent].clone();
        hole = parent;
    }
    v[hole] = value;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_like_any_sort() {
        let mut x = 12345u64;
        for n in [0usize, 1, 2, 3, 15, 16, 17, 18, 31, 100, 1000, 5000] {
            for modulus in [3u64, 50, 1_000_000] {
                let mut v: Vec<(u64, usize)> = (0..n)
                    .map(|i| {
                        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                        ((x >> 33) % modulus, i)
                    })
                    .collect();
                let mut expect = v.clone();
                expect.sort_by_key(|p| p.0);
                std_sort_by(&mut v, |a, b| a.0 < b.0);
                let keys: Vec<u64> = v.iter().map(|p| p.0).collect();
                let ekeys: Vec<u64> = expect.iter().map(|p| p.0).collect();
                assert_eq!(keys, ekeys, "n={n} mod={modulus}");
                let mut ids: Vec<usize> = v.iter().map(|p| p.1).collect();
                ids.sort_unstable();
                assert_eq!(ids, (0..n).collect::<Vec<_>>());
            }
        }
    }

    #[test]
    fn heap_fallback_sorts() {
        let mut v: Vec<u32> = (0..200).map(|i| (i * 7919) % 211).collect();
        let mut e = v.clone();
        e.sort();
        heap_sort(&mut v, &|a: &u32, b: &u32| a < b);
        assert_eq!(v, e);
    }
}
