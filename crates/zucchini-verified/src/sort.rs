//! Verified O(n log n) sorts (top-down merge sort, recursion depth `log2 n`).
//!
//! Two element types are supported through the [`SortKey`] trait:
//! - `u32`, ascending;
//! - `Equivalence`, under the C++ comparator of
//!   `OffsetMapper::PruneEquivalencesAndSortBySource`:
//!   `std::tuple(src_offset, -length, dst_offset) <` where `-length` is the
//!   *unsigned* negation (so `length == 0` sorts first).
//!
//! Spec: `sorted_spec(s)` is `Seq::sort_by` of vstd, which is a function of the
//! input. The exec sorts ensure `r@ == sorted_spec(old@)`; this follows from
//! "sorted + same multiset" and `lemma_sorted_unique` (a sorted permutation of a
//! total order is unique).

#![allow(clippy::ptr_arg, clippy::new_without_default)]

use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::multiset::Multiset;

#[cfg(verus_keep_ghost)]
use vstd::relations::{sorted_by, total_ordering};

use crate::patch_spec::Equivalence;

verus! {

/// A total order on `Self` with exec comparison.
pub trait SortKey: Copy + Sized {
    spec fn le(a: Self, b: Self) -> bool;

    proof fn lemma_total_order()
        ensures
            forall|a: Self| #[trigger] Self::le(a, a),
            forall|a: Self, b: Self| Self::le(a, b) && Self::le(b, a) ==> a == b,
            forall|a: Self, b: Self, c: Self|
                #[trigger] Self::le(a, b) && #[trigger] Self::le(b, c) ==> Self::le(a, c),
            forall|a: Self, b: Self| #[trigger] Self::le(a, b) || Self::le(b, a),
    ;

    fn le_exec(a: &Self, b: &Self) -> (r: bool)
        ensures
            r == Self::le(*a, *b),
    ;
}

/// `s` is sorted on the index range `[lo, hi)`.
pub open spec fn sorted_range<T: SortKey>(s: Seq<T>, lo: int, hi: int) -> bool {
    forall|i: int, j: int| lo <= i <= j < hi ==> #[trigger] T::le(s[i], s[j])
}

pub open spec fn sorted<T: SortKey>(s: Seq<T>) -> bool {
    sorted_range(s, 0, s.len() as int)
}

/// Multiset of the elements in `[lo, hi)`.
pub open spec fn mr<T>(s: Seq<T>, lo: int, hi: int) -> Multiset<T> {
    s.subrange(lo, hi).to_multiset()
}

/// The unique sorted permutation of `s`.
pub open spec fn sorted_spec<T: SortKey>(s: Seq<T>) -> Seq<T> {
    s.sort_by(|a: T, b: T| T::le(a, b))
}

proof fn lemma_leq_total<T: SortKey>()
    ensures
        total_ordering(|a: T, b: T| T::le(a, b)),
{
    T::lemma_total_order();
    let r = |a: T, b: T| T::le(a, b);
    assert(vstd::relations::reflexive(r));
    assert(vstd::relations::antisymmetric(r));
    assert(vstd::relations::transitive(r));
    assert(vstd::relations::strongly_connected(r));
}

proof fn lemma_sorted_by_iff<T: SortKey>(s: Seq<T>)
    ensures
        sorted_by(s, |a: T, b: T| T::le(a, b)) <==> sorted(s),
{
    T::lemma_total_order();
    let r = |a: T, b: T| T::le(a, b);
    if sorted_by(s, r) {
        assert forall|i: int, j: int| 0 <= i <= j < s.len() implies #[trigger] T::le(s[i], s[j]) by {
            if i < j {
                assert(r(s[i], s[j]));
            }
        }
    }
    if sorted(s) {
        assert forall|i: int, j: int| 0 <= i < j < s.len() implies #[trigger] r(s[i], s[j]) by {
            assert(T::le(s[i], s[j]));
        }
    }
}

/// `sorted_spec` is a sorted permutation.
pub proof fn lemma_sorted_spec<T: SortKey>(s: Seq<T>)
    ensures
        sorted(sorted_spec(s)),
        sorted_spec(s).to_multiset() == s.to_multiset(),
{
    lemma_leq_total::<T>();
    s.lemma_sort_by_ensures(|a: T, b: T| T::le(a, b));
    lemma_sorted_by_iff::<T>(sorted_spec(s));
    assert(sorted_spec(s).to_multiset() =~= s.to_multiset());
}

/// A sorted permutation is unique.
pub proof fn lemma_sorted_unique<T: SortKey>(s: Seq<T>, t: Seq<T>)
    requires
        sorted(s),
        sorted(t),
        s.to_multiset() == t.to_multiset(),
    ensures
        s == t,
    decreases s.len(),
{
    T::lemma_total_order();
    broadcast use vstd::seq_lib::group_to_multiset_ensures;

    s.to_multiset_ensures();
    t.to_multiset_ensures();
    assert(s.to_multiset().len() == t.to_multiset().len());
    assert(s.len() == t.len());
    if s.len() > 0 {
        let n = s.len() as int;
        let m = s[n - 1];
        let m2 = t[n - 1];
        // m occurs in t, so m <= last of t; symmetric.
        assert(s.contains(m));
        assert(t.to_multiset().count(m) > 0);
        assert(t.contains(m));
        let ix = choose|ix: int| 0 <= ix < t.len() && t[ix] == m;
        assert(T::le(t[ix], t[n - 1]));
        assert(t.contains(m2));
        assert(s.to_multiset().count(m2) > 0);
        assert(s.contains(m2));
        let iy = choose|iy: int| 0 <= iy < s.len() && s[iy] == m2;
        assert(T::le(s[iy], s[n - 1]));
        assert(m == m2);
        let s1 = s.drop_last();
        let t1 = t.drop_last();
        assert(s =~= s1.push(m));
        assert(t =~= t1.push(m));
        assert(s1.to_multiset() =~= t1.to_multiset()) by {
            assert(s.to_multiset() =~= s1.to_multiset().insert(m));
            assert(t.to_multiset() =~= t1.to_multiset().insert(m));
            let ms = s1.to_multiset();
            let mt = t1.to_multiset();
            assert(ms.insert(m) =~= mt.insert(m));
            assert forall|x: T| #[trigger] ms.count(x) == mt.count(x) by {
                vstd::multiset::lemma_insert_increases_count_by_1(ms, m);
                vstd::multiset::lemma_insert_increases_count_by_1(mt, m);
                vstd::multiset::lemma_insert_other_elements_unchanged(ms, m, x);
                vstd::multiset::lemma_insert_other_elements_unchanged(mt, m, x);
                assert(ms.insert(m).count(x) == mt.insert(m).count(x));
            }
        }
        assert(sorted(s1));
        assert(sorted(t1));
        lemma_sorted_unique(s1, t1);
        assert(s =~= t);
    } else {
        assert(s =~= t);
    }
}

/// Any sorted permutation of `s` is `sorted_spec(s)`.
pub proof fn lemma_sorted_eq_spec<T: SortKey>(s: Seq<T>, t: Seq<T>)
    requires
        sorted(t),
        t.to_multiset() == s.to_multiset(),
    ensures
        t == sorted_spec(s),
{
    lemma_sorted_spec(s);
    lemma_sorted_unique(t, sorted_spec(s));
}

// ---------------------------------------------------------------------------
// Multiset helpers
// ---------------------------------------------------------------------------

proof fn lemma_mr_empty<T>(s: Seq<T>, a: int)
    requires
        0 <= a <= s.len(),
    ensures
        mr(s, a, a) == Multiset::<T>::empty(),
{
    broadcast use vstd::seq_lib::group_to_multiset_ensures;

    assert(s.subrange(a, a) =~= Seq::<T>::empty());
    assert(mr(s, a, a) =~= Multiset::<T>::empty()) by {
        assert forall|x: T| #[trigger] mr(s, a, a).count(x) == 0 by {
            assert(!s.subrange(a, a).contains(x));
        }
    }
}

proof fn lemma_mr_split<T>(s: Seq<T>, lo: int, mid: int, hi: int)
    requires
        0 <= lo <= mid <= hi <= s.len(),
    ensures
        mr(s, lo, hi) == mr(s, lo, mid).add(mr(s, mid, hi)),
{
    vstd::seq_lib::lemma_multiset_commutative(s.subrange(lo, mid), s.subrange(mid, hi));
    assert(s.subrange(lo, hi) =~= s.subrange(lo, mid) + s.subrange(mid, hi));
}

proof fn lemma_mr_push<T>(s: Seq<T>, lo: int, hi: int)
    requires
        0 <= lo <= hi < s.len(),
    ensures
        mr(s, lo, hi + 1) == mr(s, lo, hi).insert(s[hi]),
{
    broadcast use vstd::seq_lib::group_to_multiset_ensures;

    assert(s.subrange(lo, hi + 1) =~= s.subrange(lo, hi).push(s[hi]));
    assert(mr(s, lo, hi + 1) =~= mr(s, lo, hi).insert(s[hi]));
}

/// Equal elements on `[lo, hi)` give equal multisets.
proof fn lemma_mr_same<T>(a: Seq<T>, b: Seq<T>, lo: int, hi: int)
    requires
        0 <= lo <= hi <= a.len(),
        hi <= b.len(),
        forall|k: int| lo <= k < hi ==> a[k] == b[k],
    ensures
        mr(a, lo, hi) == mr(b, lo, hi),
{
    assert(a.subrange(lo, hi) =~= b.subrange(lo, hi));
}

// ---------------------------------------------------------------------------
// Merge
// ---------------------------------------------------------------------------

/// Merges the sorted runs `v[lo..mid)` and `v[mid..hi)` through `tmp`.
fn merge<T: SortKey>(v: &mut Vec<T>, tmp: &mut Vec<T>, lo: usize, mid: usize, hi: usize)
    requires
        lo <= mid <= hi <= old(v).len(),
        old(tmp).len() == old(v).len(),
        sorted_range(old(v)@, lo as int, mid as int),
        sorted_range(old(v)@, mid as int, hi as int),
    ensures
        final(v).len() == old(v).len(),
        final(tmp).len() == old(tmp).len(),
        forall|k: int| 0 <= k < final(v).len() && !(lo <= k < hi) ==> final(v)@[k] == old(v)@[k],
        sorted_range(final(v)@, lo as int, hi as int),
        mr(final(v)@, lo as int, hi as int) == mr(old(v)@, lo as int, hi as int),
{
    proof {
        T::lemma_total_order();
    }
    let ghost vs = v@;
    proof {
        lemma_mr_empty(tmp@, lo as int);
        lemma_mr_empty(vs, lo as int);
        lemma_mr_empty(vs, mid as int);
        let e = Multiset::<T>::empty();
        assert(e.add(e) =~= e);
    }
    let mut i = lo;
    let mut j = mid;
    let mut k = lo;
    while k < hi
        invariant
            lo <= i <= mid,
            mid <= j <= hi,
            k == i + j - mid,
            k <= hi,
            hi <= vs.len(),
            v@ == vs,
            tmp.len() == vs.len(),
            sorted_range(vs, lo as int, mid as int),
            sorted_range(vs, mid as int, hi as int),
            sorted_range(tmp@, lo as int, k as int),
            mr(tmp@, lo as int, k as int) == mr(vs, lo as int, i as int).add(
                mr(vs, mid as int, j as int),
            ),
            forall|a: int, b: int| lo <= a < k && i <= b < mid ==> T::le(tmp@[a], vs[b]),
            forall|a: int, b: int| lo <= a < k && j <= b < hi ==> T::le(tmp@[a], vs[b]),
        decreases hi - k,
    {
        proof {
            T::lemma_total_order();
        }
        let ghost tmp0 = tmp@;
        let take_left: bool = if i < mid {
            if j < hi {
                T::le_exec(&v[i], &v[j])
            } else {
                true
            }
        } else {
            false
        };
        if take_left {
            let x = v[i];
            tmp.set(k, x);
            proof {
                assert(i < mid);
                assert(j < hi ==> T::le(vs[i as int], vs[j as int]));
            }
            proof {
                lemma_mr_push(tmp@, lo as int, k as int);
                lemma_mr_push(vs, lo as int, i as int);
                assert(mr(tmp@, lo as int, k as int) == mr(tmp0, lo as int, k as int)) by {
                    lemma_mr_same(tmp@, tmp0, lo as int, k as int);
                }
                assert(mr(tmp@, lo as int, k as int + 1) == mr(vs, lo as int, i as int + 1).add(
                    mr(vs, mid as int, j as int),
                ));
                assert(forall|a: int, b: int| lo <= a < k + 1 && i + 1 <= b < mid ==> T::le(
                    tmp@[a],
                    vs[b],
                ));
                assert forall|a: int, b: int| lo <= a < k + 1 && j <= b < hi implies T::le(
                    tmp@[a],
                    vs[b],
                ) by {
                    if a == k as int {
                        assert(T::le(vs[i as int], vs[j as int]));
                        if b > j {
                            assert(T::le(vs[j as int], vs[b]));
                        }
                    } else {
                        assert(tmp@[a] == tmp0[a]);
                        assert(T::le(tmp0[a], vs[b]));
                    }
                }
                assert forall|a: int, b: int| lo <= a <= b < k + 1 implies T::le(tmp@[a], tmp@[b]) by {
                    if b == k as int && a < b {
                        assert(T::le(tmp0[a], vs[i as int]));
                    }
                }
            }
            i += 1;
        } else {
            proof {
                assert(i < mid ==> !T::le(vs[i as int], vs[j as int]));
                if i < mid {
                    assert(T::le(vs[i as int], vs[j as int]) || T::le(vs[j as int], vs[i as int]));
                }
                assert(i < mid ==> T::le(vs[j as int], vs[i as int]));
            }
            let x = v[j];
            tmp.set(k, x);
            proof {
                lemma_mr_push(tmp@, lo as int, k as int);
                lemma_mr_push(vs, mid as int, j as int);
                assert(mr(tmp@, lo as int, k as int) == mr(tmp0, lo as int, k as int)) by {
                    lemma_mr_same(tmp@, tmp0, lo as int, k as int);
                }
                assert(mr(tmp@, lo as int, k as int + 1) == mr(vs, lo as int, i as int).add(
                    mr(vs, mid as int, j as int + 1),
                ));
                assert forall|a: int, b: int| lo <= a < k + 1 && i <= b < mid implies T::le(
                    tmp@[a],
                    vs[b],
                ) by {
                    if a == k as int {
                        assert(T::le(vs[j as int], vs[i as int]));
                        if b > i {
                            assert(T::le(vs[i as int], vs[b]));
                        }
                    }
                }
                assert(forall|a: int, b: int| lo <= a < k + 1 && j + 1 <= b < hi ==> T::le(
                    tmp@[a],
                    vs[b],
                ));
                assert forall|a: int, b: int| lo <= a <= b < k + 1 implies T::le(tmp@[a], tmp@[b]) by {
                    if b == k as int && a < b {
                        assert(T::le(tmp0[a], vs[j as int]));
                    }
                }
            }
            j += 1;
        }
        k += 1;
    }
    proof {
        lemma_mr_split(vs, lo as int, mid as int, hi as int);
    }
    // Copy back.
    let mut p = lo;
    while p < hi
        invariant
            lo <= p <= hi,
            hi <= vs.len(),
            v.len() == vs.len(),
            tmp.len() == vs.len(),
            forall|q: int| 0 <= q < vs.len() && !(lo <= q < p) ==> v@[q] == vs[q],
            forall|q: int| lo <= q < p ==> v@[q] == tmp@[q],
        decreases hi - p,
    {
        let x = tmp[p];
        v.set(p, x);
        p += 1;
    }
    proof {
        assert forall|q: int| 0 <= q < v.len() && !(lo <= q < hi) implies v@[q] == vs[q] by {}
        lemma_mr_same(v@, tmp@, lo as int, hi as int);
        assert forall|a: int, b: int| lo <= a <= b < hi implies T::le(v@[a], v@[b]) by {
            assert(T::le(tmp@[a], tmp@[b]));
        }
    }
}

// ---------------------------------------------------------------------------
// Merge sort
// ---------------------------------------------------------------------------

fn sort_range<T: SortKey>(v: &mut Vec<T>, tmp: &mut Vec<T>, lo: usize, hi: usize)
    requires
        lo <= hi <= old(v).len(),
        old(tmp).len() == old(v).len(),
    ensures
        final(v).len() == old(v).len(),
        final(tmp).len() == old(tmp).len(),
        forall|k: int| 0 <= k < final(v).len() && !(lo <= k < hi) ==> final(v)@[k] == old(v)@[k],
        sorted_range(final(v)@, lo as int, hi as int),
        mr(final(v)@, lo as int, hi as int) == mr(old(v)@, lo as int, hi as int),
    decreases hi - lo,
{
    if hi - lo <= 1 {
        proof {
            T::lemma_total_order();
        }
        return;
    }
    let mid = lo + (hi - lo) / 2;
    let ghost v0 = v@;
    sort_range(v, tmp, lo, mid);
    let ghost v1 = v@;
    sort_range(v, tmp, mid, hi);
    let ghost v2 = v@;
    proof {
        // First sort result is untouched by the second.
        assert(sorted_range(v2, lo as int, mid as int));
        lemma_mr_same(v2, v1, lo as int, mid as int);
        lemma_mr_same(v1, v0, mid as int, hi as int);
    }
    merge(v, tmp, lo, mid, hi);
    proof {
        lemma_mr_split(v0, lo as int, mid as int, hi as int);
        lemma_mr_split(v2, lo as int, mid as int, hi as int);
    }
}

/// Sorts `v` in place; the result is the unique sorted permutation.
pub fn sort<T: SortKey>(v: &mut Vec<T>)
    ensures
        final(v)@ == sorted_spec(old(v)@),
{
    let n = v.len();
    let mut tmp: Vec<T> = Vec::with_capacity(n);
    let mut i = 0;
    while i < n
        invariant
            i <= n,
            n == v.len(),
            tmp.len() == i,
        decreases n - i,
    {
        tmp.push(v[i]);
        i += 1;
    }
    sort_range(v, &mut tmp, 0, n);
    proof {
        let t = v@;
        assert(t.subrange(0, n as int) =~= t);
        assert(old(v)@.subrange(0, n as int) =~= old(v)@);
        lemma_sorted_eq_spec(old(v)@, t);
    }
}

impl SortKey for u32 {
    open spec fn le(a: u32, b: u32) -> bool {
        a <= b
    }

    proof fn lemma_total_order() {
    }

    fn le_exec(a: &u32, b: &u32) -> (r: bool) {
        *a <= *b
    }
}

/// `std::sort` on `Vec<u32>`.
pub open spec fn sorted_u32_spec(s: Seq<u32>) -> Seq<u32> {
    sorted_spec::<u32>(s)
}

pub fn sort_u32(v: &mut Vec<u32>)
    ensures
        final(v)@ == sorted_u32_spec(old(v)@),
{
    sort::<u32>(v)
}

// ---------------------------------------------------------------------------
// Equivalence order (`PruneEquivalencesAndSortBySource` comparator)
// ---------------------------------------------------------------------------

/// `-x` on `uint32_t` (unsigned wraparound): `-0 == 0`, else `2^32 - x`.
pub open spec fn neg32(x: u32) -> u32 {
    if x == 0 {
        0u32
    } else {
        (0x1_0000_0000int - x as int) as u32
    }
}

/// `std::tuple(a.src_offset, -a.length, a.dst_offset) <
///  std::tuple(b.src_offset, -b.length, b.dst_offset)`.
pub open spec fn eq_lt(a: Equivalence, b: Equivalence) -> bool {
    if a.src_offset != b.src_offset {
        a.src_offset < b.src_offset
    } else if neg32(a.length) != neg32(b.length) {
        neg32(a.length) < neg32(b.length)
    } else {
        a.dst_offset < b.dst_offset
    }
}

impl SortKey for Equivalence {
    /// `!(b < a)`, the order induced by the strict weak ordering.
    open spec fn le(a: Equivalence, b: Equivalence) -> bool {
        !eq_lt(b, a)
    }

    proof fn lemma_total_order() {
        assert forall|a: Equivalence, b: Equivalence|
            #[trigger] Self::le(a, b) && Self::le(b, a) implies a == b by {
            assert(a.length == b.length);
        }
    }

    fn le_exec(a: &Equivalence, b: &Equivalence) -> (r: bool) {
        !eq_lt_exec(b, a)
    }
}

pub fn neg32_exec(x: u32) -> (r: u32)
    ensures
        r == neg32(x),
{
    0u32.wrapping_sub(x)
}

pub fn eq_lt_exec(a: &Equivalence, b: &Equivalence) -> (r: bool)
    ensures
        r == eq_lt(*a, *b),
{
    if a.src_offset != b.src_offset {
        a.src_offset < b.src_offset
    } else {
        let na = neg32_exec(a.length);
        let nb = neg32_exec(b.length);
        if na != nb {
            na < nb
        } else {
            a.dst_offset < b.dst_offset
        }
    }
}

/// `std::sort` of equivalences with the comparator above.
pub open spec fn sorted_eq_spec(s: Seq<Equivalence>) -> Seq<Equivalence> {
    sorted_spec::<Equivalence>(s)
}

pub fn sort_eqs(v: &mut Vec<Equivalence>)
    ensures
        final(v)@ == sorted_eq_spec(old(v)@),
{
    sort::<Equivalence>(v)
}

// ---------------------------------------------------------------------------
// std::unique and SortAndUniquify
// ---------------------------------------------------------------------------

/// `std::unique` followed by `erase` on a (sorted) sequence: element `i` is
/// kept iff `i == 0` or `s[i - 1] != s[i]`.
pub open spec fn unique_spec(s: Seq<u32>) -> Seq<u32>
    decreases s.len(),
{
    if s.len() == 0 {
        s
    } else if s.len() == 1 {
        s
    } else if s[s.len() - 2] == s[s.len() - 1] {
        unique_spec(s.drop_last())
    } else {
        unique_spec(s.drop_last()).push(s.last())
    }
}

/// `TargetPool::SortAndUniquify` (`std::sort` then `std::unique`).
pub open spec fn sort_uniq_spec(s: Seq<u32>) -> Seq<u32> {
    unique_spec(sorted_u32_spec(s))
}

/// `std::unique` on `v`.
pub fn unique_u32(v: &Vec<u32>) -> (r: Vec<u32>)
    ensures
        r@ == unique_spec(v@),
{
    let n = v.len();
    let mut out: Vec<u32> = Vec::new();
    let mut i = 0;
    while i < n
        invariant
            i <= n,
            n == v.len(),
            out@ == unique_spec(v@.subrange(0, i as int)),
        decreases n - i,
    {
        let keep = i == 0 || v[i - 1] != v[i];
        proof {
            let s = v@.subrange(0, i as int + 1);
            assert(s.drop_last() =~= v@.subrange(0, i as int));
            assert(s.last() == v@[i as int]);
            if i >= 1 {
                assert(s[s.len() - 2] == v@[i as int - 1]);
            }
            if i == 0 {
                assert(s =~= seq![v@[0]]);
            }
        }
        if keep {
            out.push(v[i]);
        }
        i += 1;
    }
    proof {
        assert(v@.subrange(0, n as int) =~= v@);
    }
    out
}

/// `TargetPool::SortAndUniquify` on a vector.
pub fn sort_and_uniquify_u32(v: &mut Vec<u32>)
    ensures
        final(v)@ == sort_uniq_spec(old(v)@),
{
    sort_u32(v);
    let r = unique_u32(v);
    *v = r;
}

} // verus!
