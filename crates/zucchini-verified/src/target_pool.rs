//! `TargetPool` of `target_pool.{h,cc}` (targets only; reference types are
//! bookkeeping that does not affect any result). Specs are over `Seq<u32>`.
//!
//! The binary searches (`std::lower_bound`) are specified as "first index
//! with `target >= x`" and need the target list to be sorted; every operation
//! that changes the list ensures `sorted`, so a pool built with `new` /
//! `insert_targets` / `filter_and_project` always satisfies it.

#![allow(clippy::ptr_arg, clippy::new_without_default)]

use vstd::prelude::*;

use crate::offset_mapper::OffsetMapper;
use crate::sort::{sort_and_uniquify_u32, sort_u32};
#[cfg(verus_keep_ghost)]
use crate::offset_mapper::{forward_project_all_spec, wsub};
#[cfg(verus_keep_ghost)]
use crate::sort::{lemma_sorted_spec, sort_uniq_spec, sorted, sorted_u32_spec, unique_spec};

verus! {

/// First index `i >= from` with `t[i] >= x`, else `t.len()` (`std::lower_bound`
/// on a sorted range).
pub open spec fn lower_bound_from(t: Seq<u32>, x: u32, from: nat) -> nat
    decreases t.len() - from,
{
    if from >= t.len() {
        t.len()
    } else if t[from as int] >= x {
        from
    } else {
        lower_bound_from(t, x, from + 1)
    }
}

pub open spec fn lower_bound_spec(t: Seq<u32>, x: u32) -> nat {
    lower_bound_from(t, x, 0)
}

/// `TargetPool::KeyForNearestOffset`: lower_bound, then step back if the
/// previous target is at least as close (ties prefer the lower key). For an
/// empty pool the result is 0 (an invalid key).
pub open spec fn key_for_nearest_offset_spec(t: Seq<u32>, x: u32) -> u32 {
    let pos = lower_bound_spec(t, x);
    if pos != 0 && (pos == t.len() || wsub(t[pos as int], x) >= wsub(x, t[pos - 1])) {
        (pos - 1) as u32
    } else {
        pos as u32
    }
}

/// `TargetPool::KeyIsValid`.
pub open spec fn key_is_valid_spec(t: Seq<u32>, key: u32) -> bool {
    key < t.len()
}

/// `TargetPool::OffsetForKey` (key must be valid).
pub open spec fn offset_for_key_spec(t: Seq<u32>, key: u32) -> u32 {
    t[key as int]
}

/// `TargetPool::InsertTargets`: append, then `SortAndUniquify`.
pub open spec fn insert_targets_spec(t: Seq<u32>, ts: Seq<u32>) -> Seq<u32> {
    sort_uniq_spec(t + ts)
}

/// `TargetPool::FilterAndProject`: `ForwardProjectAll`, then `std::sort`
/// (no dedup).
pub open spec fn filter_and_project_spec(t: Seq<u32>, eqs: Seq<crate::patch_spec::Equivalence>) -> Seq<
    u32,
> {
    sorted_u32_spec(forward_project_all_spec(eqs, t))
}

/// `sorted::<u32>` unfolded.
pub proof fn lemma_sorted_u32(s: Seq<u32>)
    ensures
        sorted::<u32>(s) <==> (forall|i: int, j: int|
            0 <= i <= j < s.len() ==> #[trigger] s[i] <= #[trigger] s[j]),
{
    if sorted::<u32>(s) {
        assert forall|i: int, j: int| 0 <= i <= j < s.len() implies #[trigger] s[i]
            <= #[trigger] s[j] by {
            assert(<u32 as crate::sort::SortKey>::le(s[i], s[j]));
        }
    }
    if forall|i: int, j: int| 0 <= i <= j < s.len() ==> #[trigger] s[i] <= #[trigger] s[j] {
        assert forall|i: int, j: int| 0 <= i <= j < s.len() implies #[trigger] <u32 as crate::sort::SortKey>::le(
            s[i],
            s[j],
        ) by {
            assert(s[i] <= s[j]);
        }
    }
}

proof fn lemma_unique_bound(s: Seq<u32>, b: u32)
    requires
        forall|k: int| 0 <= k < s.len() ==> s[k] <= b,
    ensures
        forall|k: int| 0 <= k < unique_spec(s).len() ==> unique_spec(s)[k] <= b,
    decreases s.len(),
{
    if s.len() >= 2 {
        let s1 = s.drop_last();
        assert forall|k: int| 0 <= k < s1.len() implies s1[k] <= b by {
            assert(s1[k] == s[k]);
        }
        lemma_unique_bound(s1, b);
        if s[s.len() - 2] != s[s.len() - 1] {
            let u = unique_spec(s1);
            let r = u.push(s.last());
            assert forall|k: int| 0 <= k < r.len() implies r[k] <= b by {
                if k < u.len() {
                    assert(r[k] == u[k]);
                }
            }
        }
    }
}

/// `std::unique` keeps a sorted sequence sorted.
pub proof fn lemma_unique_sorted(s: Seq<u32>)
    requires
        sorted::<u32>(s),
    ensures
        sorted::<u32>(unique_spec(s)),
    decreases s.len(),
{
    lemma_sorted_u32(s);
    if s.len() >= 2 {
        let s1 = s.drop_last();
        assert forall|i: int, j: int| 0 <= i <= j < s1.len() implies #[trigger] s1[i]
            <= #[trigger] s1[j] by {
            assert(s1[i] == s[i]);
            assert(s1[j] == s[j]);
        }
        lemma_sorted_u32(s1);
        lemma_unique_sorted(s1);
        if s[s.len() - 2] != s[s.len() - 1] {
            let b = s.last();
            assert forall|k: int| 0 <= k < s1.len() implies s1[k] <= b by {
                assert(s1[k] == s[k]);
            }
            lemma_unique_bound(s1, b);
            let u = unique_spec(s1);
            let r = u.push(b);
            lemma_sorted_u32(u);
            assert forall|i: int, j: int| 0 <= i <= j < r.len() implies #[trigger] r[i]
                <= #[trigger] r[j] by {
                if j < u.len() {
                    assert(r[i] == u[i]);
                    assert(r[j] == u[j]);
                } else if i < u.len() {
                    assert(r[i] == u[i]);
                    assert(u[i] <= b);
                    assert(r[j] == b);
                } else {
                    assert(i == j);
                }
            }
            lemma_sorted_u32(r);
        }
    }
}

proof fn lemma_lb_char(t: Seq<u32>, x: u32, p: nat, i: nat)
    requires
        i <= p <= t.len(),
        forall|k: int| i <= k < p ==> t[k] < x,
        p == t.len() || t[p as int] >= x,
    ensures
        lower_bound_from(t, x, i) == p,
    decreases p - i,
{
    if i < p {
        lemma_lb_char(t, x, p, i + 1);
    }
}

/// `std::lower_bound` (binary search) on a sorted list.
pub fn lower_bound(t: &Vec<u32>, x: u32) -> (r: usize)
    requires
        sorted::<u32>(t@),
    ensures
        r == lower_bound_spec(t@, x),
        r <= t.len(),
{
    proof {
        lemma_sorted_u32(t@);
    }
    let mut lo: usize = 0;
    let mut hi: usize = t.len();
    while lo < hi
        invariant
            lo <= hi <= t.len(),
            forall|i: int, j: int| 0 <= i <= j < t.len() ==> #[trigger] t@[i] <= #[trigger] t@[j],
            forall|k: int| 0 <= k < lo ==> t@[k] < x,
            forall|k: int| hi <= k < t.len() ==> t@[k] >= x,
        decreases hi - lo,
    {
        let mid = lo + (hi - lo) / 2;
        if t[mid] < x {
            proof {
                assert forall|k: int| 0 <= k < mid + 1 implies t@[k] < x by {
                    if k <= mid as int {
                        assert(t@[k] <= t@[mid as int]);
                    }
                }
            }
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    proof {
        lemma_lb_char(t@, x, lo as nat, 0);
    }
    lo
}

/// Sorted container of targets.
pub struct TargetPool {
    pub targets: Vec<u32>,
}

impl View for TargetPool {
    type V = Seq<u32>;

    open spec fn view(&self) -> Seq<u32> {
        self.targets@
    }
}

impl TargetPool {
    pub fn new() -> (r: Self)
        ensures
            r@ == Seq::<u32>::empty(),
            sorted::<u32>(r@),
    {
        TargetPool { targets: Vec::new() }
    }

    /// From sorted `targets`.
    pub fn from_sorted(targets: Vec<u32>) -> (r: Self)
        requires
            sorted::<u32>(targets@),
        ensures
            r@ == targets@,
            sorted::<u32>(r@),
    {
        TargetPool { targets }
    }

    pub fn size(&self) -> (r: usize)
        ensures
            r == self@.len(),
    {
        self.targets.len()
    }

    /// `InsertTargets`: append `ts`, then sort and uniquify.
    pub fn insert_targets(&mut self, ts: &[u32])
        ensures
            final(self)@ == insert_targets_spec(old(self)@, ts@),
            sorted::<u32>(final(self)@),
    {
        let mut i = 0;
        let ghost t0 = self.targets@;
        while i < ts.len()
            invariant
                i <= ts.len(),
                self.targets@ == t0 + ts@.subrange(0, i as int),
            decreases ts.len() - i,
        {
            self.targets.push(ts[i]);
            proof {
                assert(ts@.subrange(0, i as int + 1) =~= ts@.subrange(0, i as int).push(ts@[i as int]));
                assert(t0 + ts@.subrange(0, i as int + 1) =~= (t0 + ts@.subrange(0, i as int)).push(
                    ts@[i as int],
                ));
            }
            i += 1;
        }
        proof {
            assert(ts@.subrange(0, ts.len() as int) =~= ts@);
        }
        sort_and_uniquify_u32(&mut self.targets);
        proof {
            let all = t0 + ts@;
            lemma_sorted_spec::<u32>(all);
            lemma_unique_sorted(sorted_u32_spec(all));
        }
    }

    /// `KeyForNearestOffset`.
    pub fn key_for_nearest_offset(&self, x: u32) -> (r: u32)
        requires
            sorted::<u32>(self@),
        ensures
            r == key_for_nearest_offset_spec(self@, x),
    {
        let t = &self.targets;
        let mut pos = lower_bound(t, x);
        if pos != 0 && (pos == t.len() || t[pos].wrapping_sub(x) >= x.wrapping_sub(t[pos - 1])) {
            pos -= 1;
        }
        pos as u32
    }

    /// `KeyIsValid`.
    pub fn key_is_valid(&self, key: u32) -> (r: bool)
        ensures
            r == key_is_valid_spec(self@, key),
    {
        (key as usize) < self.targets.len()
    }

    /// `OffsetForKey`.
    pub fn offset_for_key(&self, key: u32) -> (r: u32)
        requires
            key_is_valid_spec(self@, key),
        ensures
            r == offset_for_key_spec(self@, key),
    {
        self.targets[key as usize]
    }

    /// `FilterAndProject`.
    pub fn filter_and_project(&mut self, om: &OffsetMapper)
        ensures
            final(self)@ == filter_and_project_spec(old(self)@, om@.eqs),
            sorted::<u32>(final(self)@),
    {
        om.forward_project_all(&mut self.targets);
        let ghost mapped = self.targets@;
        sort_u32(&mut self.targets);
        proof {
            lemma_sorted_spec::<u32>(mapped);
        }
    }
}

} // verus!
