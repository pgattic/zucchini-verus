//! `OffsetMapper` of `equivalence_map.{h,cc}`: specs transliterating the C++
//! (all `uint32_t` arithmetic is explicit wraparound) and exec functions
//! proven equal to them.
//!
//! Quirks kept from C++ (see `docs/PORTING.md`):
//! - the pruning sort key is `(src_offset, -length, dst_offset)` with the
//!   *unsigned* negation (see `sort::eq_lt`);
//! - truncation uses `capped_delta` for `dst_offset` and sets
//!   `src_offset = current_src_end`;
//! - offsets `>= old_size` are "fake" and map with `kOffsetBound`;
//! - `ForwardProjectAll` removes `kInvalidOffset = u32::MAX - 1`, including a
//!   genuine projection to that value.
//!
//! Deviation (shared with the unverified Rust port): C++ `ExtendedForwardProject`
//! has `DCHECK(!equivalences_.empty())` and dereferences `end()` otherwise.
//! Here an empty mapper projects with the zero equivalence `{0, 0, 0}`.
//! `naive_project_spec` evaluates `new_image_size_ - 1` with `uint32_t`
//! wraparound exactly as C++ (the unverified port clamps `new_size == 0`
//! differently; the constructors `DCHECK_GT(new_image_size_, 0)`).

#![allow(clippy::ptr_arg, clippy::new_without_default)]

use vstd::prelude::*;

use crate::patch_spec::Equivalence;
use crate::sort::sort_eqs;
#[cfg(verus_keep_ghost)]
use crate::sort::{eq_lt, lemma_sorted_spec, sorted_eq_spec};

verus! {

pub const OFFSET_BOUND: u32 = 0x7FFF_FFFF;
pub const INVALID_OFFSET: u32 = 0xFFFF_FFFE;

// ---------------------------------------------------------------------------
// Spec helpers
// ---------------------------------------------------------------------------

/// `a + b` on `uint32_t`.
pub open spec fn wadd(a: u32, b: u32) -> u32 {
    vstd::wrapping::u32_specs::wrapping_add(a, b)
}

/// `a - b` on `uint32_t`.
pub open spec fn wsub(a: u32, b: u32) -> u32 {
    vstd::wrapping::u32_specs::wrapping_sub(a, b)
}

/// `Equivalence::src_end()`.
pub open spec fn src_end(e: Equivalence) -> u32 {
    wadd(e.src_offset, e.length)
}

pub open spec fn zero_eq() -> Equivalence {
    Equivalence { src_offset: 0, dst_offset: 0, length: 0 }
}

pub open spec fn sorted_src(s: Seq<Equivalence>) -> bool {
    forall|i: int, j: int| 0 <= i <= j < s.len() ==> #[trigger] s[i].src_offset <= #[trigger] s[j].src_offset
}

/// Spec state of an `OffsetMapper`.
pub struct SOm {
    pub eqs: Seq<Equivalence>,
    pub old_size: u32,
    pub new_size: u32,
}

// ---------------------------------------------------------------------------
// NaiveExtendedForwardProject / ExtendedForwardProject
// ---------------------------------------------------------------------------

/// `std::min<uint64_t>(std::max<int64_t>(0, offset - src + dst), new_size - 1)`
/// with `new_size - 1` evaluated in `uint32_t`.
pub open spec fn naive_project_spec(new_size: u32, unit: Equivalence, offset: u32) -> u32 {
    let v: int = offset as int - unit.src_offset as int + unit.dst_offset as int;
    let v0: int = if v < 0 {
        0
    } else {
        v
    };
    let cap: int = wsub(new_size, 1) as int;
    (if v0 < cap {
        v0
    } else {
        cap
    }) as u32
}

/// First index `i >= from` with `s[i].src_offset > x`, else `s.len()`
/// (`std::upper_bound` on a range sorted by `src_offset`).
pub open spec fn upper_bound_from(s: Seq<Equivalence>, x: u32, from: nat) -> nat
    decreases s.len() - from,
{
    if from >= s.len() {
        s.len()
    } else if s[from as int].src_offset > x {
        from
    } else {
        upper_bound_from(s, x, from + 1)
    }
}

pub open spec fn upper_bound_spec(s: Seq<Equivalence>, x: u32) -> nat {
    upper_bound_from(s, x, 0)
}

/// `pos` after the tie-breaking step of `ExtendedForwardProject`.
pub open spec fn efp_pos(s: Seq<Equivalence>, offset: u32) -> nat {
    let pos = upper_bound_spec(s, offset);
    if pos != 0 && (pos == s.len() || offset < src_end(s[pos - 1]) || wsub(
        offset,
        src_end(s[pos - 1]),
    ) < wsub(s[pos as int].src_offset, offset)) {
        (pos - 1) as nat
    } else {
        pos
    }
}

/// `OffsetMapper::ExtendedForwardProject`.
pub open spec fn extended_project_spec(om: SOm, offset: u32) -> u32 {
    if offset < om.old_size {
        let pos = efp_pos(om.eqs, offset);
        if pos >= om.eqs.len() {
            naive_project_spec(om.new_size, zero_eq(), offset)
        } else {
            naive_project_spec(om.new_size, om.eqs[pos as int], offset)
        }
    } else {
        let delta = wsub(offset, om.old_size);
        if delta < wsub(OFFSET_BOUND, om.new_size) {
            wadd(om.new_size, delta)
        } else {
            (OFFSET_BOUND - 1) as u32
        }
    }
}

// ---------------------------------------------------------------------------
// ForwardProjectAll
// ---------------------------------------------------------------------------

/// The `while (current != end() && current->src_end() <= src) ++current;` loop.
pub open spec fn fp_cur(eqs: Seq<Equivalence>, c: nat, src: u32) -> nat
    decreases eqs.len() - c,
{
    if c < eqs.len() && src_end(eqs[c as int]) <= src {
        fp_cur(eqs, c + 1, src)
    } else {
        c
    }
}

/// Value of `current` (an index) before processing `offsets[i]`.
pub open spec fn fp_state(eqs: Seq<Equivalence>, offs: Seq<u32>, i: nat) -> nat
    decreases i,
{
    if i == 0 {
        0
    } else {
        fp_cur(eqs, fp_state(eqs, offs, (i - 1) as nat), offs[i - 1])
    }
}

/// The projected value of `offsets[i]` (`kInvalidOffset` when not covered).
pub open spec fn fp_val(eqs: Seq<Equivalence>, offs: Seq<u32>, i: nat) -> u32 {
    let src = offs[i as int];
    let c = fp_cur(eqs, fp_state(eqs, offs, i), src);
    if c < eqs.len() && eqs[c as int].src_offset <= src {
        wadd(wsub(src, eqs[c as int].src_offset), eqs[c as int].dst_offset)
    } else {
        INVALID_OFFSET
    }
}

/// `std::erase(offsets, kInvalidOffset)`.
pub open spec fn erase_invalid(s: Seq<u32>) -> Seq<u32>
    decreases s.len(),
{
    if s.len() == 0 {
        s
    } else if s.last() == INVALID_OFFSET {
        erase_invalid(s.drop_last())
    } else {
        erase_invalid(s.drop_last()).push(s.last())
    }
}

/// `OffsetMapper::ForwardProjectAll`.
pub open spec fn forward_project_all_spec(eqs: Seq<Equivalence>, offs: Seq<u32>) -> Seq<u32> {
    erase_invalid(Seq::new(offs.len(), |i: int| fp_val(eqs, offs, i as nat)))
}

// ---------------------------------------------------------------------------
// PruneEquivalencesAndSortBySource
// ---------------------------------------------------------------------------

/// The inner `for (; next != end; ++next)` scan: first `next >= from` that is
/// `end`, or has `src_offset >= cse`, or is longer than `s[cur]` (a reaper).
pub open spec fn find_next(s: Seq<Equivalence>, cur: nat, cse: u32, next: nat) -> nat
    decreases s.len() - next,
{
    if next >= s.len() {
        next
    } else if s[next as int].src_offset >= cse {
        next
    } else if s[cur as int].length < s[next as int].length {
        next
    } else {
        find_next(s, cur, cse, next + 1)
    }
}

/// Reaper case: `reduced->length = 0` on `[lo, hi)`.
pub open spec fn zero_range(s: Seq<Equivalence>, lo: int, hi: int) -> Seq<Equivalence> {
    Seq::new(
        s.len(),
        |k: int|
            if lo <= k < hi {
                Equivalence { length: 0, ..s[k] }
            } else {
                s[k]
            },
    )
}

/// Body of the non-reaper loop for one `reduced`.
pub open spec fn shrink_one(e: Equivalence, cse: u32) -> Equivalence {
    let delta = wsub(cse, e.src_offset);
    let capped = if e.length < delta {
        e.length
    } else {
        delta
    };
    Equivalence {
        src_offset: cse,
        dst_offset: wadd(e.dst_offset, capped),
        length: (e.length - capped) as u32,
    }
}

pub open spec fn shrink_range(s: Seq<Equivalence>, lo: int, hi: int, cse: u32) -> Seq<
    Equivalence,
> {
    Seq::new(
        s.len(),
        |k: int|
            if lo <= k < hi {
                shrink_one(s[k], cse)
            } else {
                s[k]
            },
    )
}

/// The outer `for (current ...)` loop, starting at index `cur`; returns the
/// sequence (before the final `erase_if`).
pub open spec fn prune_outer(s: Seq<Equivalence>, cur: nat) -> Seq<Equivalence>
    decreases s.len() - cur,
    via prune_outer_decreases
{
    if cur >= s.len() {
        s
    } else if s[cur as int].length == 0 {
        prune_outer(s, cur + 1)
    } else {
        let cse = src_end(s[cur as int]);
        let next = find_next(s, cur, cse, cur + 1);
        if next < s.len() && s[next as int].src_offset < cse {
            // next is a reaper: truncate current, discard those in between.
            let delta = wsub(cse, s[next as int].src_offset);
            let s1 = s.update(
                cur as int,
                Equivalence { length: wsub(s[cur as int].length, delta), ..s[cur as int] },
            );
            prune_outer(zero_range(s1, cur as int + 1, next as int), next)
        } else {
            prune_outer(shrink_range(s, cur as int + 1, next as int, cse), cur + 1)
        }
    }
}

proof fn lemma_find_next_ge(s: Seq<Equivalence>, cur: nat, cse: u32, next: nat)
    ensures
        find_next(s, cur, cse, next) >= next,
    decreases s.len() - next,
{
    if next < s.len() && s[next as int].src_offset < cse && !(s[cur as int].length < s[next
        as int].length) {
        lemma_find_next_ge(s, cur, cse, next + 1);
    }
}

#[via_fn]
proof fn prune_outer_decreases(s: Seq<Equivalence>, cur: nat) {
    if cur < s.len() && s[cur as int].length != 0 {
        let cse = src_end(s[cur as int]);
        lemma_find_next_ge(s, cur, cse, cur + 1);
    }
}

/// `std::erase_if(equivalences, [](e) { return e.length == 0; })`.
pub open spec fn drop_zero(s: Seq<Equivalence>) -> Seq<Equivalence>
    decreases s.len(),
{
    if s.len() == 0 {
        s
    } else if s.last().length == 0 {
        drop_zero(s.drop_last())
    } else {
        drop_zero(s.drop_last()).push(s.last())
    }
}

/// `PruneEquivalencesAndSortBySource`.
pub open spec fn prune_spec(eqs: Seq<Equivalence>) -> Seq<Equivalence> {
    drop_zero(prune_outer(sorted_eq_spec(eqs), 0))
}

/// `OffsetMapper(EquivalenceSource&&, old, new)` after the source has been
/// drained into `eqs`.
pub open spec fn om_new_spec(eqs: Seq<Equivalence>, old_size: u32, new_size: u32) -> SOm {
    SOm { eqs: prune_spec(eqs), old_size, new_size }
}

// ---------------------------------------------------------------------------
// Exec: OffsetMapper
// ---------------------------------------------------------------------------

/// Maps "old" offsets to "new" offsets using a pruned list of equivalences
/// sorted by `src_offset`.
pub struct OffsetMapper {
    pub equivalences: Vec<Equivalence>,
    pub old_image_size: u32,
    pub new_image_size: u32,
}

impl View for OffsetMapper {
    type V = SOm;

    open spec fn view(&self) -> SOm {
        SOm {
            eqs: self.equivalences@,
            old_size: self.old_image_size,
            new_size: self.new_image_size,
        }
    }
}

pub fn src_end_exec(e: &Equivalence) -> (r: u32)
    ensures
        r == src_end(*e),
{
    e.src_offset.wrapping_add(e.length)
}

/// Characterization of `upper_bound_from` (no sortedness needed).
proof fn lemma_ub_char(s: Seq<Equivalence>, x: u32, p: nat, i: nat)
    requires
        i <= p <= s.len(),
        forall|k: int| i <= k < p ==> (#[trigger] s[k]).src_offset <= x,
        p == s.len() || s[p as int].src_offset > x,
    ensures
        upper_bound_from(s, x, i) == p,
    decreases p - i,
{
    if i < p {
        lemma_ub_char(s, x, p, i + 1);
    }
}

/// `std::upper_bound` by `src_offset` (binary search).
pub fn upper_bound(eqs: &Vec<Equivalence>, x: u32) -> (r: usize)
    requires
        sorted_src(eqs@),
    ensures
        r == upper_bound_spec(eqs@, x),
        r <= eqs.len(),
{
    let mut lo: usize = 0;
    let mut hi: usize = eqs.len();
    while lo < hi
        invariant
            lo <= hi <= eqs.len(),
            sorted_src(eqs@),
            forall|k: int| 0 <= k < lo ==> (#[trigger] eqs@[k]).src_offset <= x,
            forall|k: int| hi <= k < eqs.len() ==> (#[trigger] eqs@[k]).src_offset > x,
        decreases hi - lo,
    {
        let mid = lo + (hi - lo) / 2;
        if eqs[mid].src_offset <= x {
            proof {
                assert forall|k: int| 0 <= k < mid + 1 implies (#[trigger] eqs@[k]).src_offset
                    <= x by {
                    if k <= mid as int {
                        assert(eqs@[k].src_offset <= eqs@[mid as int].src_offset);
                    }
                }
            }
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    proof {
        lemma_ub_char(eqs@, x, lo as nat, 0);
    }
    lo
}

impl OffsetMapper {
    /// From equivalences that are already sorted by `src_offset` and pruned
    /// (the `std::deque<Equivalence>&&` constructor; used for tests).
    pub fn from_sorted(eqs: Vec<Equivalence>, old_size: u32, new_size: u32) -> (r: Self)
        ensures
            r@ == (SOm { eqs: eqs@, old_size, new_size }),
    {
        OffsetMapper { equivalences: eqs, old_image_size: old_size, new_image_size: new_size }
    }

    pub fn size(&self) -> (r: usize)
        ensures
            r == self@.eqs.len(),
    {
        self.equivalences.len()
    }

    /// `NaiveExtendedForwardProject`.
    pub fn naive_extended_forward_project(&self, unit: &Equivalence, offset: u32) -> (r: u32)
        ensures
            r == naive_project_spec(self.new_image_size, *unit, offset),
    {
        let v: i64 = offset as i64 - unit.src_offset as i64 + unit.dst_offset as i64;
        let v0: i64 = if v < 0 {
            0
        } else {
            v
        };
        let cap: i64 = self.new_image_size.wrapping_sub(1) as i64;
        (if v0 < cap {
            v0
        } else {
            cap
        }) as u32
    }

    /// `ExtendedForwardProject`; `self` must be sorted by `src_offset`
    /// (guaranteed by `OffsetMapper::new`).
    pub fn extended_forward_project(&self, offset: u32) -> (r: u32)
        requires
            sorted_src(self@.eqs),
        ensures
            r == extended_project_spec(self@, offset),
    {
        if offset < self.old_image_size {
            let eqs = &self.equivalences;
            let mut pos = upper_bound(eqs, offset);
            if pos > 0 && (pos == eqs.len() || offset < src_end_exec(&eqs[pos - 1])
                || offset.wrapping_sub(src_end_exec(&eqs[pos - 1]))
                < eqs[pos].src_offset.wrapping_sub(offset)) {
                pos -= 1;
            }
            if pos >= eqs.len() {
                let z = Equivalence { src_offset: 0, dst_offset: 0, length: 0 };
                self.naive_extended_forward_project(&z, offset)
            } else {
                self.naive_extended_forward_project(&eqs[pos], offset)
            }
        } else {
            let delta = offset.wrapping_sub(self.old_image_size);
            if delta < OFFSET_BOUND.wrapping_sub(self.new_image_size) {
                self.new_image_size.wrapping_add(delta)
            } else {
                OFFSET_BOUND - 1
            }
        }
    }

    /// `ForwardProjectAll`: projects `offsets` in place; offsets not covered
    /// by an equivalence are removed. (C++ requires `offsets` sorted; the
    /// spec does not.)
    pub fn forward_project_all(&self, offsets: &mut Vec<u32>)
        ensures
            final(offsets)@ == forward_project_all_spec(self@.eqs, old(offsets)@),
    {
        let eqs = &self.equivalences;
        let n = offsets.len();
        let ghost offs0 = offsets@;
        let mut cur: usize = 0;
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                n == offsets.len(),
                offs0.len() == n,
                cur <= eqs.len(),
                eqs@ == self@.eqs,
                cur == fp_state(eqs@, offs0, i as nat),
                forall|k: int| 0 <= k < i ==> offsets@[k] == fp_val(eqs@, offs0, k as nat),
                forall|k: int| i <= k < n ==> offsets@[k] == offs0[k],
            decreases n - i,
        {
            let src = offsets[i];
            let ghost c0 = cur;
            while cur < eqs.len() && src_end_exec(&eqs[cur]) <= src
                invariant
                    cur <= eqs.len(),
                    fp_cur(eqs@, cur as nat, src) == fp_cur(eqs@, c0 as nat, src),
                decreases eqs.len() - cur,
            {
                cur += 1;
            }
            if cur < eqs.len() && eqs[cur].src_offset <= src {
                let e = &eqs[cur];
                offsets.set(i, src.wrapping_sub(e.src_offset).wrapping_add(e.dst_offset));
            } else {
                offsets.set(i, INVALID_OFFSET);
            }
            proof {
                assert(fp_state(eqs@, offs0, i as nat + 1) == fp_cur(eqs@, fp_state(eqs@, offs0, i as nat), offs0[i as int]));
                assert(src == offs0[i as int]);
                assert(fp_cur(eqs@, cur as nat, src) == cur) by {
                    assert(!(cur < eqs.len() && src_end(eqs@[cur as int]) <= src));
                }
            }
            i += 1;
        }
        let ghost mapped = offsets@;
        let mut out: Vec<u32> = Vec::new();
        let mut j: usize = 0;
        while j < n
            invariant
                j <= n,
                n == offsets.len(),
                offsets@ == mapped,
                out@ == erase_invalid(mapped.subrange(0, j as int)),
            decreases n - j,
        {
            let x = offsets[j];
            proof {
                let s = mapped.subrange(0, j as int + 1);
                assert(s.drop_last() =~= mapped.subrange(0, j as int));
                assert(s.last() == mapped[j as int]);
            }
            if x != INVALID_OFFSET {
                out.push(x);
            }
            j += 1;
        }
        proof {
            assert(mapped.subrange(0, n as int) =~= mapped);
            assert(mapped =~= Seq::new(offs0.len(), |q: int| fp_val(eqs@, offs0, q as nat)));
        }
        *offsets = out;
    }
}

// ---------------------------------------------------------------------------
// Pruning keeps the list sorted by `src_offset`
// ---------------------------------------------------------------------------

proof fn lemma_find_next_props(s: Seq<Equivalence>, cur: nat, cse: u32, from: nat)
    requires
        from <= s.len(),
        cur < s.len(),
    ensures
        ({
            let n = find_next(s, cur, cse, from);
            &&& from <= n <= s.len()
            &&& forall|k: int|
                from <= k < n ==> (#[trigger] s[k]).src_offset < cse && s[k].length
                    <= s[cur as int].length
            &&& n == s.len() || s[n as int].src_offset >= cse || s[cur as int].length < s[n
                as int].length
        }),
    decreases s.len() - from,
{
    if from < s.len() && s[from as int].src_offset < cse && !(s[cur as int].length < s[from
        as int].length) {
        lemma_find_next_props(s, cur, cse, from + 1);
    }
}

proof fn lemma_prune_outer_len(s: Seq<Equivalence>, cur: nat)
    ensures
        prune_outer(s, cur).len() == s.len(),
    decreases s.len() - cur,
{
    if cur < s.len() && s[cur as int].length != 0 {
        let cse = src_end(s[cur as int]);
        lemma_find_next_props(s, cur, cse, cur + 1);
        let next = find_next(s, cur, cse, cur + 1);
        if next < s.len() && s[next as int].src_offset < cse {
            let delta = wsub(cse, s[next as int].src_offset);
            let s1 = s.update(
                cur as int,
                Equivalence { length: wsub(s[cur as int].length, delta), ..s[cur as int] },
            );
            lemma_prune_outer_len(zero_range(s1, cur as int + 1, next as int), next);
        } else {
            lemma_prune_outer_len(shrink_range(s, cur as int + 1, next as int, cse), cur + 1);
        }
    } else if cur < s.len() {
        lemma_prune_outer_len(s, cur + 1);
    }
}

proof fn lemma_prune_outer_sorted(s: Seq<Equivalence>, cur: nat)
    requires
        sorted_src(s),
    ensures
        sorted_src(prune_outer(s, cur)),
    decreases s.len() - cur,
{
    if cur < s.len() && s[cur as int].length != 0 {
        let cse = src_end(s[cur as int]);
        lemma_find_next_props(s, cur, cse, cur + 1);
        let next = find_next(s, cur, cse, cur + 1);
        if next < s.len() && s[next as int].src_offset < cse {
            let delta = wsub(cse, s[next as int].src_offset);
            let s1 = s.update(
                cur as int,
                Equivalence { length: wsub(s[cur as int].length, delta), ..s[cur as int] },
            );
            let s2 = zero_range(s1, cur as int + 1, next as int);
            assert forall|i: int, j: int| 0 <= i <= j < s2.len() implies #[trigger] s2[i].src_offset
                <= #[trigger] s2[j].src_offset by {
                assert(s2[i].src_offset == s[i].src_offset);
                assert(s2[j].src_offset == s[j].src_offset);
            }
            lemma_prune_outer_sorted(s2, next);
        } else {
            let lo = cur as int + 1;
            let s2 = shrink_range(s, lo, next as int, cse);
            assert forall|i: int, j: int| 0 <= i <= j < s2.len() implies #[trigger] s2[i].src_offset
                <= #[trigger] s2[j].src_offset by {
                if lo <= i < next {
                    assert(s2[i].src_offset == cse);
                    if j < next {
                        assert(s2[j].src_offset == cse);
                    } else {
                        assert(s[next as int].src_offset >= cse);
                        assert(s[next as int].src_offset <= s[j].src_offset);
                    }
                } else if lo <= j < next {
                    assert(s2[j].src_offset == cse);
                    assert(s[i].src_offset <= s[lo].src_offset);
                    assert(s[lo].src_offset < cse);
                } else if j >= next && i < lo {
                    // i <= cur < next <= j; if the range is empty then s2 == s.
                    assert(s2[i].src_offset == s[i].src_offset);
                    assert(s2[j].src_offset == s[j].src_offset);
                }
            }
            lemma_prune_outer_sorted(s2, cur + 1);
        }
    } else if cur < s.len() {
        lemma_prune_outer_sorted(s, cur + 1);
    }
}

proof fn lemma_drop_zero_bound(s: Seq<Equivalence>, b: u32)
    requires
        forall|k: int| 0 <= k < s.len() ==> (#[trigger] s[k]).src_offset <= b,
    ensures
        forall|k: int| 0 <= k < drop_zero(s).len() ==> (#[trigger] drop_zero(s)[k]).src_offset <= b,
    decreases s.len(),
{
    if s.len() > 0 {
        let s1 = s.drop_last();
        assert forall|k: int| 0 <= k < s1.len() implies (#[trigger] s1[k]).src_offset <= b by {
            assert(s1[k] == s[k]);
        }
        lemma_drop_zero_bound(s1, b);
        if s.last().length != 0 {
            let d = drop_zero(s1);
            let r = d.push(s.last());
            assert(drop_zero(s) == r);
            assert forall|k: int| 0 <= k < r.len() implies (#[trigger] r[k]).src_offset <= b by {
                if k < d.len() {
                    assert(r[k] == d[k]);
                }
            }
        }
    }
}

proof fn lemma_drop_zero_sorted(s: Seq<Equivalence>)
    requires
        sorted_src(s),
    ensures
        sorted_src(drop_zero(s)),
    decreases s.len(),
{
    if s.len() > 0 {
        let s1 = s.drop_last();
        assert forall|i: int, j: int| 0 <= i <= j < s1.len() implies #[trigger] s1[i].src_offset
            <= #[trigger] s1[j].src_offset by {
            assert(s1[i] == s[i]);
            assert(s1[j] == s[j]);
        }
        lemma_drop_zero_sorted(s1);
        if s.last().length != 0 {
            let b = s.last().src_offset;
            assert forall|k: int| 0 <= k < s1.len() implies (#[trigger] s1[k]).src_offset <= b by {
                assert(s1[k] == s[k]);
            }
            lemma_drop_zero_bound(s1, b);
            let d = drop_zero(s1);
            let r = d.push(s.last());
            assert forall|i: int, j: int| 0 <= i <= j < r.len() implies #[trigger] r[i].src_offset
                <= #[trigger] r[j].src_offset by {
                if j < d.len() {
                    assert(r[i] == d[i]);
                    assert(r[j] == d[j]);
                } else if i < d.len() {
                    assert(r[i] == d[i]);
                    assert(d[i].src_offset <= b);
                }
            }
        }
    }
}

/// The pruned list is sorted by `src_offset` (needed by `upper_bound`).
pub proof fn lemma_prune_sorted(eqs: Seq<Equivalence>)
    ensures
        sorted_src(prune_spec(eqs)),
{
    let s0 = sorted_eq_spec(eqs);
    lemma_sorted_spec::<Equivalence>(eqs);
    assert(sorted_src(s0)) by {
        assert forall|i: int, j: int| 0 <= i <= j < s0.len() implies #[trigger] s0[i].src_offset
            <= #[trigger] s0[j].src_offset by {
            assert(crate::sort::SortKey::le(s0[i], s0[j]));
        }
    }
    lemma_prune_outer_sorted(s0, 0);
    lemma_drop_zero_sorted(prune_outer(s0, 0));
}

// ---------------------------------------------------------------------------
// Exec: PruneEquivalencesAndSortBySource
// ---------------------------------------------------------------------------

/// `std::erase_if(v, length == 0)`.
pub fn drop_zero_exec(v: &Vec<Equivalence>) -> (r: Vec<Equivalence>)
    ensures
        r@ == drop_zero(v@),
{
    let n = v.len();
    let mut out: Vec<Equivalence> = Vec::new();
    let mut i = 0;
    while i < n
        invariant
            i <= n,
            n == v.len(),
            out@ == drop_zero(v@.subrange(0, i as int)),
        decreases n - i,
    {
        proof {
            let s = v@.subrange(0, i as int + 1);
            assert(s.drop_last() =~= v@.subrange(0, i as int));
            assert(s.last() == v@[i as int]);
        }
        if v[i].length != 0 {
            out.push(v[i]);
        }
        i += 1;
    }
    proof {
        assert(v@.subrange(0, n as int) =~= v@);
    }
    out
}

/// `PruneEquivalencesAndSortBySource`.
pub fn prune_equivalences_and_sort_by_source(v: &mut Vec<Equivalence>)
    ensures
        final(v)@ == prune_spec(old(v)@),
{
    sort_eqs(v);
    let ghost s0 = v@;
    let n = v.len();
    let mut cur: usize = 0;
    while cur < n
        invariant
            cur <= n,
            n == v.len(),
            s0 == sorted_eq_spec(old(v)@),
            prune_outer(v@, cur as nat) == prune_outer(s0, 0),
        decreases n - cur,
    {
        if v[cur].length == 0 {
            cur += 1;
            continue ;
        }
        let ghost vc = v@;
        let cse = src_end_exec(&v[cur]);
        let cur_len = v[cur].length;
        // Look ahead.
        let mut next = cur + 1;
        let mut reaper = false;
        proof {
            lemma_find_next_props(vc, cur as nat, cse, cur as nat + 1);
        }
        while next < n
            invariant_except_break
                !reaper,
            invariant
                cur < n,
                cur + 1 <= next <= n,
                n == v.len(),
                v@ == vc,
                cur_len == vc[cur as int].length,
                cse == src_end(vc[cur as int]),
                find_next(vc, cur as nat, cse, cur as nat + 1) == find_next(
                    vc,
                    cur as nat,
                    cse,
                    next as nat,
                ),
            ensures
                reaper ==> next < n && vc[next as int].src_offset < cse && cur_len < vc[next as int].length,
                !reaper ==> next >= n || vc[next as int].src_offset >= cse,
            decreases n - next,
        {
            if v[next].src_offset >= cse {
                break ;
            }
            if cur_len < v[next].length {
                reaper = true;
                break ;
            }
            next += 1;
        }
        proof {
            assert(next as nat == find_next(vc, cur as nat, cse, cur as nat + 1));
        }
        if reaper {
            let delta = cse.wrapping_sub(v[next].src_offset);
            let e = v[cur];
            v.set(cur, Equivalence { src_offset: e.src_offset, dst_offset: e.dst_offset, length: e.length.wrapping_sub(delta) });
            let ghost s1 = v@;
            let mut r = cur + 1;
            while r < next
                invariant
                    cur + 1 <= r <= next,
                    next < n,
                    n == v.len(),
                    s1 == vc.update(
                        cur as int,
                        Equivalence {
                            length: wsub(vc[cur as int].length, wsub(cse, vc[next as int].src_offset)),
                            ..vc[cur as int]
                        },
                    ),
                    v@ == zero_range(s1, cur as int + 1, r as int),
                decreases next - r,
            {
                let e2 = v[r];
                v.set(r, Equivalence { src_offset: e2.src_offset, dst_offset: e2.dst_offset, length: 0 });
                proof {
                    assert(v@ =~= zero_range(s1, cur as int + 1, r as int + 1));
                }
                r += 1;
            }
            proof {
                assert(vc[cur as int].length != 0);
                assert(vc[next as int].src_offset < cse);
            }
            cur = next;
        } else {
            let mut r = cur + 1;
            while r < next
                invariant
                    cur + 1 <= r <= next,
                    next <= n,
                    n == v.len(),
                    cse == src_end(vc[cur as int]),
                    v@ == shrink_range(vc, cur as int + 1, r as int, cse),
                decreases next - r,
            {
                let e2 = v[r];
                let delta = cse.wrapping_sub(e2.src_offset);
                let capped = if e2.length < delta {
                    e2.length
                } else {
                    delta
                };
                v.set(
                    r,
                    Equivalence {
                        src_offset: cse,
                        dst_offset: e2.dst_offset.wrapping_add(capped),
                        length: e2.length - capped,
                    },
                );
                proof {
                    assert(v@ =~= shrink_range(vc, cur as int + 1, r as int + 1, cse));
                }
                r += 1;
            }
            proof {
                assert(vc[cur as int].length != 0);
                assert(!(next < vc.len() && vc[next as int].src_offset < cse));
            }
            cur += 1;
        }
    }
    let r = drop_zero_exec(v);
    *v = r;
}

impl OffsetMapper {
    /// `OffsetMapper(EquivalenceSource&&, old, new)` with the source already
    /// drained into `eqs`: prunes and sorts. The result is sorted by
    /// `src_offset`.
    pub fn new(eqs: Vec<Equivalence>, old_size: u32, new_size: u32) -> (r: Self)
        ensures
            r@ == om_new_spec(eqs@, old_size, new_size),
            sorted_src(r@.eqs),
    {
        let mut v = eqs;
        prune_equivalences_and_sort_by_source(&mut v);
        proof {
            lemma_prune_sorted(eqs@);
        }
        OffsetMapper { equivalences: v, old_image_size: old_size, new_image_size: new_size }
    }
}

} // verus!
