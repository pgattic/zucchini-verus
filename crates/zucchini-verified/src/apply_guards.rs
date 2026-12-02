//! Task A: the `GUARD (unreachable)` branches of `apply_spec.rs` never fire for
//! a patch accepted by `parse_spec`.
//!
//! Method: `*_ng` ("no guard") variants of every guarded spec function are
//! defined here (identical control flow, the guard test removed), and
//! `lemma_guards_unreachable` proves
//! `apply_spec(old, patch) == apply_spec_ng(old, patch)` for every `old` and
//! `patch`. Equality of the two functions is exactly the statement that no
//! guard condition ever holds on a reachable state: the guard-free function
//! has no branch that could differ. Intermediate lemmas give one statement per
//! guard (see the `lemma_*_guards` names).
//!
//! The facts used: `parse_spec` => `validate_spec` and `fits_in` hold for each
//! element; `eq_step` emits `dst_offset >= previous dst end` (the unsigned
//! `dst_skip` is added to the running end), the validated equivalences are
//! bounded by the old/new regions, their lengths sum to at most `u32::MAX`,
//! and `raw_step` offsets are strictly increasing.

use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use crate::apply_spec::*;
#[cfg(verus_keep_ghost)]
use crate::crc32::crc32_spec;
#[cfg(verus_keep_ghost)]
use crate::patch_spec::*;
#[cfg(verus_keep_ghost)]
use crate::refs_spec::*;

verus! {

// ---------------------------------------------------------------------------
// Guard-free variants
// ---------------------------------------------------------------------------

pub open spec fn copy_one_ng(old: Seq<u8>, st: CopySt, e: Equivalence) -> Option<CopySt> {
    match extra_step(st.extra, (e.dst_offset as int - st.out.len()) as u32) {
        (None, _) => None,
        (Some(chunk), rest) => Some(
            CopySt {
                out: st.out + chunk + old.subrange(
                    e.src_offset as int,
                    e.src_offset as int + e.length as int,
                ),
                extra: rest,
            },
        ),
    }
}

pub open spec fn copy_rec_ng(old: Seq<u8>, eqs: Seq<Equivalence>, st: CopySt) -> Option<CopySt>
    decreases eqs.len(),
{
    if eqs.len() == 0 {
        Some(st)
    } else {
        match copy_one_ng(old, st, eqs[0]) {
            None => None,
            Some(st2) => copy_rec_ng(old, eqs.skip(1), st2),
        }
    }
}

pub open spec fn copy_finish_ng(st: CopySt, eq_rest: SEqState, new_len: nat) -> Option<Seq<u8>> {
    match extra_step(st.extra, (new_len - st.out.len()) as u32) {
        (None, _) => None,
        (Some(chunk), rest) => if eq_done(eq_rest) && rest.len() == 0 {
            Some(st.out + chunk)
        } else {
            None
        },
    }
}

pub open spec fn apply_copy_ng(old_region: Seq<u8>, e: SElement, new_len: nat) -> Option<Seq<u8>> {
    let eqs = equivalences_spec(e.src_skip, e.dst_skip, e.copy_count);
    let eq_rest = equivalences_rest(e.src_skip, e.dst_skip, e.copy_count);
    match copy_rec_ng(old_region, eqs, CopySt { out: Seq::empty(), extra: e.extra_data }) {
        None => None,
        Some(st) => copy_finish_ng(st, eq_rest, new_len),
    }
}

pub open spec fn eq_advance_ng(st: SEqState, cur: Option<Equivalence>, base: int, off: u32) -> (
    Option<Equivalence>,
    SEqState,
    int,
)
    decreases st.copy_count.len(), (if cur is Some {
        1nat
    } else {
        0nat
    }),
    via eq_advance_ng_decreases
{
    match cur {
        None => (None, st, base),
        Some(eq) => if base + eq.length as int <= off as int {
            let (n, st2) = eq_step(st);
            eq_advance_ng(st2, n, base + eq.length as int, off)
        } else {
            (cur, st, base)
        },
    }
}

#[verifier::decreases_by]
proof fn eq_advance_ng_decreases(st: SEqState, cur: Option<Equivalence>, base: int, off: u32) {
    lemma_eq_step_shrinks(st);
    lemma_eq_step_len(st);
}

pub open spec fn raw_one_ng(s: RawSt, d: RawDeltaUnit) -> Option<RawSt> {
    let (cur, eqst, base) = eq_advance_ng(s.eqst, s.cur, s.base, d.copy_offset);
    match cur {
        None => None,
        Some(eq) => {
            let idx = eq.dst_offset as int - base + d.copy_offset as int;
            Some(
                RawSt {
                    img: s.img.update(idx, ((s.img[idx] as int + d.diff as int) % 256) as u8),
                    eqst,
                    cur,
                    base,
                },
            )
        },
    }
}

pub open spec fn raw_loop_ng(rst: SRawState, s: RawSt) -> Option<Seq<u8>>
    decreases rst.skip.len(),
    via raw_loop_ng_decreases
{
    match raw_step(rst) {
        (None, rst2) => if raw_done(rst2) {
            Some(s.img)
        } else {
            None
        },
        (Some(d), rst2) => match raw_one_ng(s, d) {
            None => None,
            Some(s2) => raw_loop_ng(rst2, s2),
        },
    }
}

#[verifier::decreases_by]
proof fn raw_loop_ng_decreases(rst: SRawState, s: RawSt) {
    lemma_raw_step_shrinks(rst);
}

pub open spec fn apply_raw_delta_ng(img: Seq<u8>, e: SElement) -> Option<Seq<u8>> {
    let (cur0, st0) = eq_step(eq_init(e.src_skip, e.dst_skip, e.copy_count));
    raw_loop_ng(
        raw_init(e.raw_delta_skip, e.raw_delta_diff),
        RawSt { img, eqst: st0, cur: cur0, base: 0 },
    )
}

/// Guard-free `apply_refs_spec`: the same function without the
/// `checked_cast` size guard of `apply_refs_dis`.
pub open spec fn apply_refs_ng(old: Seq<u8>, img: Seq<u8>, e: SElement) -> Option<Seq<u8>> {
    if e.em.exe_type == EXE_TYPE_NOOP {
        if e.reference_delta.len() == 0 {
            Some(img)
        } else {
            None
        }
    } else {
        refs_core(old, img, e)
    }
}

pub open spec fn apply_element_ng(old_region: Seq<u8>, e: SElement, new_len: nat) -> Option<
    Seq<u8>,
> {
    match apply_copy_ng(old_region, e, new_len) {
        None => None,
        Some(img) => match apply_raw_delta_ng(img, e) {
            None => None,
            Some(img2) => apply_refs_ng(old_region, img2, e),
        },
    }
}

pub open spec fn apply_elements_ng(old: Seq<u8>, els: Seq<SElement>, k: nat) -> Option<Seq<u8>>
    recommends
        k <= els.len(),
    decreases k,
{
    if k == 0 {
        Some(Seq::empty())
    } else {
        match apply_elements_ng(old, els, (k - 1) as nat) {
            None => None,
            Some(acc) => {
                let e = els[k - 1];
                let a = e.em.old_offset as int;
                match apply_element_ng(
                    old.subrange(a, a + e.em.old_length as int),
                    e,
                    e.em.new_length as nat,
                ) {
                    None => None,
                    Some(o) => Some(acc + o),
                }
            },
        }
    }
}

pub open spec fn apply_spec_ng(old: Seq<u8>, patch: Seq<u8>) -> Result<Seq<u8>, Status> {
    match parse_spec(patch) {
        None => Err(Status::PatchReadError),
        Some(p) => if old.len() != p.header.old_size || crc32_spec(old) != p.header.old_crc {
            Err(Status::InvalidOldImage)
        } else {
            match apply_elements_ng(old, p.elements, p.elements.len()) {
                None => Err(Status::Fatal),
                Some(out) => if out.len() != p.header.new_size || crc32_spec(out)
                    != p.header.new_crc {
                    Err(Status::InvalidNewImage)
                } else {
                    Ok(out)
                },
            }
        },
    }
}

// ---------------------------------------------------------------------------
// Equivalence-stream facts
// ---------------------------------------------------------------------------

proof fn lemma_eq_step_dst_chain(st: SEqState, src_offset: u32, length: u32)
    ensures
        eq_step_dst(st, src_offset, length).0 is Some ==> {
            let e = eq_step_dst(st, src_offset, length).0->0;
            &&& st.prev_dst is Some
            &&& e.dst_offset as int >= st.prev_dst->0 as int
            &&& eq_step_dst(st, src_offset, length).1.prev_dst is Some
            &&& eq_step_dst(st, src_offset, length).1.prev_dst->0 as int == e.dst_offset as int
                + e.length as int
        },
{
}

proof fn lemma_eq_step_src_chain(st: SEqState, length: u32)
    ensures
        eq_step_src(st, length).0 is Some ==> {
            let e = eq_step_src(st, length).0->0;
            &&& st.prev_dst is Some
            &&& e.dst_offset as int >= st.prev_dst->0 as int
            &&& eq_step_src(st, length).1.prev_dst is Some
            &&& eq_step_src(st, length).1.prev_dst->0 as int == e.dst_offset as int
                + e.length as int
        },
{
    let (d_r, ss) = pvi(st.src_skip);
    let st1 = SEqState { src_skip: ss, ..st };
    if d_r is Some && st1.prev_src is Some {
        let src = st1.prev_src->0 as int + d_r->0 as int;
        if 0 <= src && src <= U32_MAX && src + length as int <= U32_MAX {
            let st2 = SEqState { prev_src: Some((src + length as int) as u32), ..st1 };
            lemma_eq_step_dst_chain(st2, src as u32, length);
        }
    }
}

/// A produced equivalence starts at or after the previous destination end and
/// the new running end is its own end.
proof fn lemma_eq_step_chain(st: SEqState)
    ensures
        eq_step(st).0 is Some ==> {
            let e = eq_step(st).0->0;
            &&& st.prev_dst is Some
            &&& e.dst_offset as int >= st.prev_dst->0 as int
            &&& eq_step(st).1.prev_dst is Some
            &&& eq_step(st).1.prev_dst->0 as int == e.dst_offset as int + e.length as int
        },
{
    if st.src_skip.len() != 0 && st.dst_skip.len() != 0 && st.copy_count.len() != 0 {
        let (len_r, cc) = pvu(st.copy_count);
        let st1 = SEqState { copy_count: cc, ..st };
        if len_r is Some {
            lemma_eq_step_src_chain(st1, len_r->0);
        }
    }
}

/// `eqs` are laid out in increasing, non-overlapping destination order,
/// starting at or after `p`.
pub open spec fn dst_chain(eqs: Seq<Equivalence>, p: int) -> bool
    decreases eqs.len(),
{
    if eqs.len() == 0 {
        true
    } else {
        eqs[0].dst_offset as int >= p && dst_chain(
            eqs.skip(1),
            eqs[0].dst_offset as int + eqs[0].length as int,
        )
    }
}

proof fn lemma_eq_run_unfold(st: SEqState)
    ensures
        eq_run(st).0.len() == 0 ==> eq_step(st).0 is None,
        eq_run(st).0.len() > 0 ==> eq_step(st).0 == Some(eq_run(st).0[0]) && eq_run(
            eq_step(st).1,
        ).0 == eq_run(st).0.skip(1),
{
    lemma_eq_step_shrinks(st);
    let (o, st2) = eq_step(st);
    if o is Some {
        let r = eq_run(st2).0;
        assert(eq_run(st).0 == seq![o->0].add(r));
        assert(eq_run(st).0.skip(1) =~= r);
    }
}

proof fn lemma_eq_run_chain(st: SEqState)
    requires
        st.prev_dst is Some,
    ensures
        dst_chain(eq_run(st).0, st.prev_dst->0 as int),
    decreases st.copy_count.len(),
{
    lemma_eq_step_shrinks(st);
    lemma_eq_step_chain(st);
    lemma_eq_run_unfold(st);
    let (o, st2) = eq_step(st);
    if o is Some {
        lemma_eq_run_chain(st2);
    }
}

/// Offsets and bounds of one equivalence against the old/new regions.
pub open spec fn bounded_at(e: Equivalence, old_len: int, new_len: int) -> bool {
    e.src_offset as int + e.length as int <= old_len && e.dst_offset as int + e.length as int
        <= new_len
}

/// Everything `copy_one` needs from the remaining equivalences `eqs` when the
/// output so far has length `p`.
pub open spec fn eqs_chain(eqs: Seq<Equivalence>, p: int, old_len: int, new_len: int) -> bool
    decreases eqs.len(),
{
    if eqs.len() == 0 {
        true
    } else {
        &&& eqs[0].dst_offset as int >= p
        &&& bounded_at(eqs[0], old_len, new_len)
        &&& eqs_chain(
            eqs.skip(1),
            eqs[0].dst_offset as int + eqs[0].length as int,
            old_len,
            new_len,
        )
    }
}

proof fn lemma_chain_combine(eqs: Seq<Equivalence>, p: int, ol: int, nl: int)
    requires
        dst_chain(eqs, p),
        forall|i: int| 0 <= i < eqs.len() ==> #[trigger] bounded_at(eqs[i], ol, nl),
    ensures
        eqs_chain(eqs, p, ol, nl),
    decreases eqs.len(),
{
    if eqs.len() > 0 {
        let rest = eqs.skip(1);
        assert forall|i: int| 0 <= i < rest.len() implies #[trigger] bounded_at(rest[i], ol, nl) by {
            assert(rest[i] == eqs[i + 1]);
        }
        lemma_chain_combine(rest, eqs[0].dst_offset as int + eqs[0].length as int, ol, nl);
    }
}

/// What `validate_spec` + the stream semantics give for one element.
proof fn lemma_validated_eqs(e: SElement)
    requires
        validate_spec(e.em, e.src_skip, e.dst_skip, e.copy_count, e.extra_data.len() as int),
    ensures
        eqs_chain(
            equivalences_spec(e.src_skip, e.dst_skip, e.copy_count),
            0,
            e.em.old_length as int,
            e.em.new_length as int,
        ),
        sum_len(
            equivalences_spec(e.src_skip, e.dst_skip, e.copy_count),
            equivalences_spec(e.src_skip, e.dst_skip, e.copy_count).len(),
        ) <= U32_MAX,
{
    let eqs = equivalences_spec(e.src_skip, e.dst_skip, e.copy_count);
    let st = eq_init(e.src_skip, e.dst_skip, e.copy_count);
    lemma_eq_run_chain(st);
    assert forall|i: int| 0 <= i < eqs.len() implies #[trigger] bounded_at(
        eqs[i],
        e.em.old_length as int,
        e.em.new_length as int,
    ) by {
        assert(eq_ok_at(eqs, i, e.em.old_length as int, e.em.new_length as int));
    }
    lemma_chain_combine(eqs, 0, e.em.old_length as int, e.em.new_length as int);
}

// ---------------------------------------------------------------------------
// Guards of the copy step
// ---------------------------------------------------------------------------

/// `copy_one`'s two guards (`dst_offset < out.len()`, source range beyond the
/// old region) and the loop as a whole.
proof fn lemma_copy_rec_guards(old: Seq<u8>, eqs: Seq<Equivalence>, st: CopySt, nl: int)
    requires
        eqs_chain(eqs, st.out.len() as int, old.len() as int, nl),
        st.out.len() <= nl,
    ensures
        copy_rec(old, eqs, st) == copy_rec_ng(old, eqs, st),
        copy_rec(old, eqs, st) is Some ==> copy_rec(old, eqs, st)->0.out.len() <= nl,
    decreases eqs.len(),
{
    if eqs.len() > 0 {
        let e = eqs[0];
        let gap = e.dst_offset as int - st.out.len();
        assert(gap >= 0);
        let (c, rest) = extra_step(st.extra, gap as u32);
        if c is Some {
            let st2 = CopySt {
                out: st.out + c->0 + old.subrange(
                    e.src_offset as int,
                    e.src_offset as int + e.length as int,
                ),
                extra: rest,
            };
            assert(c->0.len() == gap);
            assert(st2.out.len() == e.dst_offset as int + e.length as int);
            lemma_copy_rec_guards(old, eqs.skip(1), st2, nl);
        }
    }
}

/// `copy_finish`'s guard (`out.len() > new_len` / gap beyond `u32`).
proof fn lemma_copy_finish_guards(st: CopySt, eq_rest: SEqState, nl: nat)
    requires
        st.out.len() <= nl,
        nl <= U32_MAX,
    ensures
        copy_finish(st, eq_rest, nl) == copy_finish_ng(st, eq_rest, nl),
        copy_finish(st, eq_rest, nl) is Some ==> copy_finish(st, eq_rest, nl)->0.len() == nl,
{
    let gap = nl - st.out.len();
    let (c, rest) = extra_step(st.extra, gap as u32);
    if c is Some {
        assert(c->0.len() == gap);
    }
}

/// Both copy guards for a validated element: `apply_copy_spec` equals its
/// guard-free variant and its result has exactly `new_len` bytes.
pub proof fn lemma_apply_copy_guards(old_region: Seq<u8>, e: SElement, new_len: nat)
    requires
        validate_spec(e.em, e.src_skip, e.dst_skip, e.copy_count, e.extra_data.len() as int),
        old_region.len() == e.em.old_length,
        new_len == e.em.new_length,
    ensures
        apply_copy_spec(old_region, e, new_len) == apply_copy_ng(old_region, e, new_len),
        apply_copy_spec(old_region, e, new_len) is Some ==> apply_copy_spec(
            old_region,
            e,
            new_len,
        )->0.len() == new_len,
{
    lemma_validated_eqs(e);
    let eqs = equivalences_spec(e.src_skip, e.dst_skip, e.copy_count);
    let eq_rest = equivalences_rest(e.src_skip, e.dst_skip, e.copy_count);
    let st0 = CopySt { out: Seq::empty(), extra: e.extra_data };
    lemma_copy_rec_guards(old_region, eqs, st0, new_len as int);
    if copy_rec(old_region, eqs, st0) is Some {
        lemma_copy_finish_guards(copy_rec(old_region, eqs, st0)->0, eq_rest, new_len);
    }
}

// ---------------------------------------------------------------------------
// Guards of the raw-delta step
// ---------------------------------------------------------------------------

/// Cursor invariant of `ApplyRawDelta` against the full equivalence list:
/// `cur` is `full[j]`, `base` is the sum of the first `j` lengths and the
/// source state is positioned just after `full[j]`.
pub open spec fn eq_inv_at(
    full: Seq<Equivalence>,
    j: int,
    st: SEqState,
    cur: Option<Equivalence>,
    base: int,
) -> bool {
    &&& 0 <= j <= full.len()
    &&& base == sum_len(full, j as nat)
    &&& (j < full.len() ==> cur == Some(full[j]) && eq_run(st).0 == full.skip(j + 1))
    &&& (j == full.len() ==> cur is None)
}

/// `eq_advance`'s guard (`base + length > u32::MAX`) is false, and the cursor
/// invariant plus `base <= off < base + length` hold afterwards.
proof fn lemma_eq_advance_guards(
    full: Seq<Equivalence>,
    j: int,
    st: SEqState,
    cur: Option<Equivalence>,
    base: int,
    off: u32,
)
    requires
        eq_inv_at(full, j, st, cur, base),
        base <= off as int,
        sum_len(full, full.len()) <= U32_MAX,
    ensures
        eq_advance(st, cur, base, off) == eq_advance_ng(st, cur, base, off),
        ({
            let (c2, st2, b2) = eq_advance(st, cur, base, off);
            &&& exists|j2: int| eq_inv_at(full, j2, st2, c2, b2)
            &&& b2 <= off as int
            &&& (c2 is Some ==> (off as int) < b2 + c2->0.length as int)
        }),
    decreases st.copy_count.len(), (if cur is Some {
        1nat
    } else {
        0nat
    }),
{
    if cur is Some {
        let eq = cur->0;
        assert(j < full.len());
        assert(eq == full[j]);
        lemma_sum_len_mono(full, (j + 1) as nat, full.len());
        assert(sum_len(full, (j + 1) as nat) == base + eq.length as int);
        if base + eq.length as int <= off as int {
            lemma_eq_run_unfold(st);
            lemma_eq_step_shrinks(st);
            lemma_eq_step_len(st);
            let (n, st2) = eq_step(st);
            if j + 1 < full.len() {
                assert(full.skip(j + 1).skip(1) =~= full.skip(j + 2));
            } else {
                assert(full.skip(j + 1).len() == 0);
            }
            assert(eq_inv_at(full, j + 1, st2, n, base + eq.length as int));
            lemma_eq_advance_guards(full, j + 1, st2, n, base + eq.length as int, off);
        } else {
            assert(eq_inv_at(full, j, st, cur, base));
        }
    } else {
        assert(eq_inv_at(full, j, st, cur, base));
    }
}

proof fn lemma_raw_step_props(st: SRawState)
    ensures
        raw_step(st).0 is Some ==> {
            let d = raw_step(st).0->0;
            &&& st.comp is Some
            &&& d.copy_offset as int >= st.comp->0 as int
            &&& raw_step(st).1.comp is Some
            &&& raw_step(st).1.comp->0 as int == d.copy_offset as int + 1
        },
{
}

pub open spec fn dst_bounded(full: Seq<Equivalence>, nl: int) -> bool {
    forall|i: int| 0 <= i < full.len() ==> #[trigger] full[i].dst_offset as int + full[i].length as int <= nl
}

/// `raw_one`'s guard (`idx` outside the image) and `eq_advance`'s guard.
proof fn lemma_raw_one_guards(full: Seq<Equivalence>, nl: int, s: RawSt, d: RawDeltaUnit, j: int)
    requires
        eq_inv_at(full, j, s.eqst, s.cur, s.base),
        s.base <= d.copy_offset as int,
        sum_len(full, full.len()) <= U32_MAX,
        s.img.len() == nl,
        dst_bounded(full, nl),
    ensures
        raw_one(s, d) == raw_one_ng(s, d),
        raw_one(s, d) is Some ==> ({
            let r = raw_one(s, d)->0;
            &&& r.img.len() == nl
            &&& r.base <= d.copy_offset as int
            &&& exists|j2: int| eq_inv_at(full, j2, r.eqst, r.cur, r.base)
        }),
{
    lemma_eq_advance_guards(full, j, s.eqst, s.cur, s.base, d.copy_offset);
    let (c2, st2, b2) = eq_advance(s.eqst, s.cur, s.base, d.copy_offset);
    if c2 is Some {
        let j2 = choose|j2: int| eq_inv_at(full, j2, st2, c2, b2);
        assert(j2 < full.len());
        assert(c2->0 == full[j2]);
        assert(full[j2].dst_offset as int + full[j2].length as int <= nl);
    }
}

proof fn lemma_raw_loop_guards(
    full: Seq<Equivalence>,
    nl: int,
    rst: SRawState,
    s: RawSt,
    j: int,
)
    requires
        eq_inv_at(full, j, s.eqst, s.cur, s.base),
        rst.comp is Some ==> s.base <= rst.comp->0 as int,
        sum_len(full, full.len()) <= U32_MAX,
        s.img.len() == nl,
        dst_bounded(full, nl),
    ensures
        raw_loop(rst, s) == raw_loop_ng(rst, s),
    decreases rst.skip.len(),
{
    lemma_raw_step_shrinks(rst);
    lemma_raw_step_props(rst);
    let (od, rst2) = raw_step(rst);
    if od is Some {
        let d = od->0;
        lemma_raw_one_guards(full, nl, s, d, j);
        if raw_one(s, d) is Some {
            let s2 = raw_one(s, d)->0;
            let j2 = choose|j2: int| eq_inv_at(full, j2, s2.eqst, s2.cur, s2.base);
            lemma_raw_loop_guards(full, nl, rst2, s2, j2);
        }
    }
}

/// `apply_raw_delta_spec`'s guards for a validated element whose copy step
/// produced an image of `new_len` bytes.
pub proof fn lemma_apply_raw_delta_guards(img: Seq<u8>, e: SElement)
    requires
        validate_spec(e.em, e.src_skip, e.dst_skip, e.copy_count, e.extra_data.len() as int),
        img.len() == e.em.new_length,
    ensures
        apply_raw_delta_spec(img, e) == apply_raw_delta_ng(img, e),
{
    lemma_validated_eqs(e);
    let full = equivalences_spec(e.src_skip, e.dst_skip, e.copy_count);
    let nl = e.em.new_length as int;
    let init = eq_init(e.src_skip, e.dst_skip, e.copy_count);
    lemma_eq_run_unfold(init);
    let (cur0, st0) = eq_step(init);
    // eqs_chain gives the destination bounds of every element of `full`.
    lemma_chain_bounds(full, 0, e.em.old_length as int, nl);
    if full.len() > 0 {
        assert(full.skip(1).len() == full.len() - 1);
    }
    assert(eq_inv_at(full, 0, st0, cur0, 0));
    lemma_raw_loop_guards(
        full,
        nl,
        raw_init(e.raw_delta_skip, e.raw_delta_diff),
        RawSt { img, eqst: st0, cur: cur0, base: 0 },
        0,
    );
}

proof fn lemma_chain_bounds(eqs: Seq<Equivalence>, p: int, ol: int, nl: int)
    requires
        eqs_chain(eqs, p, ol, nl),
    ensures
        dst_bounded(eqs, nl),
    decreases eqs.len(),
{
    if eqs.len() > 0 {
        let rest = eqs.skip(1);
        lemma_chain_bounds(rest, eqs[0].dst_offset as int + eqs[0].length as int, ol, nl);
        assert forall|i: int| 0 <= i < eqs.len() implies #[trigger] eqs[i].dst_offset as int
            + eqs[i].length as int <= nl by {
            if i > 0 {
                assert(rest[i - 1] == eqs[i]);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Element and whole patch
// ---------------------------------------------------------------------------

/// The copy step produces exactly `new_len` bytes.
proof fn lemma_copy_len(old_region: Seq<u8>, e: SElement, new_len: nat)
    ensures
        apply_copy_spec(old_region, e, new_len) is Some ==> apply_copy_spec(
            old_region,
            e,
            new_len,
        )->0.len() == new_len,
{
    let eqs = equivalences_spec(e.src_skip, e.dst_skip, e.copy_count);
    let eq_rest = equivalences_rest(e.src_skip, e.dst_skip, e.copy_count);
    if let Some(st) = copy_rec(
        old_region,
        eqs,
        CopySt { out: Seq::empty(), extra: e.extra_data },
    ) {
        if let Some(v) = copy_finish(st, eq_rest, new_len) {
            let gap = new_len - st.out.len();
            assert(extra_step(st.extra, gap as u32).0 is Some);
            let chunk = extra_step(st.extra, gap as u32).0->0;
            assert(chunk.len() == gap);
        }
    }
}

/// The raw-delta step keeps the image length.
proof fn lemma_raw_loop_len(rst: SRawState, s: RawSt)
    ensures
        raw_loop(rst, s) is Some ==> raw_loop(rst, s)->0.len() == s.img.len(),
    decreases rst.skip.len(),
{
    lemma_raw_step_shrinks(rst);
    match raw_step(rst) {
        (None, rst2) => {},
        (Some(d), rst2) => {
            if let Some(s2) = raw_one(s, d) {
                lemma_raw_loop_len(rst2, s2);
            }
        },
    }
}

/// `apply_refs_spec` equals its guard-free twin whenever both images fit `u32`.
proof fn lemma_refs_guards(old: Seq<u8>, img: Seq<u8>, e: SElement)
    requires
        old.len() <= U32_MAX,
        img.len() <= U32_MAX,
    ensures
        apply_refs_spec(old, img, e) == apply_refs_ng(old, img, e),
{
}

pub proof fn lemma_apply_element_guards(old_region: Seq<u8>, e: SElement, new_len: nat)
    requires
        validate_spec(e.em, e.src_skip, e.dst_skip, e.copy_count, e.extra_data.len() as int),
        old_region.len() == e.em.old_length,
        new_len == e.em.new_length,
    ensures
        apply_element_spec(old_region, e, new_len) == apply_element_ng(old_region, e, new_len),
{
    lemma_apply_copy_guards(old_region, e, new_len);
    if apply_copy_spec(old_region, e, new_len) is Some {
        lemma_apply_raw_delta_guards(apply_copy_spec(old_region, e, new_len)->0, e);
    }
    lemma_copy_len(old_region, e, new_len);
    if let Some(img) = apply_copy_spec(old_region, e, new_len) {
        let (cur0, st0) = eq_step(eq_init(e.src_skip, e.dst_skip, e.copy_count));
        lemma_raw_loop_len(
            raw_init(e.raw_delta_skip, e.raw_delta_diff),
            RawSt { img, eqst: st0, cur: cur0, base: 0 },
        );
        if let Some(img2) = apply_raw_delta_spec(img, e) {
            lemma_refs_guards(old_region, img2, e);
        }
    }
}

pub open spec fn elem_valid(h: SPatchHeader, e: SElement) -> bool {
    &&& fits_in(e.em.old_offset, e.em.old_length, h.old_size)
    &&& fits_in(e.em.new_offset, e.em.new_length, h.new_size)
    &&& validate_spec(e.em, e.src_skip, e.dst_skip, e.copy_count, e.extra_data.len() as int)
}

pub open spec fn elems_valid(h: SPatchHeader, els: Seq<SElement>) -> bool {
    forall|i: int| 0 <= i < els.len() ==> #[trigger] elem_valid(h, els[i])
}

proof fn lemma_p_element_validated(s: Seq<u8>)
    ensures
        p_element(s) is Some ==> {
            let e = (p_element(s)->0).0;
            validate_spec(e.em, e.src_skip, e.dst_skip, e.copy_count, e.extra_data.len() as int)
        },
{
    reveal(p_element);
}

/// Every element of an accepted patch is `elem_valid`.
proof fn lemma_p_elements_valid(
    s: Seq<u8>,
    n: nat,
    h: SPatchHeader,
    cur: u32,
    acc: Seq<SElement>,
)
    requires
        elems_valid(h, acc),
    ensures
        p_elements(s, n, h, cur, acc) is Some ==> elems_valid(h, (p_elements(s, n, h, cur, acc)->0).0),
    decreases n,
{
    if n > 0 {
        lemma_p_element_validated(s);
        if let Some((e, s1)) = p_element(s) {
            if fits_in(e.em.old_offset, e.em.old_length, h.old_size) && fits_in(
                e.em.new_offset,
                e.em.new_length,
                h.new_size,
            ) && e.em.new_offset == cur {
                let acc2 = acc.push(e);
                assert forall|i: int| 0 <= i < acc2.len() implies #[trigger] elem_valid(h, acc2[i]) by {
                    if i < acc.len() {
                        assert(acc2[i] == acc[i]);
                    } else {
                        assert(acc2[i] == e);
                    }
                }
                lemma_p_elements_valid(
                    s1,
                    (n - 1) as nat,
                    h,
                    end_offset(e.em.new_offset, e.em.new_length),
                    acc2,
                );
            }
        }
    }
}

proof fn lemma_apply_elements_guards(old: Seq<u8>, h: SPatchHeader, els: Seq<SElement>, k: nat)
    requires
        k <= els.len(),
        elems_valid(h, els),
        old.len() == h.old_size,
    ensures
        apply_elements(old, els, k) == apply_elements_ng(old, els, k),
    decreases k,
{
    if k > 0 {
        lemma_apply_elements_guards(old, h, els, (k - 1) as nat);
        let e = els[k as int - 1];
        assert(elem_valid(h, e));
        let a = e.em.old_offset as int;
        let b = a + e.em.old_length as int;
        assert(b <= old.len());
        lemma_apply_element_guards(old.subrange(a, b), e, e.em.new_length as nat);
    }
}

/// Task A, main result: for every `old` and `patch`, `apply_spec` equals the
/// guard-free `apply_spec_ng`. Hence none of the `GUARD (unreachable)` branches
/// of `copy_one`, `copy_finish`, `eq_advance`, `raw_one`, `apply_elements`
/// can be taken on a patch accepted by `parse_spec` (nor, a fortiori, can the
/// C++ `CHECK`s / `offset_t` wraparounds they model).
pub proof fn lemma_guards_unreachable(old: Seq<u8>, patch: Seq<u8>)
    ensures
        apply_spec(old, patch) == apply_spec_ng(old, patch),
{
    if let Some(p) = parse_spec(patch) {
        if old.len() == p.header.old_size && crc32_spec(old) == p.header.old_crc {
            let (h, s) = p_header(patch)->0;
            let (ec, s2) = p_u32(s)->0;
            lemma_p_elements_valid(s2, ec as nat, h, 0u32, Seq::empty());
            assert(elems_valid(h, Seq::<SElement>::empty()));
            assert(p.header == h);
            lemma_apply_elements_guards(old, h, p.elements, p.elements.len());
        }
    }
}

} // verus!
