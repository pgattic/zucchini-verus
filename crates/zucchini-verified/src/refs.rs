//! Verified `ApplyReferencesCorrection`: exec functions proven equal to the
//! specs of `refs_spec.rs`, generic over the trusted [`Disasm`] boundary
//! (`disasm_model.rs`). Each function mirrors one spec function; loops carry
//! the spec recursion as invariant.

#![allow(clippy::ptr_arg, clippy::too_many_arguments, clippy::len_zero)]

use vstd::prelude::*;

use crate::disasm_model::{Disasm, RefTraits, Reference};
use crate::offset_mapper::{src_end_exec, OffsetMapper};
use crate::patch::{ElementReader, Pool};
use crate::patch_spec::Equivalence;
use crate::patch_streams::ReferenceDeltaSource;
use crate::refs_spec::RCtx;
use crate::target_pool::TargetPool;
#[cfg(verus_keep_ghost)]
use crate::disasm_model::{dm_groups, dm_parse, dm_read};
#[cfg(verus_keep_ghost)]
use crate::offset_mapper::{om_new_spec, sorted_src, src_end};
#[cfg(verus_keep_ghost)]
use crate::patch::pools_view;
#[cfg(verus_keep_ghost)]
use crate::patch_spec::*;
#[cfg(verus_keep_ghost)]
use crate::refs_spec::*;
#[cfg(verus_keep_ghost)]
use crate::sort::sorted;
#[cfg(verus_keep_ghost)]
use crate::target_pool::{filter_and_project_spec, insert_targets_spec};

verus! {

// ---------------------------------------------------------------------------
// Collecting streams
// ---------------------------------------------------------------------------

/// Drains a fresh `EquivalenceSource` of the element.
pub fn collect_equivalences(er: &ElementReader<'_>) -> (r: Vec<Equivalence>)
    ensures
        r@ == equivalences_spec(er@.src_skip, er@.dst_skip, er@.copy_count),
{
    let mut src = er.equivalence_source();
    let mut out: Vec<Equivalence> = Vec::new();
    let ghost full = equivalences_spec(er@.src_skip, er@.dst_skip, er@.copy_count);
    let ghost mut cur = src@;
    proof {
        assert(out@ + eq_run(cur).0 =~= full);
    }
    loop
        invariant_except_break
            src@ == cur,
        invariant
            full == out@ + eq_run(cur).0,
        ensures
            out@ == full,
        decreases cur.copy_count.len(),
    {
        let ghost s0 = cur;
        let r = src.get_next();
        match r {
            None => {
                proof {
                    assert(eq_step(s0).0 is None);
                    assert(eq_run(s0).0 =~= Seq::<Equivalence>::empty());
                    assert(out@ + eq_run(s0).0 =~= out@);
                }
                break ;
            },
            Some(eq) => {
                proof {
                    lemma_eq_step_shrinks(s0);
                    assert(eq_run(s0).0 == seq![eq].add(eq_run(src@).0));
                }
                let ghost o0 = out@;
                out.push(eq);
                proof {
                    cur = src@;
                    assert(out@ + eq_run(cur).0 =~= o0 + eq_run(s0).0);
                }
            },
        }
    }
    out
}

/// Position of the first pool with tag `p`.
pub fn find_pool(pools: &Vec<Pool<'_>>, p: u8) -> (r: Option<usize>)
    ensures
        match r {
            Some(i) => i < pools@.len() && pools@[i as int].tag == p && forall|j: int|
                0 <= j < i ==> (#[trigger] pools@[j]).tag != p,
            None => forall|j: int| 0 <= j < pools@.len() ==> (#[trigger] pools@[j]).tag != p,
        },
{
    let mut i: usize = 0;
    while i < pools.len()
        invariant
            i <= pools@.len(),
            forall|j: int| 0 <= j < i ==> (#[trigger] pools@[j]).tag != p,
        decreases pools.len() - i,
    {
        if pools[i].tag == p {
            return Some(i);
        }
        i += 1;
    }
    None
}

proof fn lemma_pool_buf_skip(pools: Seq<(u8, Seq<u8>)>, p: u8, k: nat, i: nat)
    requires
        k <= i <= pools.len(),
        forall|j: int| k <= j < i ==> (#[trigger] pools[j]).0 != p,
    ensures
        pool_buf_from(pools, p, k) == pool_buf_from(pools, p, i),
    decreases i - k,
{
    if k < i {
        lemma_pool_buf_skip(pools, p, k + 1, i);
    }
}

/// `GetExtraTargetSource(p)` drained, with its `Done()` check.
pub fn extra_targets(er: &ElementReader<'_>, p: u8) -> (r: Option<Vec<u32>>)
    ensures
        match pool_extra(er@.pools, p) {
            Some(ts) => r is Some && r->0@ == ts,
            None => r is None,
        },
{
    let ghost view = er@.pools;
    proof {
        assert forall|j: int| 0 <= j < er.pools@.len() implies pools_view(er.pools@)[j].0
            == (#[trigger] er.pools@[j]).tag by {
            assert(pools_view(er.pools@)[j] == er.pools@[j]@);
        }
    }
    match find_pool(&er.pools, p) {
        None => {
            proof {
                lemma_pool_buf_skip(view, p, 0, view.len());
                let st = target_init(Seq::empty());
                assert(target_step(st).0 is None);
                assert(target_run(st) == (Seq::<u32>::empty(), st));
                assert(pool_buf(view, p) =~= Seq::<u8>::empty());
            }
            Some(Vec::new())
        },
        Some(i) => {
            let mut src = er.target_source(i);
            proof {
                lemma_pool_buf_skip(view, p, 0, i as nat);
            }
            let mut out: Vec<u32> = Vec::new();
            let ghost full = target_run(src@).0;
            let ghost fin = target_run(src@).1;
            let ghost mut cur = src@;
            proof {
                assert(out@ + target_run(cur).0 =~= full);
            }
            loop
                invariant_except_break
                    src@ == cur,
                invariant
                    full == out@ + target_run(cur).0,
                    fin == target_run(cur).1,
                ensures
                    out@ == full,
                    src@ == fin,
                decreases cur.targets.len(),
            {
                let ghost s0 = cur;
                let r = src.get_next();
                match r {
                    None => {
                        proof {
                            assert(target_step(s0).0 is None);
                            assert(target_run(s0) == (Seq::<u32>::empty(), src@));
                            assert(out@ + target_run(s0).0 =~= out@);
                        }
                        break ;
                    },
                    Some(t) => {
                        proof {
                            lemma_target_step_shrinks(s0);
                            assert(target_run(s0).0 == seq![t].add(target_run(src@).0));
                            assert(target_run(s0).1 == target_run(src@).1);
                        }
                        let ghost o0 = out@;
                        out.push(t);
                        proof {
                            cur = src@;
                            assert(out@ + target_run(cur).0 =~= o0 + target_run(s0).0);
                        }
                    },
                }
            }
            if src.done() {
                Some(out)
            } else {
                None
            }
        },
    }
}

// ---------------------------------------------------------------------------
// Groups and targets
// ---------------------------------------------------------------------------

/// `pool_groups[p]`: the groups of pool `p`, in order.
pub fn groups_of_pool_exec(og: &Vec<RefTraits>, p: u8) -> (r: Vec<RefTraits>)
    ensures
        r@ == groups_of_pool(og@, p, og@.len()),
{
    let mut r: Vec<RefTraits> = Vec::new();
    let mut i: usize = 0;
    while i < og.len()
        invariant
            i <= og@.len(),
            r@ == groups_of_pool(og@, p, i as nat),
        decreases og.len() - i,
    {
        if og[i].pool_tag == p {
            r.push(og[i]);
        }
        i += 1;
    }
    r
}

/// `ref_targets`.
pub fn ref_targets_exec(rs: &[Reference]) -> (r: Vec<u32>)
    ensures
        r@ == ref_targets(rs@),
{
    let mut r: Vec<u32> = Vec::new();
    let mut i: usize = 0;
    while i < rs.len()
        invariant
            i <= rs@.len(),
            r@ == ref_targets(rs@.subrange(0, i as int)),
        decreases rs.len() - i,
    {
        r.push(rs[i].target);
        proof {
            let a = rs@.subrange(0, i as int + 1);
            let b = rs@.subrange(0, i as int);
            assert(a.drop_last() =~= b);
            assert(a.last() == rs@[i as int]);
            assert(ref_targets(a) == ref_targets(b).push(rs@[i as int].target));
        }
        i += 1;
    }
    proof {
        assert(rs@.subrange(0, rs.len() as int) =~= rs@);
    }
    r
}

/// The old targets of a pool: `InsertTargets(GetReader(old))` per group.
pub fn old_targets<D: Disasm>(
    old_d: &mut D,
    sg: &Vec<RefTraits>,
    old_size: u32,
    Ghost(c): Ghost<RCtx>,
) -> (r: Option<TargetPool>)
    requires
        old(old_d).exe() == c.exe,
        old(old_d).img() == c.old,
        c.old.len() == old_size as int,
    ensures
        final(old_d).exe() == old(old_d).exe(),
        final(old_d).img() == old(old_d).img(),
        r is Some ==> sorted::<u32>(r->0@),
        match pool_old_targets(c, sg@, sg@.len()) {
            Some(t) => r is Some && r->0@ == t,
            None => r is None,
        },
{
    let mut tp = TargetPool::new();
    let mut k: usize = 0;
    while k < sg.len()
        invariant
            k <= sg@.len(),
            old_d.exe() == c.exe,
            old_d.img() == c.old,
            c.old.len() == old_size as int,
            sorted::<u32>(tp@),
            pool_old_targets(c, sg@, k as nat) == Some(tp@),
            old(old_d).exe() == c.exe,
            old(old_d).img() == c.old,
        decreases sg.len() - k,
    {
        let refs = match old_d.read(sg[k].type_tag, 0, old_size) {
            Some(v) => v,
            None => {
                proof {
                    assert(group_refs_all(c, sg@[k as int].type_tag) is None);
                    assert(pool_old_targets(c, sg@, k as nat + 1) is None);
                    lemma_old_targets_none(c, sg@, k as nat + 1, sg@.len());
                }
                return None;
            },
        };
        let ts = ref_targets_exec(&refs);
        tp.insert_targets(&ts);
        k += 1;
    }
    Some(tp)
}

/// Once a prefix fails, every longer prefix fails.
proof fn lemma_old_targets_none(c: RCtx, sg: Seq<RefTraits>, k: nat, m: nat)
    requires
        k <= m,
        pool_old_targets(c, sg, k) is None,
    ensures
        pool_old_targets(c, sg, m) is None,
    decreases m,
{
    if m > k {
        lemma_old_targets_none(c, sg, k, (m - 1) as nat);
    }
}

// ---------------------------------------------------------------------------
// Correcting references
// ---------------------------------------------------------------------------

/// `fix_refs` from index 0 for one equivalence's references.
pub fn fix_refs_exec(
    om: &OffsetMapper,
    targets: &TargetPool,
    eq: Equivalence,
    refs: &[Reference],
    rd: &mut ReferenceDeltaSource<'_>,
    out: &mut Vec<Reference>,
) -> (ok: bool)
    requires
        sorted_src(om@.eqs),
        sorted::<u32>(targets@),
    ensures
        match fix_refs(om@, targets@, eq, refs@, 0, old(rd)@, old(out)@) {
            Some((acc, rd2)) => ok && final(out)@ == acc && final(rd)@ == rd2,
            None => !ok,
        },
{
    let ghost target = fix_refs(om@, targets@, eq, refs@, 0, rd@, out@);
    let mut i: usize = 0;
    while i < refs.len()
        invariant
            i <= refs@.len(),
            sorted_src(om@.eqs),
            sorted::<u32>(targets@),
            target == fix_refs(om@, targets@, eq, refs@, 0, old(rd)@, old(out)@),
            target == fix_refs(om@, targets@, eq, refs@, i as nat, rd@, out@),
        decreases refs.len() - i,
    {
        let ghost rd0 = rd@;
        let ghost out0 = out@;
        let delta = match rd.get_next() {
            Some(d) => d,
            None => {
                proof {
                    assert(ref_step(rd0).0 is None);
                    assert(fix_refs(om@, targets@, eq, refs@, i as nat, rd0, out0) is None);
                }
                return false;
            },
        };
        let r = refs[i];
        let projected = om.extended_forward_project(r.target);
        let expected = targets.key_for_nearest_offset(projected);
        let key = expected.wrapping_add(delta as u32);
        if !targets.key_is_valid(key) {
            proof {
                assert(fix_ref(om@, targets@, eq, r, delta) is None);
                assert(fix_refs(om@, targets@, eq, refs@, i as nat, rd0, out0) is None);
            }
            return false;
        }
        let nr = Reference {
            location: r.location.wrapping_sub(eq.src_offset).wrapping_add(eq.dst_offset),
            target: targets.offset_for_key(key),
        };
        out.push(nr);
        proof {
            assert(fix_ref(om@, targets@, eq, r, delta) == Some(nr));
            assert(out@ == out0.push(nr));
        }
        i += 1;
    }
    true
}

/// `fix_eqs` from index 0 for group `tag`.
pub fn fix_eqs_exec<D: Disasm>(
    old_d: &mut D,
    eqs: &Vec<Equivalence>,
    om: &OffsetMapper,
    targets: &TargetPool,
    tag: u8,
    rd: &mut ReferenceDeltaSource<'_>,
    out: &mut Vec<Reference>,
    Ghost(c): Ghost<RCtx>,
) -> (ok: bool)
    requires
        old(old_d).exe() == c.exe,
        old(old_d).img() == c.old,
        eqs@ == c.eqs,
        om@ == c.om,
        sorted_src(om@.eqs),
        sorted::<u32>(targets@),
    ensures
        final(old_d).exe() == old(old_d).exe(),
        final(old_d).img() == old(old_d).img(),
        match fix_eqs(c, targets@, tag, 0, old(rd)@, old(out)@) {
            Some((acc, rd2)) => ok && final(out)@ == acc && final(rd)@ == rd2,
            None => !ok,
        },
{
    let ghost target = fix_eqs(c, targets@, tag, 0, rd@, out@);
    let mut j: usize = 0;
    while j < eqs.len()
        invariant
            j <= eqs@.len(),
            old_d.exe() == c.exe,
            old_d.img() == c.old,
            old(old_d).exe() == c.exe,
            old(old_d).img() == c.old,
            eqs@ == c.eqs,
            om@ == c.om,
            sorted_src(om@.eqs),
            sorted::<u32>(targets@),
            target == fix_eqs(c, targets@, tag, 0, old(rd)@, old(out)@),
            target == fix_eqs(c, targets@, tag, j as nat, rd@, out@),
        decreases eqs.len() - j,
    {
        let eq = eqs[j];
        let ghost rd0 = rd@;
        let ghost out0 = out@;
        let refs = match old_d.read(tag, eq.src_offset, src_end_exec(&eq)) {
            Some(v) => v,
            None => {
                proof {
                    assert(dm_read(c.exe, c.old, tag, eq.src_offset, src_end(eq)) is None);
                    assert(fix_eqs(c, targets@, tag, j as nat, rd0, out0) is None);
                }
                return false;
            },
        };
        if !fix_refs_exec(om, targets, eq, &refs, rd, out) {
            proof {
                assert(fix_eqs(c, targets@, tag, j as nat, rd0, out0) is None);
            }
            return false;
        }
        j += 1;
    }
    true
}

/// `do_group`: correct and write one old group.
pub fn do_group_exec<D: Disasm>(
    old_d: &mut D,
    new_d: &mut D,
    new_groups: &Vec<RefTraits>,
    eqs: &Vec<Equivalence>,
    om: &OffsetMapper,
    targets: &TargetPool,
    g: RefTraits,
    rd: &mut ReferenceDeltaSource<'_>,
    img: &mut Vec<u8>,
    Ghost(c): Ghost<RCtx>,
) -> (ok: bool)
    requires
        old(old_d).exe() == c.exe,
        old(old_d).img() == c.old,
        old(new_d).exe() == c.exe,
        old(new_d).img() == c.newp,
        new_groups@ == dm_groups(c.exe, c.newp),
        eqs@ == c.eqs,
        om@ == c.om,
        sorted_src(om@.eqs),
        sorted::<u32>(targets@),
    ensures
        final(old_d).exe() == old(old_d).exe(),
        final(old_d).img() == old(old_d).img(),
        final(new_d).exe() == old(new_d).exe(),
        final(new_d).img() == old(new_d).img(),
        match do_group(c, targets@, g, RSt { img: old(img)@, rd: old(rd)@ }) {
            Some(st) => ok && final(img)@ == st.img && final(rd)@ == st.rd,
            None => !ok,
        },
{
    if g.type_tag as usize >= new_groups.len() {
        return false;
    }
    let ghost rd0 = rd@;
    let mut refs: Vec<Reference> = Vec::new();
    proof {
        assert(refs@ =~= Seq::<Reference>::empty());
    }
    if !fix_eqs_exec(old_d, eqs, om, targets, g.type_tag, rd, &mut refs, Ghost(c)) {
        return false;
    }
    new_d.write(new_groups[g.type_tag as usize].type_tag, img.as_mut_slice(), &refs)
}

/// `do_groups` from index 0.
pub fn do_groups_exec<D: Disasm>(
    old_d: &mut D,
    new_d: &mut D,
    new_groups: &Vec<RefTraits>,
    eqs: &Vec<Equivalence>,
    om: &OffsetMapper,
    targets: &TargetPool,
    sg: &Vec<RefTraits>,
    rd: &mut ReferenceDeltaSource<'_>,
    img: &mut Vec<u8>,
    Ghost(c): Ghost<RCtx>,
) -> (ok: bool)
    requires
        old(old_d).exe() == c.exe,
        old(old_d).img() == c.old,
        old(new_d).exe() == c.exe,
        old(new_d).img() == c.newp,
        new_groups@ == dm_groups(c.exe, c.newp),
        eqs@ == c.eqs,
        om@ == c.om,
        sorted_src(om@.eqs),
        sorted::<u32>(targets@),
    ensures
        final(old_d).exe() == old(old_d).exe(),
        final(old_d).img() == old(old_d).img(),
        final(new_d).exe() == old(new_d).exe(),
        final(new_d).img() == old(new_d).img(),
        match do_groups(c, targets@, sg@, 0, RSt { img: old(img)@, rd: old(rd)@ }) {
            Some(st) => ok && final(img)@ == st.img && final(rd)@ == st.rd,
            None => !ok,
        },
{
    let ghost target = do_groups(c, targets@, sg@, 0, RSt { img: img@, rd: rd@ });
    let mut k: usize = 0;
    while k < sg.len()
        invariant
            k <= sg@.len(),
            old_d.exe() == c.exe,
            old_d.img() == c.old,
            new_d.exe() == c.exe,
            new_d.img() == c.newp,
            old(old_d).exe() == c.exe,
            old(old_d).img() == c.old,
            old(new_d).exe() == c.exe,
            old(new_d).img() == c.newp,
            new_groups@ == dm_groups(c.exe, c.newp),
            eqs@ == c.eqs,
            om@ == c.om,
            sorted_src(om@.eqs),
            sorted::<u32>(targets@),
            target == do_groups(c, targets@, sg@, 0, RSt { img: old(img)@, rd: old(rd)@ }),
            target == do_groups(c, targets@, sg@, k as nat, RSt { img: img@, rd: rd@ }),
        decreases sg.len() - k,
    {
        let ghost st0 = RSt { img: img@, rd: rd@ };
        if !do_group_exec(
            old_d,
            new_d,
            new_groups,
            eqs,
            om,
            targets,
            sg[k],
            rd,
            img,
            Ghost(c),
        ) {
            proof {
                assert(do_group(c, targets@, sg@[k as int], st0) is None);
                assert(do_groups(c, targets@, sg@, k as nat, st0) is None);
            }
            return false;
        }
        k += 1;
    }
    true
}

/// `do_pool` for tag `p`.
pub fn do_pool_exec<D: Disasm>(
    old_d: &mut D,
    new_d: &mut D,
    og: &Vec<RefTraits>,
    new_groups: &Vec<RefTraits>,
    eqs: &Vec<Equivalence>,
    om: &OffsetMapper,
    er: &ElementReader<'_>,
    p: u8,
    old_size: u32,
    rd: &mut ReferenceDeltaSource<'_>,
    img: &mut Vec<u8>,
    Ghost(c): Ghost<RCtx>,
) -> (ok: bool)
    requires
        old(old_d).exe() == c.exe,
        old(old_d).img() == c.old,
        old(new_d).exe() == c.exe,
        old(new_d).img() == c.newp,
        c.old.len() == old_size as int,
        new_groups@ == dm_groups(c.exe, c.newp),
        eqs@ == c.eqs,
        om@ == c.om,
        er@.pools == c.pools,
        sorted_src(om@.eqs),
    ensures
        final(old_d).exe() == old(old_d).exe(),
        final(old_d).img() == old(old_d).img(),
        final(new_d).exe() == old(new_d).exe(),
        final(new_d).img() == old(new_d).img(),
        match do_pool(c, og@, p, RSt { img: old(img)@, rd: old(rd)@ }) {
            Some(st) => ok && final(img)@ == st.img && final(rd)@ == st.rd,
            None => !ok,
        },
{
    let sg = groups_of_pool_exec(og, p);
    if sg.len() == 0 {
        return true;
    }
    let mut tp = match old_targets(old_d, &sg, old_size, Ghost(c)) {
        Some(t) => t,
        None => {
            proof {
                assert(pool_targets(c, sg@, p) is None);
            }
            return false;
        },
    };
    tp.filter_and_project(om);
    let extra = match extra_targets(er, p) {
        Some(v) => v,
        None => {
            proof {
                assert(pool_targets(c, sg@, p) is None);
            }
            return false;
        },
    };
    tp.insert_targets(&extra);
    do_groups_exec(old_d, new_d, new_groups, eqs, om, &tp, &sg, rd, img, Ghost(c))
}

/// `do_pools`: pools in ascending tag order from 0.
pub fn do_pools_exec<D: Disasm>(
    old_d: &mut D,
    new_d: &mut D,
    og: &Vec<RefTraits>,
    new_groups: &Vec<RefTraits>,
    eqs: &Vec<Equivalence>,
    om: &OffsetMapper,
    er: &ElementReader<'_>,
    old_size: u32,
    rd: &mut ReferenceDeltaSource<'_>,
    img: &mut Vec<u8>,
    Ghost(c): Ghost<RCtx>,
) -> (ok: bool)
    requires
        old(old_d).exe() == c.exe,
        old(old_d).img() == c.old,
        old(new_d).exe() == c.exe,
        old(new_d).img() == c.newp,
        c.old.len() == old_size as int,
        new_groups@ == dm_groups(c.exe, c.newp),
        eqs@ == c.eqs,
        om@ == c.om,
        er@.pools == c.pools,
        sorted_src(om@.eqs),
    ensures
        match do_pools(c, og@, 0, RSt { img: old(img)@, rd: old(rd)@ }) {
            Some(st) => ok && final(img)@ == st.img && final(rd)@ == st.rd,
            None => !ok,
        },
{
    let ghost target = do_pools(c, og@, 0, RSt { img: img@, rd: rd@ });
    let mut p: u16 = 0;
    while p < 256
        invariant
            p <= 256,
            old_d.exe() == c.exe,
            old_d.img() == c.old,
            new_d.exe() == c.exe,
            new_d.img() == c.newp,
            c.old.len() == old_size as int,
            new_groups@ == dm_groups(c.exe, c.newp),
            eqs@ == c.eqs,
            om@ == c.om,
            er@.pools == c.pools,
            sorted_src(om@.eqs),
            target == do_pools(c, og@, 0, RSt { img: old(img)@, rd: old(rd)@ }),
            target == do_pools(c, og@, p as nat, RSt { img: img@, rd: rd@ }),
        decreases 256 - p,
    {
        let ghost st0 = RSt { img: img@, rd: rd@ };
        if !do_pool_exec(
            old_d,
            new_d,
            og,
            new_groups,
            eqs,
            om,
            er,
            p as u8,
            old_size,
            rd,
            img,
            Ghost(c),
        ) {
            proof {
                assert(do_pool(c, og@, p as u8, st0) is None);
                assert(do_pools(c, og@, p as nat, st0) is None);
            }
            return false;
        }
        p += 1;
    }
    true
}

/// `apply_refs_dis`: `ApplyReferencesCorrection` for a non-`NoOp` element.
pub fn apply_refs_dis_exec<D: Disasm>(old_img: &[u8], img: &mut Vec<u8>, er: &ElementReader<'_>) -> (ok: bool)
    ensures
        match apply_refs_dis(old_img@, old(img)@, er@) {
            Some(v) => ok && final(img)@ == v,
            None => !ok,
        },
{
    if old_img.len() as u64 > 0xFFFF_FFFF || img.len() as u64 > 0xFFFF_FFFF {
        return false;
    }
    let exe = er.em.exe_type;
    let ghost img0 = img@;
    let (mut old_d, a) = match D::make(exe, old_img) {
        Some(x) => x,
        None => return false,
    };
    let (mut new_d, b) = match D::make(exe, img.as_slice()) {
        Some(x) => x,
        None => return false,
    };
    if a != old_img.len() || b != img.len() {
        return false;
    }
    let og = old_d.groups();
    let new_groups = new_d.groups();
    let eqs = collect_equivalences(er);
    let eqs2 = collect_equivalences(er);
    let old_size = old_img.len() as u32;
    let om = OffsetMapper::new(eqs2, old_size, img.len() as u32);
    let ghost c = ref_ctx(old_img@, img0, er@);
    let mut rd = er.reference_delta_source();
    proof {
        assert(c.eqs == equivalences_spec(er@.src_skip, er@.dst_skip, er@.copy_count));
        assert(om@ == c.om);
    }
    if !do_pools_exec(
        &mut old_d,
        &mut new_d,
        &og,
        &new_groups,
        &eqs,
        &om,
        er,
        old_size,
        &mut rd,
        img,
        Ghost(c),
    ) {
        return false;
    }
    rd.done()
}

} // verus!
