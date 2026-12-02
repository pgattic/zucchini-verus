//! Specification of `ApplyReferencesCorrection` (`zucchini_apply.cc`), the
//! reference-correction step of `ApplyElement`, in terms of the uninterpreted
//! disassembler functions of `disasm_model.rs`. Each function mirrors one piece
//! of the C++ (loops are index-parameterised recursions so that the exec loops
//! in `refs.rs` can carry them as invariants).
//!
//! Correspondence with the C++:
//!
//! ```text
//! old_disasm/new_disasm = MakeDisassemblerOfType(...); size checks   -> refs_core
//! pool_groups: std::map<PoolTag, vector<group>>                       -> do_pools (ascending tag),
//!                                                                        groups_of_pool (order kept)
//! targets.InsertTargets(GetReader(old))  per group                    -> pool_old_targets
//! targets.FilterAndProject(offset_mapper)                             -> pool_targets
//! targets.InsertTargets(&target_source); Done()                       -> pool_extra, pool_targets
//! per group: GetWriter(new_groups[type_tag]); per equivalence:
//!   GetReader(src, src_end); project/key/delta/KeyIsValid/Offset...   -> do_group, fix_eqs, fix_refs, fix_ref
//! ref_delta_source.Done()                                             -> apply_refs_dis
//! ```
//!
//! Guards: `GUARD (unreachable)` marks branches that cannot fire for a patch
//! accepted by `parse_spec` (proved in `apply_guards.rs`): the C++
//! `base::checked_cast<offset_t>` of the image sizes. The branch
//! `new_groups[type_tag]` out of range is *not* unreachable (it depends on the
//! uninterpreted `dm_groups`); C++ would index out of bounds, the unverified
//! port returns `Fatal`, and so does this spec.

use vstd::prelude::*;

use crate::offset_mapper::SOm;
use crate::patch_spec::Equivalence;

#[cfg(verus_keep_ghost)]
use crate::apply_spec::EXE_TYPE_NOOP;
#[cfg(verus_keep_ghost)]
use crate::disasm_model::*;
#[cfg(verus_keep_ghost)]
use crate::offset_mapper::{
    extended_project_spec, om_new_spec, src_end, wadd, wsub,
};
#[cfg(verus_keep_ghost)]
use crate::patch_spec::*;
#[cfg(verus_keep_ghost)]
use crate::target_pool::{
    filter_and_project_spec, insert_targets_spec, key_for_nearest_offset_spec, key_is_valid_spec,
    offset_for_key_spec,
};

verus! {

/// Everything `ApplyReferencesCorrection` reads but never changes.
pub struct RCtx {
    pub exe: u32,
    /// The old element image.
    pub old: Seq<u8>,
    /// The new element image the new disassembler is parsed from (after the
    /// raw delta step).
    pub newp: Seq<u8>,
    /// The equivalences a fresh `EquivalenceSource` yields (decoded prefix).
    pub eqs: Seq<Equivalence>,
    /// `OffsetMapper(GetEquivalenceSource(), old_size, new_size)`.
    pub om: SOm,
    /// The patch element's extra-target buffers `(pool_tag, buffer)`.
    pub pools: Seq<(u8, Seq<u8>)>,
}

/// Mutable state: the current new image and the `ReferenceDeltaSource`.
pub struct RSt {
    pub img: Seq<u8>,
    pub rd: Seq<u8>,
}

// ---------------------------------------------------------------------------
// Pools and groups
// ---------------------------------------------------------------------------

/// The first `n` groups of `og` that belong to pool `p`, in order
/// (`pool_groups[p]`).
pub open spec fn groups_of_pool(og: Seq<RefTraits>, p: u8, n: nat) -> Seq<RefTraits>
    decreases n,
{
    if n == 0 {
        Seq::empty()
    } else {
        let r = groups_of_pool(og, p, (n - 1) as nat);
        if og[n - 1].pool_tag == p {
            r.push(og[n - 1])
        } else {
            r
        }
    }
}

/// `GetExtraTargetSource(pool_tag)`: the buffer of the (first) pool with this
/// tag from index `i` on, empty if there is none.
pub open spec fn pool_buf_from(pools: Seq<(u8, Seq<u8>)>, p: u8, i: nat) -> Seq<u8>
    decreases pools.len() - i,
{
    if i >= pools.len() {
        Seq::empty()
    } else if pools[i as int].0 == p {
        pools[i as int].1
    } else {
        pool_buf_from(pools, p, i + 1)
    }
}

pub open spec fn pool_buf(pools: Seq<(u8, Seq<u8>)>, p: u8) -> Seq<u8> {
    pool_buf_from(pools, p, 0)
}

/// The extra targets of pool `p` (`TargetSource` drained); `None` if the
/// source is not `Done()` afterwards ("Found trailing extra_targets").
pub open spec fn pool_extra(pools: Seq<(u8, Seq<u8>)>, p: u8) -> Option<Seq<u32>> {
    let (ts, st) = target_run(target_init(pool_buf(pools, p)));
    if target_done(st) {
        Some(ts)
    } else {
        None
    }
}

/// `reference.target` of each reference.
pub open spec fn ref_targets(rs: Seq<Reference>) -> Seq<u32>
    decreases rs.len(),
{
    if rs.len() == 0 {
        Seq::empty()
    } else {
        ref_targets(rs.drop_last()).push(rs.last().target)
    }
}

/// All references of old group `tag` (`group.GetReader(old_disasm)`).
pub open spec fn group_refs_all(c: RCtx, tag: u8) -> Option<Seq<Reference>> {
    dm_read(c.exe, c.old, tag, 0u32, c.old.len() as u32)
}

/// The targets after inserting the references of the first `k` groups of `sg`
/// (`targets.InsertTargets(group.GetReader(...))` per group).
pub open spec fn pool_old_targets(c: RCtx, sg: Seq<RefTraits>, k: nat) -> Option<Seq<u32>>
    decreases k,
{
    if k == 0 {
        Some(Seq::empty())
    } else {
        match pool_old_targets(c, sg, (k - 1) as nat) {
            None => None,
            Some(t) => match group_refs_all(c, sg[k - 1].type_tag) {
                None => None,
                Some(rs) => Some(insert_targets_spec(t, ref_targets(rs))),
            },
        }
    }
}

/// The final target pool of pool `p` with sub-groups `sg`.
pub open spec fn pool_targets(c: RCtx, sg: Seq<RefTraits>, p: u8) -> Option<Seq<u32>> {
    match pool_old_targets(c, sg, sg.len()) {
        None => None,
        Some(t0) => match pool_extra(c.pools, p) {
            None => None,
            Some(ts) => Some(
                insert_targets_spec(filter_and_project_spec(t0, c.om.eqs), ts),
            ),
        },
    }
}

// ---------------------------------------------------------------------------
// Correcting references
// ---------------------------------------------------------------------------

/// One reference: project the target, find the nearest key, add the delta
/// (`key_t` is `uint32_t`, `delta` is `int32_t`: wrapping add), check validity,
/// relocate the location.
pub open spec fn fix_ref(om: SOm, targets: Seq<u32>, eq: Equivalence, r: Reference, delta: i32) -> Option<
    Reference,
> {
    let projected = extended_project_spec(om, r.target);
    let expected_key = key_for_nearest_offset_spec(targets, projected);
    let key = wadd(expected_key, delta as u32);
    if !key_is_valid_spec(targets, key) {
        None  // "Invalid reference_delta"

    } else {
        Some(
            Reference {
                location: wadd(wsub(r.location, eq.src_offset), eq.dst_offset),
                target: offset_for_key_spec(targets, key),
            },
        )
    }
}

/// The references `refs[i..]` of one equivalence, each consuming a delta.
pub open spec fn fix_refs(
    om: SOm,
    targets: Seq<u32>,
    eq: Equivalence,
    refs: Seq<Reference>,
    i: nat,
    rd: Seq<u8>,
    acc: Seq<Reference>,
) -> Option<(Seq<Reference>, Seq<u8>)>
    decreases refs.len() - i,
{
    if i >= refs.len() {
        Some((acc, rd))
    } else {
        let (d, rd2) = ref_step(rd);
        match d {
            None => None,  // "Error reading reference_delta"
            Some(delta) => match fix_ref(om, targets, eq, refs[i as int], delta) {
                None => None,
                Some(nr) => fix_refs(om, targets, eq, refs, i + 1, rd2, acc.push(nr)),
            },
        }
    }
}

/// The equivalences `c.eqs[j..]` for group `tag`: read the old references in
/// `[src, src_end)` and correct them.
pub open spec fn fix_eqs(
    c: RCtx,
    targets: Seq<u32>,
    tag: u8,
    j: nat,
    rd: Seq<u8>,
    acc: Seq<Reference>,
) -> Option<(Seq<Reference>, Seq<u8>)>
    decreases c.eqs.len() - j,
{
    if j >= c.eqs.len() {
        Some((acc, rd))
    } else {
        let eq = c.eqs[j as int];
        match dm_read(c.exe, c.old, tag, eq.src_offset, src_end(eq)) {
            None => None,
            Some(refs) => match fix_refs(c.om, targets, eq, refs, 0, rd, acc) {
                None => None,
                Some((acc2, rd2)) => fix_eqs(c, targets, tag, j + 1, rd2, acc2),
            },
        }
    }
}

/// One old group `g`: its corrected references written with the writer of
/// `new_groups[g.type_tag]` (one call for the whole group, see
/// `disasm_model.rs`).
pub open spec fn do_group(c: RCtx, targets: Seq<u32>, g: RefTraits, st: RSt) -> Option<RSt> {
    let ng = dm_groups(c.exe, c.newp);
    if g.type_tag as int >= ng.len() {
        None  // C++ indexes out of bounds; the Rust port is `Fatal`

    } else {
        match fix_eqs(c, targets, g.type_tag, 0, st.rd, Seq::empty()) {
            None => None,
            Some((refs, rd)) => match dm_write(
                c.exe,
                c.newp,
                ng[g.type_tag as int].type_tag,
                st.img,
                refs,
            ) {
                None => None,
                Some(img) => Some(RSt { img, rd }),
            },
        }
    }
}

/// The groups `sg[k..]` of one pool, in order.
pub open spec fn do_groups(c: RCtx, targets: Seq<u32>, sg: Seq<RefTraits>, k: nat, st: RSt) -> Option<
    RSt,
>
    decreases sg.len() - k,
{
    if k >= sg.len() {
        Some(st)
    } else {
        match do_group(c, targets, sg[k as int], st) {
            None => None,
            Some(st2) => do_groups(c, targets, sg, k + 1, st2),
        }
    }
}

/// Pool `p` (a `pool_groups` entry exists iff some old group is in it).
pub open spec fn do_pool(c: RCtx, og: Seq<RefTraits>, p: u8, st: RSt) -> Option<RSt> {
    let sg = groups_of_pool(og, p, og.len());
    if sg.len() == 0 {
        Some(st)
    } else {
        match pool_targets(c, sg, p) {
            None => None,
            Some(t) => do_groups(c, t, sg, 0, st),
        }
    }
}

/// Pools in ascending tag order (`std::map` iteration), from tag `p` on.
pub open spec fn do_pools(c: RCtx, og: Seq<RefTraits>, p: nat, st: RSt) -> Option<RSt>
    decreases 256 - p,
{
    if p >= 256 {
        Some(st)
    } else {
        match do_pool(c, og, p as u8, st) {
            None => None,
            Some(st2) => do_pools(c, og, p + 1, st2),
        }
    }
}

// ---------------------------------------------------------------------------
// ApplyReferencesCorrection
// ---------------------------------------------------------------------------

/// The context for element `e` with old image `old` and new image `img`.
pub open spec fn ref_ctx(old: Seq<u8>, img: Seq<u8>, e: SElement) -> RCtx {
    let eqs = equivalences_spec(e.src_skip, e.dst_skip, e.copy_count);
    RCtx {
        exe: e.em.exe_type,
        old,
        newp: img,
        eqs,
        om: om_new_spec(eqs, old.len() as u32, img.len() as u32),
        pools: e.pools,
    }
}

/// Everything after the `checked_cast` of the image sizes.
pub open spec fn refs_core(old: Seq<u8>, img: Seq<u8>, e: SElement) -> Option<Seq<u8>> {
    let exe = e.em.exe_type;
    match (dm_parse(exe, old), dm_parse(exe, img)) {
        (Some(a), Some(b)) => if a != old.len() || b != img.len() {
            None  // "Disassembler and element size mismatch"

        } else {
            match do_pools(
                ref_ctx(old, img, e),
                dm_groups(exe, old),
                0,
                RSt { img, rd: e.reference_delta },
            ) {
                None => None,
                Some(st) => if st.rd.len() == 0 {
                    Some(st.img)
                } else {
                    None  // "Found trailing ref_delta_source"

                },
            }
        },
        _ => None,  // "Failed to create Disassembler"

    }
}

/// `ApplyReferencesCorrection` for a non-`NoOp` element.
pub open spec fn apply_refs_dis(old: Seq<u8>, img: Seq<u8>, e: SElement) -> Option<Seq<u8>> {
    if old.len() > U32_MAX || img.len() > U32_MAX {
        None  // GUARD (unreachable): `base::checked_cast<offset_t>(size)`

    } else {
        refs_core(old, img, e)
    }
}

/// `ApplyReferencesCorrection`: the corrected image or `None` (failure). `NoOp`
/// is native: no groups, so only `ref_delta_source.Done()` remains, and the
/// result depends on no uninterpreted function.
pub open spec fn apply_refs_spec(old: Seq<u8>, img: Seq<u8>, e: SElement) -> Option<Seq<u8>> {
    if e.em.exe_type == EXE_TYPE_NOOP {
        if e.reference_delta.len() == 0 {
            Some(img)
        } else {
            None
        }
    } else {
        apply_refs_dis(old, img, e)
    }
}

} // verus!
