//! Specification of patch application (`zucchini_apply.cc`, `zucchini.cc`
//! `Apply`): `apply_spec(old, patch)` is the mathematical meaning of the
//! verified `apply_verified`.
//!
//! Structure (each function mirrors one C++ function):
//! - `apply_copy_spec`   = `ApplyEquivalenceAndExtraData`
//! - `apply_raw_delta_spec` = `ApplyRawDelta`
//! - `apply_refs_spec`   = `ApplyReferencesCorrection` (NoOp elements only)
//! - `apply_element_spec` = `ApplyElement` (the three above in order)
//! - `apply_spec`        = parse, `CheckOldFile`, all elements, `CheckNewFile`
//!
//! Guards that are unreachable on parsed patches: the C++ either has a `CHECK`
//! (abort) or relies on `PatchElementReader::Validate...` having bounded
//! everything. Where the spec must be total over arbitrary `Seq`s it returns
//! `None` (Fatal), exactly as the unverified Rust port does. Each such guard is
//! marked "GUARD (unreachable)" below; none can fire for a patch accepted by
//! `parse_spec`, because `validate_spec`/`fits_in` bound every offset used.

use vstd::prelude::*;

use crate::patch_spec::{Equivalence, SEqState};

#[cfg(verus_keep_ghost)]
use crate::crc32::crc32_spec;
#[cfg(verus_keep_ghost)]
use crate::patch_spec::*;

verus! {

/// Status codes of `zucchini.h` that `apply` can return; the numeric values
/// match `zucchini::status::Status`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    PatchReadError,
    InvalidOldImage,
    InvalidNewImage,
    Fatal,
}

impl Status {
    /// Numeric code (also the process exit code in C++).
    pub fn code(self) -> (r: u8)
        ensures
            r == status_code(self),
    {
        match self {
            Status::PatchReadError => 4,
            Status::InvalidOldImage => 6,
            Status::InvalidNewImage => 7,
            Status::Fatal => 10,
        }
    }
}

pub open spec fn status_code(s: Status) -> u8 {
    match s {
        Status::PatchReadError => 4u8,
        Status::InvalidOldImage => 6u8,
        Status::InvalidNewImage => 7u8,
        Status::Fatal => 10u8,
    }
}

/// `ExecutableType::kExeTypeNoOp` ("NoOp").
pub spec const EXE_TYPE_NOOP: u32 = 0x704F_6F4E;

// ---------------------------------------------------------------------------
// ApplyEquivalenceAndExtraData
// ---------------------------------------------------------------------------

/// Loop state: `out` is the new image written so far (so `dst_it` is
/// `out.len()`), `extra` the unread extra data.
pub struct CopySt {
    pub out: Seq<u8>,
    pub extra: Seq<u8>,
}

/// One iteration of the C++ loop for equivalence `e`: copy the gap from extra
/// data, then `length` bytes of the old image.
pub open spec fn copy_one(old: Seq<u8>, st: CopySt, e: Equivalence) -> Option<CopySt> {
    let gap = e.dst_offset as int - st.out.len();
    if gap < 0 {
        None  // GUARD (unreachable): `CHECK(next_dst_it >= dst_it)`

    } else {
        match extra_step(st.extra, gap as u32) {
            (None, _) => None,  // "Error reading extra_data"
            (Some(chunk), rest) => if e.src_offset as int + e.length as int > old.len() {
                None  // GUARD (unreachable): source range is bounded by validation

            } else {
                Some(
                    CopySt {
                        out: st.out + chunk + old.subrange(
                            e.src_offset as int,
                            e.src_offset as int + e.length as int,
                        ),
                        extra: rest,
                    },
                )
            },
        }
    }
}

/// The loop over the equivalences `eqs` (those left to process).
pub open spec fn copy_rec(old: Seq<u8>, eqs: Seq<Equivalence>, st: CopySt) -> Option<CopySt>
    decreases eqs.len(),
{
    if eqs.len() == 0 {
        Some(st)
    } else {
        match copy_one(old, st, eqs[0]) {
            None => None,
            Some(st2) => copy_rec(old, eqs.skip(1), st2),
        }
    }
}

/// After the loop: the final extra-data chunk up to `new_len`, then both
/// `equiv_source.Done()` (on the state `eq_rest` after the loop) and
/// `extra_data_source.Done()`.
pub open spec fn copy_finish(st: CopySt, eq_rest: SEqState, new_len: nat) -> Option<Seq<u8>> {
    let gap = new_len - st.out.len();
    if gap < 0 || gap > U32_MAX {
        None  // GUARD (unreachable): `cur <= new_len` by validation, new_len is u32

    } else {
        match extra_step(st.extra, gap as u32) {
            (None, _) => None,
            (Some(chunk), rest) => if eq_done(eq_rest) && rest.len() == 0 {
                Some(st.out + chunk)
            } else {
                None  // "Found trailing equivalence and extra_data"

            },
        }
    }
}

/// `ApplyEquivalenceAndExtraData`: the new element image, or `None` (failure).
pub open spec fn apply_copy_spec(old_region: Seq<u8>, e: SElement, new_len: nat) -> Option<
    Seq<u8>,
> {
    let eqs = equivalences_spec(e.src_skip, e.dst_skip, e.copy_count);
    let eq_rest = equivalences_rest(e.src_skip, e.dst_skip, e.copy_count);
    match copy_rec(old_region, eqs, CopySt { out: Seq::empty(), extra: e.extra_data }) {
        None => None,
        Some(st) => copy_finish(st, eq_rest, new_len),
    }
}

// ---------------------------------------------------------------------------
// ApplyRawDelta
// ---------------------------------------------------------------------------

/// `while (equivalence && base + equivalence->length <= copy_offset)`: advance
/// the equivalence cursor, pulling from the (lazy) equivalence source. Returns
/// the current equivalence, the source state and `base_copy_offset`.
pub open spec fn eq_advance(st: SEqState, cur: Option<Equivalence>, base: int, off: u32) -> (
    Option<Equivalence>,
    SEqState,
    int,
)
    decreases st.copy_count.len(), (if cur is Some {
        1nat
    } else {
        0nat
    }),
    via eq_advance_decreases
{
    match cur {
        None => (None, st, base),
        Some(eq) => if base + eq.length as int > U32_MAX {
            (None, st, base)  // GUARD (unreachable): C++ `offset_t` addition would wrap;
            // base is a prefix sum of lengths, bounded by validation

        } else if base + eq.length as int <= off as int {
            let (n, st2) = eq_step(st);
            eq_advance(st2, n, base + eq.length as int, off)
        } else {
            (cur, st, base)
        },
    }
}

#[verifier::decreases_by]
proof fn eq_advance_decreases(st: SEqState, cur: Option<Equivalence>, base: int, off: u32) {
    lemma_eq_step_shrinks(st);
    lemma_eq_step_len(st);
}

/// State of `ApplyRawDelta`: the image, the equivalence source with its
/// current equivalence, and `base_copy_offset`.
pub struct RawSt {
    pub img: Seq<u8>,
    pub eqst: SEqState,
    pub cur: Option<Equivalence>,
    pub base: int,
}

/// One iteration for delta `d`: locate its equivalence, then
/// `new_image[dst - base + copy_offset] += diff` (mod 256).
pub open spec fn raw_one(s: RawSt, d: RawDeltaUnit) -> Option<RawSt> {
    let (cur, eqst, base) = eq_advance(s.eqst, s.cur, s.base, d.copy_offset);
    match cur {
        None => None,  // "Error reading equivalences"
        Some(eq) => {
            // The C++ CHECKs `copy_offset >= base` and `< base + length`; both
            // hold by construction of `eq_advance`.
            let idx = eq.dst_offset as int - base + d.copy_offset as int;
            if idx < 0 || idx >= s.img.len() {
                None  // GUARD (unreachable): dst range is bounded by validation

            } else {
                Some(
                    RawSt {
                        img: s.img.update(idx, ((s.img[idx] as int + d.diff as int) % 256) as u8),
                        eqst,
                        cur,
                        base,
                    },
                )
            }
        },
    }
}

/// The loop over raw deltas, pulling them from the raw-delta source state
/// `rst` until the first `None`; then `raw_delta_source.Done()`.
pub open spec fn raw_loop(rst: SRawState, s: RawSt) -> Option<Seq<u8>>
    decreases rst.skip.len(),
    via raw_loop_decreases
{
    match raw_step(rst) {
        (None, rst2) => if raw_done(rst2) {
            Some(s.img)
        } else {
            None  // "Found trailing raw_delta"

        },
        (Some(d), rst2) => match raw_one(s, d) {
            None => None,
            Some(s2) => raw_loop(rst2, s2),
        },
    }
}

#[verifier::decreases_by]
proof fn raw_loop_decreases(rst: SRawState, s: RawSt) {
    lemma_raw_step_shrinks(rst);
}

/// `ApplyRawDelta` on the image `img` produced by the copy step. The
/// equivalence source is fresh and the first equivalence is fetched up front.
pub open spec fn apply_raw_delta_spec(img: Seq<u8>, e: SElement) -> Option<Seq<u8>> {
    let (cur0, st0) = eq_step(eq_init(e.src_skip, e.dst_skip, e.copy_count));
    raw_loop(
        raw_init(e.raw_delta_skip, e.raw_delta_diff),
        RawSt { img, eqst: st0, cur: cur0, base: 0 },
    )
}

// ---------------------------------------------------------------------------
// ApplyReferencesCorrection, element, whole patch
// ---------------------------------------------------------------------------

/// Phase 1 supports only NoOp elements, which have no reference groups: the
/// C++ then only requires `ref_delta_source.Done()`; extra-target pools are
/// never consulted. Every other exe type is unsupported (the unverified port
/// fails with Fatal too).
pub open spec fn apply_refs_spec(e: SElement) -> bool {
    e.em.exe_type == EXE_TYPE_NOOP && e.reference_delta.len() == 0
}

/// `ApplyElement` ... copy + extra data, raw delta, references.
pub open spec fn apply_element_spec(old_region: Seq<u8>, e: SElement, new_len: nat) -> Option<
    Seq<u8>,
> {
    match apply_copy_spec(old_region, e, new_len) {
        None => None,
        Some(img) => match apply_raw_delta_spec(img, e) {
            None => None,
            Some(img2) => if apply_refs_spec(e) {
                Some(img2)
            } else {
                None
            },
        },
    }
}

/// Concatenated output of the first `k` elements (they tile the new file in
/// order, as `parse_spec` enforces).
pub open spec fn apply_elements(old: Seq<u8>, els: Seq<SElement>, k: nat) -> Option<Seq<u8>>
    recommends
        k <= els.len(),
    decreases k,
{
    if k == 0 {
        Some(Seq::empty())
    } else {
        match apply_elements(old, els, (k - 1) as nat) {
            None => None,
            Some(acc) => {
                let e = els[k - 1];
                let a = e.em.old_offset as int;
                let b = a + e.em.old_length as int;
                if b > old.len() {
                    None  // GUARD (unreachable): `fits_in(old_offset, old_length, old_size)`

                } else {
                    match apply_element_spec(old.subrange(a, b), e, e.em.new_length as nat) {
                        None => None,
                        Some(o) => Some(acc + o),
                    }
                }
            },
        }
    }
}

/// `zucchini::Apply`: the new image or the failure status.
pub open spec fn apply_spec(old: Seq<u8>, patch: Seq<u8>) -> Result<Seq<u8>, Status> {
    match parse_spec(patch) {
        None => Err(Status::PatchReadError),
        Some(p) => if old.len() != p.header.old_size || crc32_spec(old) != p.header.old_crc {
            Err(Status::InvalidOldImage)
        } else {
            match apply_elements(old, p.elements, p.elements.len()) {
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

/// T2 for the spec: a successful application has exactly the header's size
/// and CRC.
pub proof fn lemma_apply_spec_integrity(old: Seq<u8>, patch: Seq<u8>)
    ensures
        apply_spec(old, patch) is Ok ==> {
            &&& parse_spec(patch) is Some
            &&& apply_spec(old, patch)->Ok_0.len() == parse_spec(patch)->0.header.new_size
            &&& crc32_spec(apply_spec(old, patch)->Ok_0) == parse_spec(patch)->0.header.new_crc
        },
{
}

} // verus!
