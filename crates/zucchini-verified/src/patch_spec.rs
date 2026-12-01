//! Specification of the Zucchini patch reader (`patch_reader.cc`,
//! `patch_utils.h`): parsing of an ensemble patch and the stream decoders.
//!
//! Everything here is a `spec fn` (plus a few lemmas). The functions follow the
//! C++ control flow step by step, including its quirks:
//! - failed varint parses consume nothing; a failed `GetNext` may still have
//!   consumed bytes of an earlier buffer (so the state after the first `None`
//!   is modelled exactly: `Done()` depends on it);
//! - `CheckedNumeric` poisoning is modelled by `Option<u32>` accumulators;
//! - consumers loop "until the first `None`" (`*_run`), then look at `Done()`.

use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use crate::buffer_source::{le_u16, le_u32};
#[cfg(verus_keep_ghost)]
use crate::varint::{lemma_varuint32_bounds, varint32_spec, varuint32_spec};

verus! {

pub const MAGIC: u32 = 0x6363_755A;  // "Zucc"
pub const MAJOR_VERSION: u16 = 2;
pub const NO_POOL_TAG: u8 = 0xFF;
pub spec const U32_MAX: int = 0xFFFF_FFFF;

// ---------------------------------------------------------------------------
// Spec types
// ---------------------------------------------------------------------------

/// `PatchHeader` (24 bytes, little-endian).
#[derive(Clone, Copy)]
pub struct SPatchHeader {
    pub magic: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub old_size: u32,
    pub old_crc: u32,
    pub new_size: u32,
    pub new_crc: u32,
}

/// `PatchElementHeader` (22 bytes, little-endian); `exe_type` is still raw.
#[derive(Clone, Copy)]
pub struct SElementHeader {
    pub old_offset: u32,
    pub old_length: u32,
    pub new_offset: u32,
    pub new_length: u32,
    pub exe_type: u32,
    pub version: u16,
}

/// The validated part of an element header (`ElementMatch`): both elements
/// share `exe_type`, which is a known type; lengths are nonzero.
#[derive(Clone, Copy)]
pub struct SElementMatch {
    pub old_offset: u32,
    pub old_length: u32,
    pub new_offset: u32,
    pub new_length: u32,
    pub exe_type: u32,
}

/// One patch element: the match plus the raw stream buffers. `pools` are the
/// extra-target lists `(pool_tag, buffer)` in file order.
pub struct SElement {
    pub em: SElementMatch,
    pub src_skip: Seq<u8>,
    pub dst_skip: Seq<u8>,
    pub copy_count: Seq<u8>,
    pub extra_data: Seq<u8>,
    pub raw_delta_skip: Seq<u8>,
    pub raw_delta_diff: Seq<u8>,
    pub reference_delta: Seq<u8>,
    pub pools: Seq<(u8, Seq<u8>)>,
}

pub struct SPatch {
    pub header: SPatchHeader,
    pub elements: Seq<SElement>,
}

/// `Equivalence` (`offset_t` = u32).
#[derive(Clone, Copy)]
pub struct Equivalence {
    pub src_offset: u32,
    pub dst_offset: u32,
    pub length: u32,
}

/// `RawDeltaUnit`.
#[derive(Clone, Copy)]
pub struct RawDeltaUnit {
    pub copy_offset: u32,
    pub diff: i8,
}

// ---------------------------------------------------------------------------
// Cursor primitives: each returns the value and the remaining bytes. Any
// failure makes the whole parse fail, so consumption on failure is irrelevant.
// ---------------------------------------------------------------------------

pub open spec fn p_u8(s: Seq<u8>) -> Option<(u8, Seq<u8>)> {
    if s.len() >= 1 {
        Some((s[0], s.skip(1)))
    } else {
        None
    }
}

pub open spec fn p_u16(s: Seq<u8>) -> Option<(u16, Seq<u8>)> {
    if s.len() >= 2 {
        Some((le_u16(s) as u16, s.skip(2)))
    } else {
        None
    }
}

pub open spec fn p_u32(s: Seq<u8>) -> Option<(u32, Seq<u8>)> {
    if s.len() >= 4 {
        Some((le_u32(s) as u32, s.skip(4)))
    } else {
        None
    }
}

/// `patch::ParseBuffer`: u32 size, then that many bytes.
pub open spec fn p_buffer(s: Seq<u8>) -> Option<(Seq<u8>, Seq<u8>)> {
    match p_u32(s) {
        None => None,
        Some((size, r)) => if size as int <= r.len() {
            Some((r.take(size as int), r.skip(size as int)))
        } else {
            None
        },
    }
}

// ---------------------------------------------------------------------------
// Headers
// ---------------------------------------------------------------------------

/// `source->GetValue(&header_)`.
pub open spec fn p_header(s: Seq<u8>) -> Option<(SPatchHeader, Seq<u8>)> {
    match p_u32(s) {
        None => None,
        Some((magic, s)) => match p_u16(s) {
            None => None,
            Some((major_version, s)) => match p_u16(s) {
                None => None,
                Some((minor_version, s)) => match p_u32(s) {
                    None => None,
                    Some((old_size, s)) => match p_u32(s) {
                        None => None,
                        Some((old_crc, s)) => match p_u32(s) {
                            None => None,
                            Some((new_size, s)) => match p_u32(s) {
                                None => None,
                                Some((new_crc, s)) => Some(
                                    (
                                        SPatchHeader {
                                            magic,
                                            major_version,
                                            minor_version,
                                            old_size,
                                            old_crc,
                                            new_size,
                                            new_crc,
                                        },
                                        s,
                                    ),
                                ),
                            },
                        },
                    },
                },
            },
        },
    }
}

/// `source->GetValue(&unsafe_element_header)`.
pub open spec fn p_element_header(s: Seq<u8>) -> Option<(SElementHeader, Seq<u8>)> {
    match p_u32(s) {
        None => None,
        Some((old_offset, s)) => match p_u32(s) {
            None => None,
            Some((old_length, s)) => match p_u32(s) {
                None => None,
                Some((new_offset, s)) => match p_u32(s) {
                    None => None,
                    Some((new_length, s)) => match p_u32(s) {
                        None => None,
                        Some((exe_type, s)) => match p_u16(s) {
                            None => None,
                            Some((version, s)) => Some(
                                (
                                    SElementHeader {
                                        old_offset,
                                        old_length,
                                        new_offset,
                                        new_length,
                                        exe_type,
                                        version,
                                    },
                                    s,
                                ),
                            ),
                        },
                    },
                },
            },
        },
    }
}

/// `CastToExecutableType(t) != kExeTypeUnknown`: the nine known types, 4 ASCII
/// chars packed little-endian ("NoOp", "Px86", "Px64", "Ex86", "Ex64", "EA32",
/// "EA64", "DEX ", "ZTF ").
pub open spec fn exe_known(t: u32) -> bool {
    t == 0x704F_6F4Eu32 || t == 0x3638_7850u32 || t == 0x3436_7850u32 || t == 0x3638_7845u32 || t
        == 0x3436_7845u32 || t == 0x3233_4145u32 || t == 0x3436_4145u32 || t == 0x2058_4544u32 || t
        == 0x2046_545Au32
}

/// `DisassemblerVersionOfType` for a known type: every disassembler is version 1.
pub open spec fn disassembler_version_of_type(t: u32) -> u16 {
    1
}

/// The checks of `patch::ParseElementMatch` after the header was read.
pub open spec fn check_element_match(h: SElementHeader) -> Option<SElementMatch> {
    if !exe_known(h.exe_type) {
        None  // "Invalid ExecutableType found."

    } else if disassembler_version_of_type(h.exe_type) != h.version {
        None  // "Element version doesn't match."

    } else if h.old_length == 0 || h.new_length == 0 {
        None  // "Empty patch element found."

    } else {
        Some(
            SElementMatch {
                old_offset: h.old_offset,
                old_length: h.old_length,
                new_offset: h.new_offset,
                new_length: h.new_length,
                exe_type: h.exe_type,
            },
        )
    }
}

// ---------------------------------------------------------------------------
// Varint parsing on a buffer (`patch::ParseVarUInt` / `ParseVarInt`): on
// failure nothing is consumed.
// ---------------------------------------------------------------------------

pub open spec fn pvu(s: Seq<u8>) -> (Option<u32>, Seq<u8>) {
    match varuint32_spec(s) {
        Some((v, n)) => (Some(v), s.skip(n as int)),
        None => (None, s),
    }
}

pub open spec fn pvi(s: Seq<u8>) -> (Option<i32>, Seq<u8>) {
    match varint32_spec(s) {
        Some((v, n)) => (Some(v), s.skip(n as int)),
        None => (None, s),
    }
}

pub proof fn lemma_pvu_shrinks(s: Seq<u8>)
    ensures
        pvu(s).0 is Some ==> pvu(s).1.len() < s.len(),
{
    lemma_varuint32_bounds(s);
}

pub proof fn lemma_pvi_shrinks(s: Seq<u8>)
    ensures
        pvi(s).0 is Some ==> pvi(s).1.len() < s.len(),
{
    lemma_varuint32_bounds(s);
}

// ---------------------------------------------------------------------------
// EquivalenceSource
// ---------------------------------------------------------------------------

/// Buffers and checked accumulators of an `EquivalenceSource`. `prev_* = None`
/// is a poisoned (invalid) `CheckedNumeric`.
pub struct SEqState {
    pub src_skip: Seq<u8>,
    pub dst_skip: Seq<u8>,
    pub copy_count: Seq<u8>,
    pub prev_src: Option<u32>,
    pub prev_dst: Option<u32>,
}

pub open spec fn eq_init(src_skip: Seq<u8>, dst_skip: Seq<u8>, copy_count: Seq<u8>) -> SEqState {
    SEqState { src_skip, dst_skip, copy_count, prev_src: Some(0u32), prev_dst: Some(0u32) }
}

/// `EquivalenceSource::Done()`.
pub open spec fn eq_done(st: SEqState) -> bool {
    st.src_skip.len() == 0 && st.dst_skip.len() == 0 && st.copy_count.len() == 0
}

/// The `dst_offset` half of `GetNext`, after `src_offset` and `length` are known.
pub open spec fn eq_step_dst(st: SEqState, src_offset: u32, length: u32) -> (
    Option<Equivalence>,
    SEqState,
) {
    let (d_r, ds) = pvu(st.dst_skip);
    let st1 = SEqState { dst_skip: ds, ..st };
    match d_r {
        None => (None, st1),
        Some(diff) => match st1.prev_dst {
            None => (None, st1),  // previous_dst_offset_ + diff is invalid

            Some(prev) => {
                let dst = prev as int + diff as int;
                if dst > U32_MAX {
                    (None, st1)
                } else {
                    let end = dst + length as int;
                    let st2 = SEqState {
                        prev_dst: if end > U32_MAX {
                            None
                        } else {
                            Some(end as u32)
                        },
                        ..st1
                    };
                    if end > U32_MAX {
                        (None, st2)
                    } else {
                        (
                            Some(Equivalence { src_offset, dst_offset: dst as u32, length }),
                            st2,
                        )
                    }
                }
            },
        },
    }
}

/// The `src_offset` half of `GetNext`, after `length` was parsed.
pub open spec fn eq_step_src(st: SEqState, length: u32) -> (Option<Equivalence>, SEqState) {
    let (d_r, ss) = pvi(st.src_skip);
    let st1 = SEqState { src_skip: ss, ..st };
    match d_r {
        None => (None, st1),
        Some(diff) => match st1.prev_src {
            None => (None, st1),  // previous_src_offset_ + diff is invalid

            Some(prev) => {
                let src = prev as int + diff as int;
                if src < 0 || src > U32_MAX {
                    (None, st1)
                } else {
                    let end = src + length as int;
                    let st2 = SEqState {
                        prev_src: if end > U32_MAX {
                            None
                        } else {
                            Some(end as u32)
                        },
                        ..st1
                    };
                    if end > U32_MAX {
                        (None, st2)
                    } else {
                        eq_step_dst(st2, src as u32, length)
                    }
                }
            },
        },
    }
}

/// `EquivalenceSource::GetNext`: the result and the new state.
pub open spec fn eq_step(st: SEqState) -> (Option<Equivalence>, SEqState) {
    if st.src_skip.len() == 0 || st.dst_skip.len() == 0 || st.copy_count.len() == 0 {
        (None, st)
    } else {
        let (len_r, cc) = pvu(st.copy_count);
        let st1 = SEqState { copy_count: cc, ..st };
        match len_r {
            None => (None, st1),
            Some(length) => eq_step_src(st1, length),
        }
    }
}

proof fn lemma_eq_step_dst_keeps(st: SEqState, src_offset: u32, length: u32)
    ensures
        eq_step_dst(st, src_offset, length).1.copy_count == st.copy_count,
{
}

pub proof fn lemma_eq_step_src_keeps(st: SEqState, length: u32)
    ensures
        eq_step_src(st, length).1.copy_count == st.copy_count,
{
    let (d_r, ss) = pvi(st.src_skip);
    let st1 = SEqState { src_skip: ss, ..st };
    if d_r is Some && st1.prev_src is Some {
        let prev = st1.prev_src->0;
        let src = prev as int + d_r->0 as int;
        if 0 <= src && src <= U32_MAX && src + length as int <= U32_MAX {
            let st2 = SEqState { prev_src: Some((src + length as int) as u32), ..st1 };
            lemma_eq_step_dst_keeps(st2, src as u32, length);
        }
    }
}

/// A step never grows `copy_count`.
pub proof fn lemma_eq_step_len(st: SEqState)
    ensures
        eq_step(st).1.copy_count.len() <= st.copy_count.len(),
{
    if st.src_skip.len() != 0 && st.dst_skip.len() != 0 && st.copy_count.len() != 0 {
        lemma_pvu_shrinks(st.copy_count);
        let (len_r, cc) = pvu(st.copy_count);
        if len_r is Some {
            let st1 = SEqState { copy_count: cc, ..st };
            lemma_eq_step_src_keeps(st1, len_r->0);
        }
    }
}

/// A successful step consumes at least one byte of `copy_count`.
pub proof fn lemma_eq_step_shrinks(st: SEqState)
    ensures
        eq_step(st).0 is Some ==> eq_step(st).1.copy_count.len() < st.copy_count.len(),
{
    if st.src_skip.len() != 0 && st.dst_skip.len() != 0 && st.copy_count.len() != 0 {
        lemma_pvu_shrinks(st.copy_count);
        let (len_r, cc) = pvu(st.copy_count);
        if len_r is Some {
            let st1 = SEqState { copy_count: cc, ..st };
            lemma_eq_step_src_keeps(st1, len_r->0);
        }
    }
}

/// The decode loop: equivalences produced before the first `None`, and the
/// state at that point (for `Done()`).
pub open spec fn eq_run(st: SEqState) -> (Seq<Equivalence>, SEqState)
    decreases st.copy_count.len(),
    via eq_run_decreases
{
    match eq_step(st) {
        (None, st2) => (Seq::empty(), st2),
        (Some(e), st2) => {
            let (r, fin) = eq_run(st2);
            (seq![e].add(r), fin)
        },
    }
}

#[verifier::decreases_by]
proof fn eq_run_decreases(st: SEqState) {
    lemma_eq_step_shrinks(st);
}

/// `equivalences_spec`: what a consumer that stops at the first `None` sees.
pub open spec fn equivalences_spec(
    src_skip: Seq<u8>,
    dst_skip: Seq<u8>,
    copy_count: Seq<u8>,
) -> Seq<Equivalence> {
    eq_run(eq_init(src_skip, dst_skip, copy_count)).0
}

/// The buffers left over after that loop (`Done()` is `eq_done` of this).
pub open spec fn equivalences_rest(
    src_skip: Seq<u8>,
    dst_skip: Seq<u8>,
    copy_count: Seq<u8>,
) -> SEqState {
    eq_run(eq_init(src_skip, dst_skip, copy_count)).1
}

// ---------------------------------------------------------------------------
// ExtraDataSource
// ---------------------------------------------------------------------------

/// `ExtraDataSource::GetNext(size)` on the remaining buffer.
pub open spec fn extra_step(s: Seq<u8>, size: u32) -> (Option<Seq<u8>>, Seq<u8>) {
    if size as int <= s.len() {
        (Some(s.take(size as int)), s.skip(size as int))
    } else {
        (None, s)
    }
}

// ---------------------------------------------------------------------------
// RawDeltaSource
// ---------------------------------------------------------------------------

pub struct SRawState {
    pub skip: Seq<u8>,
    pub diff: Seq<u8>,
    /// `copy_offset_compensation_`; `None` = poisoned.
    pub comp: Option<u32>,
}

pub open spec fn raw_init(skip: Seq<u8>, diff: Seq<u8>) -> SRawState {
    SRawState { skip, diff, comp: Some(0u32) }
}

pub open spec fn raw_done(st: SRawState) -> bool {
    st.skip.len() == 0 && st.diff.len() == 0
}

/// `RawDeltaSource::GetNext`.
pub open spec fn raw_step(st: SRawState) -> (Option<RawDeltaUnit>, SRawState) {
    if st.skip.len() == 0 || st.diff.len() == 0 {
        (None, st)
    } else {
        let (d_r, sk) = pvu(st.skip);
        let st1 = SRawState { skip: sk, ..st };
        match d_r {
            None => (None, st1),
            Some(d) => match st1.comp {
                None => (None, st1),
                Some(c) => {
                    let off = d as int + c as int;
                    if off > U32_MAX {
                        (None, st1)
                    } else if st1.diff.len() == 0 {
                        (None, st1)  // GetValue<int8_t> fails

                    } else {
                        let b = st1.diff[0];
                        let st2 = SRawState { diff: st1.diff.skip(1), ..st1 };
                        if b == 0 {
                            (None, st2)  // "A 0 value for a delta.diff is considered invalid"

                        } else if off + 1 > U32_MAX {
                            (None, SRawState { comp: None, ..st2 })
                        } else {
                            (
                                Some(RawDeltaUnit { copy_offset: off as u32, diff: b as i8 }),
                                SRawState { comp: Some((off + 1) as u32), ..st2 },
                            )
                        }
                    }
                },
            },
        }
    }
}

pub proof fn lemma_raw_step_shrinks(st: SRawState)
    ensures
        raw_step(st).0 is Some ==> raw_step(st).1.skip.len() < st.skip.len(),
{
    lemma_pvu_shrinks(st.skip);
}

pub open spec fn raw_run(st: SRawState) -> (Seq<RawDeltaUnit>, SRawState)
    decreases st.skip.len(),
    via raw_run_decreases
{
    match raw_step(st) {
        (None, st2) => (Seq::empty(), st2),
        (Some(e), st2) => {
            let (r, fin) = raw_run(st2);
            (seq![e].add(r), fin)
        },
    }
}

#[verifier::decreases_by]
proof fn raw_run_decreases(st: SRawState) {
    lemma_raw_step_shrinks(st);
}

pub open spec fn raw_deltas_spec(skip: Seq<u8>, diff: Seq<u8>) -> Seq<RawDeltaUnit> {
    raw_run(raw_init(skip, diff)).0
}

pub open spec fn raw_deltas_rest(skip: Seq<u8>, diff: Seq<u8>) -> SRawState {
    raw_run(raw_init(skip, diff)).1
}

// ---------------------------------------------------------------------------
// ReferenceDeltaSource
// ---------------------------------------------------------------------------

/// `ReferenceDeltaSource::GetNext`; the state is the remaining buffer.
pub open spec fn ref_step(s: Seq<u8>) -> (Option<i32>, Seq<u8>) {
    if s.len() == 0 {
        (None, s)
    } else {
        pvi(s)
    }
}

pub proof fn lemma_ref_step_shrinks(s: Seq<u8>)
    ensures
        ref_step(s).0 is Some ==> ref_step(s).1.len() < s.len(),
{
    lemma_pvi_shrinks(s);
}

pub open spec fn ref_run(s: Seq<u8>) -> (Seq<i32>, Seq<u8>)
    decreases s.len(),
    via ref_run_decreases
{
    match ref_step(s) {
        (None, s2) => (Seq::empty(), s2),
        (Some(e), s2) => {
            let (r, fin) = ref_run(s2);
            (seq![e].add(r), fin)
        },
    }
}

#[verifier::decreases_by]
proof fn ref_run_decreases(s: Seq<u8>) {
    lemma_ref_step_shrinks(s);
}

pub open spec fn ref_deltas_spec(s: Seq<u8>) -> Seq<i32> {
    ref_run(s).0
}

// ---------------------------------------------------------------------------
// TargetSource
// ---------------------------------------------------------------------------

pub struct STargetState {
    pub targets: Seq<u8>,
    /// `target_compensation_`; `None` = poisoned.
    pub comp: Option<u32>,
}

pub open spec fn target_init(targets: Seq<u8>) -> STargetState {
    STargetState { targets, comp: Some(0u32) }
}

pub open spec fn target_done(st: STargetState) -> bool {
    st.targets.len() == 0
}

/// `TargetSource::GetNext`.
pub open spec fn target_step(st: STargetState) -> (Option<u32>, STargetState) {
    if st.targets.len() == 0 {
        (None, st)
    } else {
        let (d_r, t) = pvu(st.targets);
        let st1 = STargetState { targets: t, ..st };
        match d_r {
            None => (None, st1),
            Some(d) => match st1.comp {
                None => (None, st1),
                Some(c) => {
                    let target = d as int + c as int;
                    if target > U32_MAX {
                        (None, st1)
                    } else if target + 1 > U32_MAX {
                        (None, STargetState { comp: None, ..st1 })
                    } else {
                        (Some(target as u32), STargetState { comp: Some((target + 1) as u32), ..st1 })
                    }
                },
            },
        }
    }
}

pub proof fn lemma_target_step_shrinks(st: STargetState)
    ensures
        target_step(st).0 is Some ==> target_step(st).1.targets.len() < st.targets.len(),
{
    lemma_pvu_shrinks(st.targets);
}

pub open spec fn target_run(st: STargetState) -> (Seq<u32>, STargetState)
    decreases st.targets.len(),
    via target_run_decreases
{
    match target_step(st) {
        (None, st2) => (Seq::empty(), st2),
        (Some(e), st2) => {
            let (r, fin) = target_run(st2);
            (seq![e].add(r), fin)
        },
    }
}

#[verifier::decreases_by]
proof fn target_run_decreases(st: STargetState) {
    lemma_target_step_shrinks(st);
}

pub open spec fn targets_spec(targets: Seq<u8>) -> Seq<u32> {
    target_run(target_init(targets)).0
}

// ---------------------------------------------------------------------------
// ValidateEquivalencesAndExtraData
// ---------------------------------------------------------------------------

/// `RangeIsBounded(begin, size, bound)`.
pub open spec fn range_is_bounded(begin: u32, size: u32, bound: int) -> bool {
    begin < bound && size <= bound - begin
}

/// `Equivalence::dst_end()` (unsigned wraparound; never reached after the
/// bounds check, which comes first in the C++ loop).
pub open spec fn dst_end(e: Equivalence) -> u32 {
    (e.dst_offset as int + e.length as int) as u32
}

/// `prev_dst_end` before iteration `i`.
pub open spec fn prev_dst_end(eqs: Seq<Equivalence>, i: int) -> u32 {
    if i == 0 {
        0u32
    } else {
        dst_end(eqs[i - 1])
    }
}

/// The per-equivalence checks of the loop, for index `i`.
pub open spec fn eq_ok_at(eqs: Seq<Equivalence>, i: int, old_size: int, new_size: int) -> bool {
    &&& range_is_bounded(eqs[i].src_offset, eqs[i].length, old_size)
    &&& range_is_bounded(eqs[i].dst_offset, eqs[i].length, new_size)
    &&& prev_dst_end(eqs, i) <= dst_end(eqs[i])
}

/// All loop iterations pass.
pub open spec fn eqs_ok(eqs: Seq<Equivalence>, old_size: int, new_size: int) -> bool {
    forall|i: int| 0 <= i < eqs.len() ==> eq_ok_at(eqs, i, old_size, new_size)
}

/// Sum of the first `n` lengths (`total_length`, before the validity check).
pub open spec fn sum_len(eqs: Seq<Equivalence>, n: nat) -> int
    recommends
        n <= eqs.len(),
    decreases n,
{
    if n == 0 {
        0
    } else {
        sum_len(eqs, (n - 1) as nat) + eqs[n - 1].length as int
    }
}

pub proof fn lemma_sum_len_nonneg(eqs: Seq<Equivalence>, n: nat)
    requires
        n <= eqs.len(),
    ensures
        0 <= sum_len(eqs, n),
    decreases n,
{
    if n > 0 {
        lemma_sum_len_nonneg(eqs, (n - 1) as nat);
    }
}

pub proof fn lemma_sum_len_mono(eqs: Seq<Equivalence>, a: nat, b: nat)
    requires
        a <= b <= eqs.len(),
    ensures
        sum_len(eqs, a) <= sum_len(eqs, b),
    decreases b,
{
    if a < b {
        lemma_sum_len_mono(eqs, a, (b - 1) as nat);
        lemma_sum_len_nonneg(eqs, (b - 1) as nat);
    }
}

/// `PatchElementReader::ValidateEquivalencesAndExtraData`.
pub open spec fn validate_spec(
    em: SElementMatch,
    src_skip: Seq<u8>,
    dst_skip: Seq<u8>,
    copy_count: Seq<u8>,
    extra_len: int,
) -> bool {
    let eqs = equivalences_spec(src_skip, dst_skip, copy_count);
    let total = sum_len(eqs, eqs.len());
    &&& eqs_ok(eqs, em.old_length as int, em.new_length as int)  // "Out of bounds/order"
    &&& total <= U32_MAX  // total_length.IsValid()
    &&& em.new_length >= total  // new size < total_length fails
    &&& extra_len == em.new_length - total  // "Incorrect amount of extra_data."

}

// ---------------------------------------------------------------------------
// Pools, elements, whole patch
// ---------------------------------------------------------------------------

pub open spec fn pools_contain(pools: Seq<(u8, Seq<u8>)>, tag: u8) -> bool {
    exists|j: int| 0 <= j < pools.len() && (#[trigger] pools[j]).0 == tag
}

/// The `for (i < pool_count)` loop of `PatchElementReader::Initialize`;
/// `n` iterations remain, `acc` holds the pools read so far.
pub open spec fn p_pools(s: Seq<u8>, n: nat, acc: Seq<(u8, Seq<u8>)>) -> Option<
    (Seq<(u8, Seq<u8>)>, Seq<u8>),
>
    decreases n,
{
    if n == 0 {
        Some((acc, s))
    } else {
        match p_u8(s) {
            None => None,
            Some((tag, s1)) => if tag == NO_POOL_TAG {
                None  // "Invalid pool_tag encountered in ExtraTargetList."

            } else if pools_contain(acc, tag) {
                None  // "Multiple ExtraTargetList found for the same pool_tag."

            } else {
                match p_buffer(s1) {
                    None => None,
                    Some((buf, s2)) => p_pools(s2, (n - 1) as nat, acc.push((tag, buf))),
                }
            },
        }
    }
}

/// `PatchElementReader::Initialize`.
#[verifier::opaque]
pub open spec fn p_element(s: Seq<u8>) -> Option<(SElement, Seq<u8>)> {
    match p_element_header(s) {
        None => None,
        Some((h, s)) => match check_element_match(h) {
            None => None,
            Some(em) => match p_buffer(s) {
                None => None,
                Some((src_skip, s)) => match p_buffer(s) {
                    None => None,
                    Some((dst_skip, s)) => match p_buffer(s) {
                        None => None,
                        Some((copy_count, s)) => match p_buffer(s) {
                            None => None,
                            Some((extra_data, s)) => if !validate_spec(
                                em,
                                src_skip,
                                dst_skip,
                                copy_count,
                                extra_data.len() as int,
                            ) {
                                None
                            } else {
                                match p_buffer(s) {
                                    None => None,
                                    Some((raw_delta_skip, s)) => match p_buffer(s) {
                                        None => None,
                                        Some((raw_delta_diff, s)) => match p_buffer(s) {
                                            None => None,
                                            Some((reference_delta, s)) => match p_u32(s) {
                                                None => None,
                                                Some((pool_count, s)) => match p_pools(
                                                    s,
                                                    pool_count as nat,
                                                    Seq::empty(),
                                                ) {
                                                    None => None,
                                                    Some((pools, s)) => Some(
                                                        (
                                                            SElement {
                                                                em,
                                                                src_skip,
                                                                dst_skip,
                                                                copy_count,
                                                                extra_data,
                                                                raw_delta_skip,
                                                                raw_delta_diff,
                                                                reference_delta,
                                                                pools,
                                                            },
                                                            s,
                                                        ),
                                                    ),
                                                },
                                            },
                                        },
                                    },
                                }
                            },
                        },
                    },
                },
            },
        },
    }
}

/// `BufferRegion::FitsIn(container)` for the region `[offset, offset + size)`.
pub open spec fn fits_in(offset: u32, size: u32, container: u32) -> bool {
    offset <= container && container - offset >= size
}

/// `Element::EndOffset()` as `offset_t`.
pub open spec fn end_offset(offset: u32, size: u32) -> u32 {
    (offset as int + size as int) as u32
}

/// The element loop of `EnsemblePatchReader::Initialize` with `n` elements
/// left; `cur` is `current_dst_offset`.
pub open spec fn p_elements(
    s: Seq<u8>,
    n: nat,
    h: SPatchHeader,
    cur: u32,
    acc: Seq<SElement>,
) -> Option<(Seq<SElement>, u32, Seq<u8>)>
    decreases n,
{
    if n == 0 {
        Some((acc, cur, s))
    } else {
        match p_element(s) {
            None => None,
            Some((e, s1)) => if !fits_in(e.em.old_offset, e.em.old_length, h.old_size)
                || !fits_in(e.em.new_offset, e.em.new_length, h.new_size) {
                None  // "Invalid element encountered."

            } else if e.em.new_offset != cur {
                None  // "Invalid element encountered."

            } else {
                p_elements(
                    s1,
                    (n - 1) as nat,
                    h,
                    end_offset(e.em.new_offset, e.em.new_length),
                    acc.push(e),
                )
            },
        }
    }
}

/// `EnsemblePatchReader::Initialize`.
pub open spec fn parse_spec(bytes: Seq<u8>) -> Option<SPatch> {
    match p_header(bytes) {
        None => None,
        Some((h, s)) => if h.magic != MAGIC {
            None  // "Patch contains invalid magic."

        } else if h.major_version != MAJOR_VERSION {
            None  // "Patch major version doesn't match." (minor is not checked)

        } else {
            match p_u32(s) {
                None => None,
                Some((element_count, s)) => match p_elements(
                    s,
                    element_count as nat,
                    h,
                    0u32,
                    Seq::empty(),
                ) {
                    None => None,
                    Some((elements, cur, s)) => if cur != h.new_size {
                        None  // "Patch elements don't fully cover new image file."

                    } else if s.len() != 0 {
                        None  // "Patch was not fully consumed."

                    } else {
                        Some(SPatch { header: h, elements })
                    },
                },
            }
        },
    }
}

} // verus!
