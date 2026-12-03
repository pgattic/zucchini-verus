//! Verified patch application: `apply_verified(old, patch)` equals
//! `apply_spec(old@, patch@)` (see `apply_spec.rs`), in time linear in the
//! sizes of the inputs and the output.

#![allow(clippy::question_mark)]

use vstd::prelude::*;
use vstd::slice::slice_subrange;

verus! {

#[cfg(verus_keep_ghost)]
use crate::apply_spec::*;
pub use crate::apply_spec::Status;
use crate::crc32::calculate_crc32;
use crate::disasm_model::Disasm;
use crate::refs::apply_refs_dis_exec;
#[cfg(verus_keep_ghost)]
use crate::refs_spec::apply_refs_spec;
#[cfg(verus_keep_ghost)]
use crate::crc32::crc32_spec;
use crate::patch::{parse_patch, ElementReader};
#[cfg(verus_keep_ghost)]
use crate::patch::elements_view;
use crate::patch_spec::Equivalence;
use crate::patch_streams::EquivalenceSource;
#[cfg(verus_keep_ghost)]
use crate::patch_spec::*;

/// `out.extend(s[a..b])`.
pub fn append_range(out: &mut Vec<u8>, s: &[u8], a: usize, b: usize)
    requires
        a <= b <= s@.len(),
    ensures
        final(out)@ == old(out)@ + s@.subrange(a as int, b as int),
{
    let mut i = a;
    while i < b
        invariant
            a <= i <= b <= s@.len(),
            out@ == old(out)@ + s@.subrange(a as int, i as int),
        decreases b - i,
    {
        out.push(s[i]);
        proof {
            assert(s@.subrange(a as int, i as int + 1) =~= s@.subrange(a as int, i as int).push(
                s@[i as int],
            ));
            assert(out@ =~= old(out)@ + s@.subrange(a as int, i as int + 1));
        }
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// ApplyEquivalenceAndExtraData
// ---------------------------------------------------------------------------

/// `ApplyEquivalenceAndExtraData`.
pub fn apply_copy(old: &[u8], er: &ElementReader<'_>) -> (r: Option<Vec<u8>>)
    ensures
        match apply_copy_spec(old@, er@, er.em.new_length as nat) {
            Some(v) => r is Some && r->0@ == v,
            None => r is None,
        },
{
    let ghost e = er@;
    let ghost full = equivalences_spec(e.src_skip, e.dst_skip, e.copy_count);
    let ghost fin = equivalences_rest(e.src_skip, e.dst_skip, e.copy_count);
    let ghost init = eq_init(e.src_skip, e.dst_skip, e.copy_count);
    let mut src = er.equivalence_source();
    let mut extra = er.extra_data_source();
    let mut out: Vec<u8> = Vec::new();
    let ghost mut cur = src@;
    proof {
        assert(out@ =~= Seq::<u8>::empty());
    }
    loop
        invariant_except_break
            src@ == cur,
        invariant
            copy_rec(old@, full, CopySt { out: Seq::empty(), extra: e.extra_data }) == copy_rec(
                old@,
                eq_run(cur).0,
                CopySt { out: out@, extra: extra@ },
            ),
            eq_run(cur).1 == fin,
            full == equivalences_spec(e.src_skip, e.dst_skip, e.copy_count),
            e == er@,
        ensures
            copy_rec(old@, full, CopySt { out: Seq::empty(), extra: e.extra_data }) == Some(
                CopySt { out: out@, extra: extra@ },
            ),
            src@ == fin,
        decreases cur.copy_count.len(),
    {
        let ghost s0 = cur;
        let ghost ex0 = extra@;
        let r = src.get_next();
        match r {
            None => {
                proof {
                    assert(eq_step(s0).0 is None);
                    assert(eq_run(s0) == (Seq::<Equivalence>::empty(), src@));
                    assert(copy_rec(old@, Seq::<Equivalence>::empty(), CopySt { out: out@, extra: extra@ })
                        == Some(CopySt { out: out@, extra: extra@ }));
                }
                break ;
            },
            Some(eq) => {
                proof {
                    lemma_eq_step_shrinks(s0);
                    let rest = eq_run(src@).0;
                    assert(eq_run(s0).0 == seq![eq].add(rest));
                    assert(eq_run(s0).0.skip(1) =~= rest);
                    assert(eq_run(s0).1 == eq_run(src@).1);
                }
                // gap = dst_offset - out.len()
                if (eq.dst_offset as u64) < out.len() as u64 {
                    proof {
                        assert(copy_one(old@, CopySt { out: out@, extra: ex0 }, eq) is None);
                    }
                    return None;
                }
                let gap: u32 = (eq.dst_offset as u64 - out.len() as u64) as u32;
                let chunk = match extra.get_next(gap) {
                    Some(c) => c,
                    None => {
                        proof {
                            assert(copy_one(old@, CopySt { out: out@, extra: ex0 }, eq) is None);
                        }
                        return None;
                    },
                };
                let src_end: u64 = eq.src_offset as u64 + eq.length as u64;
                if src_end > old.len() as u64 {
                    proof {
                        assert(copy_one(old@, CopySt { out: out@, extra: ex0 }, eq) is None);
                    }
                    return None;
                }
                let ghost out0 = out@;
                append_range(&mut out, chunk, 0, chunk.len());
                append_range(&mut out, old, eq.src_offset as usize, src_end as usize);
                proof {
                    assert(chunk@.subrange(0, chunk@.len() as int) =~= chunk@);
                    cur = src@;
                }
            },
        }
    }
    let done = src.done();
    let new_len = er.em.new_length as u64;
    if out.len() as u64 > new_len {
        return None;
    }
    let gap: u32 = (new_len - out.len() as u64) as u32;
    let chunk = match extra.get_next(gap) {
        Some(c) => c,
        None => return None,
    };
    if !(done && extra.done()) {
        return None;
    }
    append_range(&mut out, chunk, 0, chunk.len());
    proof {
        assert(chunk@.subrange(0, chunk@.len() as int) =~= chunk@);
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// ApplyRawDelta
// ---------------------------------------------------------------------------

/// `b + diff` modulo 256.
pub fn add_diff(b: u8, diff: i8) -> (r: u8)
    ensures
        r as int == (b as int + diff as int) % 256,
{
    let sum: i16 = b as i16 + diff as i16;
    if sum < 0 {
        (sum + 256) as u8
    } else if sum > 255 {
        (sum - 256) as u8
    } else {
        sum as u8
    }
}

/// `while (equivalence && base + equivalence->length <= copy_offset)`.
/// Returns the new current equivalence; `eqs` and `base` are updated.
pub fn advance_equivalence(
    eqs: &mut EquivalenceSource<'_>,
    cur: Option<Equivalence>,
    base: &mut u64,
    off: u32,
) -> (r: Option<Equivalence>)
    requires
        *old(base) <= 0xFFFF_FFFFu64,
    ensures
        (r, final(eqs)@, *final(base) as int) == eq_advance(
            old(eqs)@,
            cur,
            *old(base) as int,
            off,
        ),
        *final(base) <= 0xFFFF_FFFFu64,
{
    let ghost adv0 = eq_advance(eqs@, cur, *base as int, off);
    let mut cur = cur;
    loop
        invariant_except_break
            eq_advance(eqs@, cur, *base as int, off) == adv0,
            *base <= 0xFFFF_FFFFu64,
        invariant
            *base <= 0xFFFF_FFFFu64,
        ensures
            (cur, eqs@, *base as int) == adv0,
        decreases eqs@.copy_count.len(), (if cur is Some {
            1nat
        } else {
            0nat
        }),
    {
        match cur {
            None => break,
            Some(eq) => {
                let end: u64 = *base + eq.length as u64;
                if end > 0xFFFF_FFFF {
                    cur = None;
                    break;
                }
                if end <= off as u64 {
                    proof {
                        lemma_eq_step_shrinks(eqs@);
                        lemma_eq_step_len(eqs@);
                    }
                    *base = end;
                    cur = eqs.get_next();
                } else {
                    break;
                }
            },
        }
    }
    cur
}

/// `ApplyRawDelta` on `img` (the output of the copy step).
pub fn apply_raw_delta(er: &ElementReader<'_>, img: &mut Vec<u8>) -> (ok: bool)
    ensures
        ok == (apply_raw_delta_spec(old(img)@, er@) is Some),
        ok ==> final(img)@ == apply_raw_delta_spec(old(img)@, er@)->0,
{
    let ghost e = er@;
    let ghost target = apply_raw_delta_spec(img@, e);
    let mut eqs = er.equivalence_source();
    let mut raw = er.raw_delta_source();
    let mut cur = eqs.get_next();
    let mut base: u64 = 0;
    loop
        invariant_except_break
            e == er@,
            target == apply_raw_delta_spec(old(img)@, er@),
            target == raw_loop(
                raw@,
                RawSt { img: img@, eqst: eqs@, cur, base: base as int },
            ),
        invariant
            base <= 0xFFFF_FFFFu64,
        ensures
            target == if raw_done(raw@) {
                Some(img@)
            } else {
                None
            },
        decreases raw@.skip.len(),
    {
        let ghost rst0 = raw@;
        let ghost s0 = RawSt { img: img@, eqst: eqs@, cur, base: base as int };
        assert(target == raw_loop(rst0, s0));
        let r = raw.get_next();
        match r {
            None => {
                break ;
            },
            Some(d) => {
                proof {
                    lemma_raw_step_shrinks(rst0);
                    assert(raw_step(rst0) == (r, raw@));
                }
                let c = advance_equivalence(&mut eqs, cur, &mut base, d.copy_offset);
                match c {
                    None => {
                        proof {
                            assert(raw_one(s0, d) is None);
                            assert(raw_loop(rst0, s0) is None);
                            assert(target is None);
                            assert(apply_raw_delta_spec(old(img)@, er@) is None);
                        }
                        return false;
                    },
                    Some(eq) => {
                        let idx: i64 = eq.dst_offset as i64 - base as i64 + d.copy_offset as i64;
                        proof {
                            assert(idx as int == eq.dst_offset as int - base as int + d.copy_offset as int);
                        }
                        if idx < 0 {
                            proof {
                                assert(raw_one(s0, d) is None);
                                assert(raw_loop(rst0, s0) is None);
                            }
                            return false;
                        }
                        let idx: u64 = idx as u64;
                        if idx >= img.len() as u64 {
                            proof {
                                assert(raw_one(s0, d) is None);
                                assert(raw_loop(rst0, s0) is None);
                            }
                            return false;
                        }
                        let v = add_diff(img[idx as usize], d.diff);
                        img.set(idx as usize, v);
                        cur = c;
                    },
                }
            },
        }
    }
    raw.done()
}

// ---------------------------------------------------------------------------
// Element and whole patch
// ---------------------------------------------------------------------------
/// `ApplyReferencesCorrection` (`apply_refs_spec`): `NoOp` is native (only the
/// reference-delta stream must be empty); every other type goes through the
/// trusted disassembler `D`.
pub fn apply_refs<D: Disasm>(old_region: &[u8], img: &mut Vec<u8>, er: &ElementReader<'_>) -> (ok: bool)
    ensures
        match apply_refs_spec(old_region@, old(img)@, er@) {
            Some(v) => ok && final(img)@ == v,
            None => !ok,
        },
{
    if er.em.exe_type == 0x704F_6F4Eu32 {
        return er.reference_delta_source().done();
    }
    apply_refs_dis_exec::<D>(old_region, img, er)
}

/// `ApplyElement`.
pub fn apply_element<D: Disasm>(old_region: &[u8], er: &ElementReader<'_>) -> (r: Option<Vec<u8>>)
    ensures
        match apply_element_spec(old_region@, er@, er.em.new_length as nat) {
            Some(v) => r is Some && r->0@ == v,
            None => r is None,
        },
{
    let mut img = match apply_copy(old_region, er) {
        Some(v) => v,
        None => return None,
    };
    if !apply_raw_delta(er, &mut img) {
        return None;
    }
    if !apply_refs::<D>(old_region, &mut img, er) {
        return None;
    }
    Some(img)
}

/// Once an element fails, so does every longer prefix.
proof fn lemma_apply_elements_none(old: Seq<u8>, els: Seq<SElement>, k: nat, m: nat)
    requires
        k <= m,
        apply_elements(old, els, k) is None,
    ensures
        apply_elements(old, els, m) is None,
    decreases m,
{
    if m > k {
        lemma_apply_elements_none(old, els, k, (m - 1) as nat);
    }
}

/// `zucchini::Apply`.
///
/// T1 (total, no panic/overflow, terminating) is the fact that this function
/// verifies; T3 is the first `ensures` (value and status agree with
/// `apply_spec`); T2 is the second.
pub fn apply_verified<D: Disasm>(old: &[u8], patch: &[u8]) -> (r: Result<Vec<u8>, Status>)
    ensures
        match apply_spec(old@, patch@) {
            Ok(v) => r is Ok && r->Ok_0@ == v,
            Err(s) => r is Err && r->Err_0 == s,
        },
        r is Ok ==> {
            &&& parse_spec(patch@) is Some
            &&& r->Ok_0@.len() == parse_spec(patch@)->0.header.new_size
            &&& crc32_spec(r->Ok_0@) == parse_spec(patch@)->0.header.new_crc
        },
{
    let reader = match parse_patch(patch) {
        Some(p) => p,
        None => return Err(Status::PatchReadError),
    };
    let header = reader.header;
    if old.len() as u64 != header.old_size as u64 || calculate_crc32(old) != header.old_crc {
        return Err(Status::InvalidOldImage);
    }
    let ghost els = parse_spec(patch@)->0.elements;
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    proof {
        assert(out@ =~= Seq::<u8>::empty());
        assert(els == elements_view(reader.elements@));
        assert(header == parse_spec(patch@)->0.header);
    }
    while i < reader.elements.len()
        invariant
            i <= reader.elements@.len(),
            els == elements_view(reader.elements@),
            parse_spec(patch@) is Some,
            els == parse_spec(patch@)->0.elements,
            header == parse_spec(patch@)->0.header,
            old@.len() == header.old_size,
            crc32_spec(old@) == header.old_crc,
            apply_elements(old@, els, i as nat) == Some(out@),
        decreases reader.elements.len() - i,
    {
        let er = &reader.elements[i];
        let a: u64 = er.em.old_offset as u64;
        let b: u64 = a + er.em.old_length as u64;
        proof {
            assert(els[i as int] == er@);
        }
        if b > old.len() as u64 {
            proof {
                lemma_apply_elements_none(old@, els, i as nat + 1, els.len());
            }
            return Err(Status::Fatal);
        }
        let region = slice_subrange(old, a as usize, b as usize);
        let v = match apply_element::<D>(region, er) {
            Some(v) => v,
            None => {
                proof {
                    lemma_apply_elements_none(old@, els, i as nat + 1, els.len());
                }
                return Err(Status::Fatal);
            },
        };
        append_range(&mut out, &v, 0, v.len());
        proof {
            assert(v@.subrange(0, v@.len() as int) =~= v@);
        }
        i += 1;
    }
    if out.len() as u64 != header.new_size as u64 || calculate_crc32(&out) != header.new_crc {
        return Err(Status::InvalidNewImage);
    }
    Ok(out)
}

/// Non-generic entry point: `apply_verified` with the verified dispatcher
/// (`dispatch.rs`; the only assumption is `disasm_link.rs`).
pub fn apply(old: &[u8], patch: &[u8]) -> (r: Result<Vec<u8>, Status>)
    ensures
        match apply_spec(old@, patch@) {
            Ok(v) => r is Ok && r->Ok_0@ == v,
            Err(s) => r is Err && r->Err_0 == s,
        },
        r is Ok ==> {
            &&& parse_spec(patch@) is Some
            &&& r->Ok_0@.len() == parse_spec(patch@)->0.header.new_size
            &&& crc32_spec(r->Ok_0@) == parse_spec(patch@)->0.header.new_crc
        },
{
    apply_verified::<crate::dispatch::VerifiedDisassembler>(old, patch)
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;
    use zucchini::patch::header::RawDeltaUnit;
    use zucchini::patch::writer::*;
    use zucchini::types::{Element, ElementMatch, Equivalence, ExecutableType};

    /// A disassembler that never parses: only `NoOp` patches succeed.
    struct NoDisasm;
    impl Disasm for NoDisasm {
        fn make(_: u32, _: &[u8]) -> Option<(Self, usize)> {
            None
        }
        fn groups(&self) -> Vec<crate::disasm_model::RefTraits> {
            Vec::new()
        }
        fn read(&mut self, _: u8, _: u32, _: u32) -> Option<Vec<crate::disasm_model::Reference>> {
            None
        }
        fn write(&mut self, _: u8, _: &mut [u8], _: &[crate::disasm_model::Reference]) -> bool {
            false
        }
    }

    fn apply_verified(old: &[u8], patch: &[u8]) -> Result<Vec<u8>, Status> {
        super::apply_verified::<NoDisasm>(old, patch)
    }

    fn matched(old_len: usize, new_len: usize, t: ExecutableType) -> ElementMatch {
        ElementMatch {
            old_element: Element::new(0, old_len, t),
            new_element: Element::new(0, new_len, t),
        }
    }

    fn serialize(w: EnsemblePatchWriter) -> Vec<u8> {
        let mut out = Vec::new();
        w.serialize_into(&mut out).unwrap();
        out
    }

    /// new = old[2..6] ++ "XY" ++ old[0..3], with new[1] += 3.
    fn build() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let old = b"abcdefghij".to_vec();
        let mut new = Vec::new();
        new.extend_from_slice(&old[2..6]);
        new.extend_from_slice(b"XY");
        new.extend_from_slice(&old[0..3]);
        new[1] = new[1].wrapping_add(3);
        let mut w = EnsemblePatchWriter::new(&old, &new);
        let mut pe = PatchElementWriter::new(matched(old.len(), new.len(), ExecutableType::NoOp));
        let mut es = EquivalenceSink::new();
        es.put_next(Equivalence { src_offset: 2, dst_offset: 0, length: 4 });
        es.put_next(Equivalence { src_offset: 0, dst_offset: 6, length: 3 });
        pe.set_equivalence_sink(es);
        let mut xs = ExtraDataSink::new();
        xs.put_next(b"XY");
        pe.set_extra_data_sink(xs);
        let mut rs = RawDeltaSink::new();
        rs.put_next(RawDeltaUnit { copy_offset: 1, diff: 3 });
        pe.set_raw_delta_sink(rs);
        w.add_element(pe);
        let p = serialize(w);
        (old, new, p)
    }

    #[test]
    fn copy_extra_and_raw_delta() {
        let (old, new, patch) = build();
        assert_eq!(apply_verified(&old, &patch), Ok(new));
    }

    #[test]
    fn pure_extra_data() {
        let old = b"old".to_vec();
        let new = b"brand new".to_vec();
        let mut w = EnsemblePatchWriter::new(&old, &new);
        let mut pe = PatchElementWriter::new(matched(3, new.len(), ExecutableType::NoOp));
        let mut xs = ExtraDataSink::new();
        xs.put_next(&new);
        pe.set_extra_data_sink(xs);
        w.add_element(pe);
        assert_eq!(apply_verified(&old, &serialize(w)), Ok(new));
    }

    #[test]
    fn negative_delta_wraps() {
        let old = b"abc".to_vec();
        let new = vec![b'a', b'b'.wrapping_sub(5), b'c'];
        let mut w = EnsemblePatchWriter::new(&old, &new);
        let mut pe = PatchElementWriter::new(matched(3, 3, ExecutableType::NoOp));
        let mut es = EquivalenceSink::new();
        es.put_next(Equivalence { src_offset: 0, dst_offset: 0, length: 3 });
        pe.set_equivalence_sink(es);
        let mut rs = RawDeltaSink::new();
        rs.put_next(RawDeltaUnit { copy_offset: 1, diff: -5 });
        pe.set_raw_delta_sink(rs);
        w.add_element(pe);
        assert_eq!(apply_verified(&old, &serialize(w)), Ok(new));
    }

    #[test]
    fn wrong_old_image() {
        let (mut old, _, patch) = build();
        old[0] ^= 1;
        assert_eq!(apply_verified(&old, &patch), Err(Status::InvalidOldImage));
        assert_eq!(apply_verified(&old[1..], &patch), Err(Status::InvalidOldImage));
    }

    #[test]
    fn bad_new_crc() {
        let (old, _, mut patch) = build();
        patch[20] ^= 0xFF;
        assert_eq!(apply_verified(&old, &patch), Err(Status::InvalidNewImage));
    }

    #[test]
    fn garbage_patch() {
        assert_eq!(apply_verified(b"abc", b"garbage"), Err(Status::PatchReadError));
        assert_eq!(apply_verified(b"", b""), Err(Status::PatchReadError));
    }

    #[test]
    fn trailing_reference_delta_is_fatal() {
        let old = b"abcdefghij".to_vec();
        let mut w = EnsemblePatchWriter::new(&old, &old);
        let mut pe = PatchElementWriter::new(matched(10, 10, ExecutableType::NoOp));
        let mut es = EquivalenceSink::new();
        es.put_next(Equivalence { src_offset: 0, dst_offset: 0, length: 10 });
        pe.set_equivalence_sink(es);
        let mut rd = ReferenceDeltaSink::new();
        rd.put_next(5);
        pe.set_reference_delta_sink(rd);
        w.add_element(pe);
        assert_eq!(apply_verified(&old, &serialize(w)), Err(Status::Fatal));
    }

    #[test]
    fn non_noop_exe_type_is_fatal() {
        let old = b"abcdefghij".to_vec();
        let mut w = EnsemblePatchWriter::new(&old, &old);
        let mut pe = PatchElementWriter::new(matched(10, 10, ExecutableType::Win32X86));
        let mut es = EquivalenceSink::new();
        es.put_next(Equivalence { src_offset: 0, dst_offset: 0, length: 10 });
        pe.set_equivalence_sink(es);
        w.add_element(pe);
        assert_eq!(apply_verified(&old, &serialize(w)), Err(Status::Fatal));
    }

    #[test]
    fn raw_delta_without_equivalence_is_fatal() {
        let old = b"abcdefghij".to_vec();
        let new = b"0123456789".to_vec();
        let mut w = EnsemblePatchWriter::new(&old, &new);
        let mut pe = PatchElementWriter::new(matched(10, 10, ExecutableType::NoOp));
        let mut xs = ExtraDataSink::new();
        xs.put_next(&new);
        pe.set_extra_data_sink(xs);
        let mut rs = RawDeltaSink::new();
        rs.put_next(RawDeltaUnit { copy_offset: 0, diff: 1 });
        pe.set_raw_delta_sink(rs);
        w.add_element(pe);
        assert_eq!(apply_verified(&old, &serialize(w)), Err(Status::Fatal));
    }

    #[test]
    fn extra_targets_for_noop_are_ignored() {
        use zucchini::types::PoolTag;
        let old = b"abcdefghij".to_vec();
        let mut w = EnsemblePatchWriter::new(&old, &old);
        let mut pe = PatchElementWriter::new(matched(10, 10, ExecutableType::NoOp));
        let mut es = EquivalenceSink::new();
        es.put_next(Equivalence { src_offset: 0, dst_offset: 0, length: 10 });
        pe.set_equivalence_sink(es);
        let mut ts = TargetSink::new();
        ts.put_next(3);
        pe.set_target_sink(PoolTag(0), ts);
        w.add_element(pe);
        assert_eq!(apply_verified(&old, &serialize(w)), Ok(old));
    }

    #[test]
    fn status_codes_match_unverified() {
        use zucchini::status::Status as U;
        assert_eq!(Status::PatchReadError.code(), U::PatchReadError.code());
        assert_eq!(Status::InvalidOldImage.code(), U::InvalidOldImage.code());
        assert_eq!(Status::InvalidNewImage.code(), U::InvalidNewImage.code());
        assert_eq!(Status::Fatal.code(), U::Fatal.code());
    }
}
