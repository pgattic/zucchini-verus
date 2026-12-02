//! Phase 2: the literal fallback patch. `literal_patch(old, new)` is the
//! simplest valid Zucchini 2.0 patch: a single `NoOp` element with no
//! equivalences, whose extra data is the whole new file. It is proven (T4)
//! that `apply_spec(old, literal_patch(old, new)) == Ok(new)`.
//!
//! Precondition: both files are non-empty (and fit in `u32`). The C++ reader
//! rejects elements with zero old or new length ("Empty patch element found"),
//! so no valid one-element patch exists for an empty file; this is a property of
//! the format, not of this code (see `docs/PHASE2.md`).

use vstd::prelude::*;

use crate::apply::append_range;
use crate::crc32::calculate_crc32;
#[cfg(verus_keep_ghost)]
use crate::apply_spec::*;
#[cfg(verus_keep_ghost)]
use crate::buffer_source::{le_u16, le_u32};
#[cfg(verus_keep_ghost)]
use crate::crc32::crc32_spec;
#[cfg(verus_keep_ghost)]
use crate::patch_spec::*;
#[cfg(verus_keep_ghost)]
use crate::refs_spec::apply_refs_spec;

verus! {

// ---------------------------------------------------------------------------
// Spec serializer
// ---------------------------------------------------------------------------

/// Little-endian bytes of a `u32`.
pub open spec fn le32(v: u32) -> Seq<u8> {
    seq![(v & 0xFFu32) as u8, ((v >> 8u32) & 0xFFu32) as u8, ((v >> 16u32) & 0xFFu32) as u8, (
    (v >> 24u32) & 0xFFu32) as u8]
}

/// Little-endian bytes of a `u16`.
pub open spec fn le16(v: u16) -> Seq<u8> {
    seq![(v & 0xFFu16) as u8, ((v >> 8u16) & 0xFFu16) as u8]
}

/// A patch buffer: `u32` length, then the bytes.
pub open spec fn buf(b: Seq<u8>) -> Seq<u8> {
    le32(b.len() as u32) + b
}

/// The seven buffers after the element header, then the pool count 0.
pub open spec fn lit_tail(new: Seq<u8>) -> Seq<u8> {
    buf(Seq::empty()) + (buf(Seq::empty()) + (buf(Seq::empty()) + (buf(new) + (buf(Seq::empty())
        + (buf(Seq::empty()) + (buf(Seq::empty()) + le32(0u32)))))))
}

/// Element header (22 bytes) and everything after it.
pub open spec fn lit_element(old_len: u32, new_len: u32, new: Seq<u8>) -> Seq<u8> {
    le32(0u32) + (le32(old_len) + (le32(0u32) + (le32(new_len) + (le32(0x704F_6F4Eu32) + (le16(
        1u16,
    ) + lit_tail(new))))))
}

/// The whole literal patch, with the sizes and CRCs as parameters.
pub open spec fn lit_gen(ol: u32, oc: u32, nl: u32, nc: u32, new: Seq<u8>) -> Seq<u8> {
    le32(0x6363_755Au32) + (le16(2u16) + (le16(0u16) + (le32(ol) + (le32(oc) + (le32(nl) + (le32(
        nc,
    ) + (le32(1u32) + lit_element(ol, nl, new))))))))
}

/// The whole literal patch for `old -> new`.
pub open spec fn literal_bytes(old: Seq<u8>, new: Seq<u8>) -> Seq<u8> {
    lit_gen(old.len() as u32, crc32_spec(old), new.len() as u32, crc32_spec(new), new)
}

// ---------------------------------------------------------------------------
// Cursor lemmas
// ---------------------------------------------------------------------------

proof fn lemma_le32_value(v: u32)
    ensures
        le_u32(le32(v)) == v as int,
{
    assert(((v & 0xFFu32) as u8) as u64 + 0x100u64 * ((((v >> 8u32) & 0xFFu32) as u8) as u64)
        + 0x10000u64 * ((((v >> 16u32) & 0xFFu32) as u8) as u64) + 0x1000000u64 * ((((v >> 24u32)
        & 0xFFu32) as u8) as u64) == v as u64) by (bit_vector);
}

proof fn lemma_le16_value(v: u16)
    ensures
        le_u16(le16(v)) == v as int,
{
    assert(((v & 0xFFu16) as u8) as u32 + 0x100u32 * ((((v >> 8u16) & 0xFFu16) as u8) as u32)
        == v as u32) by (bit_vector);
}

proof fn lemma_p_u32(v: u32, rest: Seq<u8>)
    ensures
        p_u32(le32(v) + rest) == Some((v, rest)),
{
    lemma_le32_value(v);
    let s = le32(v) + rest;
    assert(s.len() >= 4);
    assert(s[0] == le32(v)[0] && s[1] == le32(v)[1] && s[2] == le32(v)[2] && s[3] == le32(v)[3]);
    assert(le_u32(s) == le_u32(le32(v)));
    assert(s.skip(4) =~= rest);
}

proof fn lemma_p_u16(v: u16, rest: Seq<u8>)
    ensures
        p_u16(le16(v) + rest) == Some((v, rest)),
{
    lemma_le16_value(v);
    let s = le16(v) + rest;
    assert(s[0] == le16(v)[0] && s[1] == le16(v)[1]);
    assert(le_u16(s) == le_u16(le16(v)));
    assert(s.skip(2) =~= rest);
}

proof fn lemma_p_buffer(b: Seq<u8>, rest: Seq<u8>)
    requires
        b.len() <= 0xFFFF_FFFF,
    ensures
        p_buffer(buf(b) + rest) == Some((b, rest)),
{
    let s = buf(b) + rest;
    assert(s =~= le32(b.len() as u32) + (b + rest));
    lemma_p_u32(b.len() as u32, b + rest);
    let r = b + rest;
    assert(r.take(b.len() as int) =~= b);
    assert(r.skip(b.len() as int) =~= rest);
}

proof fn lemma_buf_empty()
    ensures
        buf(Seq::empty()) =~= le32(0u32),
{
    assert(buf(Seq::<u8>::empty()) =~= le32(0u32) + Seq::<u8>::empty());
}

// ---------------------------------------------------------------------------
// Parsing the literal patch
// ---------------------------------------------------------------------------

/// The element that `parse_spec` must produce.
pub open spec fn lit_selement(old_len: u32, new_len: u32, new: Seq<u8>) -> SElement {
    SElement {
        em: SElementMatch {
            old_offset: 0u32,
            old_length: old_len,
            new_offset: 0u32,
            new_length: new_len,
            exe_type: 0x704F_6F4Eu32,
        },
        src_skip: Seq::empty(),
        dst_skip: Seq::empty(),
        copy_count: Seq::empty(),
        extra_data: new,
        raw_delta_skip: Seq::empty(),
        raw_delta_diff: Seq::empty(),
        reference_delta: Seq::empty(),
        pools: Seq::empty(),
    }
}

pub open spec fn lit_header_gen(ol: u32, oc: u32, nl: u32, nc: u32) -> SPatchHeader {
    SPatchHeader {
        magic: 0x6363_755Au32,
        major_version: 2u16,
        minor_version: 0u16,
        old_size: ol,
        old_crc: oc,
        new_size: nl,
        new_crc: nc,
    }
}

/// The literal element has no equivalences, so it validates and has no pools.
proof fn lemma_lit_validate(old_len: u32, new_len: u32, new: Seq<u8>)
    requires
        0 < old_len,
        0 < new_len,
        new.len() == new_len,
    ensures
        validate_spec(
            lit_selement(old_len, new_len, new).em,
            Seq::empty(),
            Seq::empty(),
            Seq::empty(),
            new.len() as int,
        ),
        p_pools(Seq::empty(), 0, Seq::empty()) == Some(
            (Seq::<(u8, Seq<u8>)>::empty(), Seq::<u8>::empty()),
        ),
{
    let e: Seq<u8> = Seq::empty();
    let em = lit_selement(old_len, new_len, new).em;
    let eqs = equivalences_spec(e, e, e);
    assert(eqs =~= Seq::<Equivalence>::empty());
    assert(sum_len(eqs, 0) == 0);
    assert(eqs_ok(eqs, old_len as int, new_len as int));
    assert(validate_spec(em, e, e, e, new.len() as int));
    assert(p_pools(e, 0, Seq::empty()) == Some((Seq::<(u8, Seq<u8>)>::empty(), e)));
}

/// The 22-byte element header of the literal patch parses.
proof fn lemma_lit_header(old_len: u32, new_len: u32, new: Seq<u8>)
    requires
        0 < old_len,
        0 < new_len,
    ensures
        p_element_header(lit_element(old_len, new_len, new)) == Some(
            (
                SElementHeader {
                    old_offset: 0,
                    old_length: old_len,
                    new_offset: 0,
                    new_length: new_len,
                    exe_type: 0x704F_6F4Eu32,
                    version: 1u16,
                },
                lit_tail(new),
            ),
        ),
        check_element_match(
            SElementHeader {
                old_offset: 0,
                old_length: old_len,
                new_offset: 0,
                new_length: new_len,
                exe_type: 0x704F_6F4Eu32,
                version: 1u16,
            },
        ) == Some(lit_selement(old_len, new_len, new).em),
{
    let t = lit_tail(new);
    lemma_p_u32(0u32, le32(old_len) + (le32(0u32) + (le32(new_len) + (le32(0x704F_6F4Eu32) + (le16(
        1u16,
    ) + t)))));
    lemma_p_u32(old_len, le32(0u32) + (le32(new_len) + (le32(0x704F_6F4Eu32) + (le16(1u16) + t))));
    lemma_p_u32(0u32, le32(new_len) + (le32(0x704F_6F4Eu32) + (le16(1u16) + t)));
    lemma_p_u32(new_len, le32(0x704F_6F4Eu32) + (le16(1u16) + t));
    lemma_p_u32(0x704F_6F4Eu32, le16(1u16) + t);
    lemma_p_u16(1u16, t);
    let h = SElementHeader {
        old_offset: 0,
        old_length: old_len,
        new_offset: 0,
        new_length: new_len,
        exe_type: 0x704F_6F4Eu32,
        version: 1u16,
    };
    assert(p_element_header(lit_element(old_len, new_len, new)) == Some((h, t)));
    assert(exe_known(0x704F_6F4Eu32));
    let em = lit_selement(old_len, new_len, new).em;
    assert(check_element_match(h) == Some(em));
}

/// The seven buffers of the literal element parse in turn.
proof fn lemma_lit_buffers(new: Seq<u8>)
    requires
        new.len() <= 0xFFFF_FFFF,
    ensures
        ({
            let e: Seq<u8> = Seq::empty();
            let t7 = le32(0u32);
            let t6 = buf(e) + t7;
            let t5 = buf(e) + t6;
            let t4 = buf(e) + t5;
            let t3 = buf(new) + t4;
            let t2 = buf(e) + t3;
            let t1 = buf(e) + t2;
            &&& lit_tail(new) == buf(e) + t1
            &&& p_buffer(buf(e) + t1) == Some((e, t1))
            &&& p_buffer(buf(e) + t2) == Some((e, t2))
            &&& p_buffer(buf(e) + t3) == Some((e, t3))
            &&& p_buffer(buf(new) + t4) == Some((new, t4))
            &&& p_buffer(buf(e) + t5) == Some((e, t5))
            &&& p_buffer(buf(e) + t6) == Some((e, t6))
            &&& p_buffer(buf(e) + t7) == Some((e, t7))
        }),
{
    let e: Seq<u8> = Seq::empty();
    let t7 = le32(0u32);
    let t6 = buf(e) + t7;
    let t5 = buf(e) + t6;
    let t4 = buf(e) + t5;
    let t3 = buf(new) + t4;
    let t2 = buf(e) + t3;
    let t1 = buf(e) + t2;
    assert(lit_tail(new) == buf(e) + t1);
    lemma_p_buffer(e, t1);
    lemma_p_buffer(e, t2);
    lemma_p_buffer(e, t3);
    lemma_p_buffer(new, t4);
    lemma_p_buffer(e, t5);
    lemma_p_buffer(e, t6);
    lemma_p_buffer(e, t7);
}

proof fn lemma_parse_element(old_len: u32, new_len: u32, new: Seq<u8>)
    requires
        0 < old_len,
        0 < new_len,
        new.len() == new_len,
    ensures
        p_element(lit_element(old_len, new_len, new)) == Some(
            (lit_selement(old_len, new_len, new), Seq::<u8>::empty()),
        ),
{
    reveal(p_element);
    let e: Seq<u8> = Seq::empty();
    let t = lit_tail(new);
    lemma_lit_header(old_len, new_len, new);
    lemma_lit_buffers(new);
    lemma_p_u32(0u32, e);
    lemma_lit_validate(old_len, new_len, new);
}

/// The 24-byte patch header and the element count of the literal patch parse.
#[verifier::spinoff_prover]
proof fn lemma_lit_pheader(ol: u32, oc: u32, nl: u32, nc: u32, new: Seq<u8>)
    ensures
        p_header(lit_gen(ol, oc, nl, nc, new)) == Some(
            (lit_header_gen(ol, oc, nl, nc), le32(1u32) + lit_element(ol, nl, new)),
        ),
        p_u32(le32(1u32) + lit_element(ol, nl, new)) == Some((1u32, lit_element(ol, nl, new))),
{
    reveal(lit_gen);
    let el = lit_element(ol, nl, new);
    let r7 = le32(1u32) + el;
    let r6 = le32(nc) + r7;
    let r5 = le32(nl) + r6;
    let r4 = le32(oc) + r5;
    let r3 = le32(ol) + r4;
    let r2 = le16(0u16) + r3;
    let r1 = le16(2u16) + r2;
    lemma_p_u32(0x6363_755Au32, r1);
    lemma_p_u16(2u16, r2);
    lemma_p_u16(0u16, r3);
    lemma_p_u32(ol, r4);
    lemma_p_u32(oc, r5);
    lemma_p_u32(nl, r6);
    lemma_p_u32(nc, r7);
    lemma_p_u32(1u32, el);
    let h = lit_header_gen(ol, oc, nl, nc);
    assert(p_header(lit_gen(ol, oc, nl, nc, new)) == Some((h, r7)));
}

/// The element loop of the literal patch accepts its one element.
proof fn lemma_lit_elements(ol: u32, nl: u32, new: Seq<u8>, h: SPatchHeader)
    requires
        0 < ol,
        0 < nl,
        new.len() == nl,
        h.old_size == ol,
        h.new_size == nl,
    ensures
        p_elements(lit_element(ol, nl, new), 1, h, 0u32, Seq::empty()) == Some(
            (seq![lit_selement(ol, nl, new)], nl, Seq::<u8>::empty()),
        ),
{
    let el = lit_element(ol, nl, new);
    lemma_parse_element(ol, nl, new);
    let se = lit_selement(ol, nl, new);
    assert(fits_in(0u32, ol, ol));
    assert(fits_in(0u32, nl, nl));
    assert(end_offset(0u32, nl) == nl);
    let elems = seq![se];
    assert(Seq::<SElement>::empty().push(se) =~= elems);
    assert(p_elements(Seq::<u8>::empty(), 0, h, nl, elems) == Some(
        (elems, nl, Seq::<u8>::empty()),
    ));
}

#[verifier::spinoff_prover]
proof fn lemma_parse_gen(ol: u32, oc: u32, nl: u32, nc: u32, new: Seq<u8>)
    requires
        0 < ol,
        0 < nl,
        new.len() == nl,
    ensures
        parse_spec(lit_gen(ol, oc, nl, nc, new)) == Some(
            SPatch {
                header: lit_header_gen(ol, oc, nl, nc),
                elements: seq![lit_selement(ol, nl, new)],
            },
        ),
{
    lemma_parse_element(ol, nl, new);
    lemma_lit_pheader(ol, oc, nl, nc, new);
    let h = lit_header_gen(ol, oc, nl, nc);
    lemma_lit_elements(ol, nl, new, h);
    assert(h.magic == MAGIC && h.major_version == MAJOR_VERSION);
    assert(h.new_size == nl);
    assert(1u32 as nat == 1nat);
    assert(p_u32(le32(1u32) + lit_element(ol, nl, new)) == Some((1u32, lit_element(ol, nl, new))));
    assert(parse_spec(lit_gen(ol, oc, nl, nc, new)) == Some(SPatch { header: h, elements: seq![lit_selement(ol, nl, new)] }));
}

// ---------------------------------------------------------------------------
// Applying the literal patch
// ---------------------------------------------------------------------------

/// T4 for the spec: the serialized literal patch applies to exactly `new`.
#[verifier::spinoff_prover]
pub proof fn lemma_apply_literal(old: Seq<u8>, new: Seq<u8>)
    requires
        0 < old.len() <= 0xFFFF_FFFF,
        0 < new.len() <= 0xFFFF_FFFF,
    ensures
        apply_spec(old, literal_bytes(old, new)) == Ok::<Seq<u8>, Status>(new),
{
    let ol = old.len() as u32;
    let nl = new.len() as u32;
    lemma_parse_gen(ol, crc32_spec(old), nl, crc32_spec(new), new);
    let e: Seq<u8> = Seq::empty();
    let se = lit_selement(ol, nl, new);
    let eqs = equivalences_spec(e, e, e);
    assert(eqs =~= Seq::<Equivalence>::empty());
    let region = old.subrange(0, ol as int);
    assert(region =~= old);
    let st0 = CopySt { out: Seq::empty(), extra: new };
    assert(extra_step(new, nl) == (Some(new), e)) by {
        assert(new.take(nl as int) =~= new);
        assert(new.skip(nl as int) =~= e);
    }
    assert(copy_rec(region, eqs, st0) == Some(st0));
    assert(st0.out + new =~= new);
    assert(apply_copy_spec(region, se, nl as nat) == Some(new));
    assert(apply_raw_delta_spec(new, se) == Some(new));
    assert(apply_refs_spec(region, new, se) == Some(new));
    assert(apply_element_spec(region, se, nl as nat) == Some(new));
    assert(apply_elements(old, seq![se], 0) == Some(Seq::<u8>::empty()));
    assert(Seq::<u8>::empty() + new =~= new);
    assert(apply_elements(old, seq![se], 1) == Some(new));
}

// ---------------------------------------------------------------------------
// Exec
// ---------------------------------------------------------------------------

/// Push one chunk while tracking `done + rest == whole`.
fn push_le32(v: &mut Vec<u8>, x: u32, Ghost(rest): Ghost<Seq<u8>>, Ghost(whole): Ghost<Seq<u8>>)
    requires
        old(v)@ + (le32(x) + rest) == whole,
    ensures
        final(v)@ + rest == whole,
{
    v.push((x & 0xFF) as u8);
    v.push(((x >> 8) & 0xFF) as u8);
    v.push(((x >> 16) & 0xFF) as u8);
    v.push(((x >> 24) & 0xFF) as u8);
    proof {
        assert(final(v)@ + rest =~= old(v)@ + (le32(x) + rest));
    }
}

fn push_le16(v: &mut Vec<u8>, x: u16, Ghost(rest): Ghost<Seq<u8>>, Ghost(whole): Ghost<Seq<u8>>)
    requires
        old(v)@ + (le16(x) + rest) == whole,
    ensures
        final(v)@ + rest == whole,
{
    v.push((x & 0xFF) as u8);
    v.push(((x >> 8) & 0xFF) as u8);
    proof {
        assert(final(v)@ + rest =~= old(v)@ + (le16(x) + rest));
    }
}

/// The simplest valid patch from `old` to `new`: one `NoOp` element, no
/// equivalences, `new` as extra data.
///
/// Precondition: both files non-empty (the format cannot express an empty
/// element) and at most `u32::MAX` bytes. Theorem T4: the result applies to
/// exactly `new` under the Phase 1 specification.
pub fn literal_patch(old: &[u8], new: &[u8]) -> (r: Vec<u8>)
    requires
        0 < old@.len() <= 0xFFFF_FFFF,
        0 < new@.len() <= 0xFFFF_FFFF,
    ensures
        r@ == literal_bytes(old@, new@),
        apply_spec(old@, r@) == Ok::<Seq<u8>, Status>(new@),
{
    let ol = old.len() as u32;
    let nl = new.len() as u32;
    let ocrc = calculate_crc32(old);
    let ncrc = calculate_crc32(new);
    let ghost nw = new@;
    let ghost e: Seq<u8> = Seq::empty();
    let ghost whole = lit_gen(ol, ocrc, nl, ncrc, nw);
    let ghost z = le32(0u32);
    // `bN` = bytes still to be written before the N-th tail chunk.
    let ghost b9 = z + e;
    let ghost b8 = z + b9;
    let ghost b7 = z + b8;
    let ghost b6 = z + b7;
    let ghost b5 = nw + b6;
    let ghost b4 = le32(nl) + b5;
    let ghost b3 = z + b4;
    let ghost b2 = z + b3;
    let ghost b1 = z + b2;
    let ghost h6 = le16(1u16) + b1;
    let ghost h5 = le32(0x704F_6F4Eu32) + h6;
    let ghost h4 = le32(nl) + h5;
    let ghost h3 = le32(0u32) + h4;
    let ghost h2 = le32(ol) + h3;
    let ghost h1 = le32(0u32) + h2;
    let ghost g7 = le32(1u32) + h1;
    let ghost g6 = le32(ncrc) + g7;
    let ghost g5 = le32(nl) + g6;
    let ghost g4 = le32(ocrc) + g5;
    let ghost g3 = le32(ol) + g4;
    let ghost g2 = le16(0u16) + g3;
    let ghost g1 = le16(2u16) + g2;
    proof {
        lemma_buf_empty();
        assert(buf(nw) =~= le32(nl) + nw);
        assert(lit_tail(nw) =~= b1);
        assert(lit_element(ol, nl, nw) =~= h1);
        reveal(lit_gen);
        assert(whole =~= le32(0x6363_755Au32) + g1);
    }
    let mut v: Vec<u8> = Vec::new();
    push_le32(&mut v, 0x6363_755A, Ghost(g1), Ghost(whole));
    push_le16(&mut v, 2, Ghost(g2), Ghost(whole));
    push_le16(&mut v, 0, Ghost(g3), Ghost(whole));
    push_le32(&mut v, ol, Ghost(g4), Ghost(whole));
    push_le32(&mut v, ocrc, Ghost(g5), Ghost(whole));
    push_le32(&mut v, nl, Ghost(g6), Ghost(whole));
    push_le32(&mut v, ncrc, Ghost(g7), Ghost(whole));
    push_le32(&mut v, 1, Ghost(h1), Ghost(whole));
    push_le32(&mut v, 0, Ghost(h2), Ghost(whole));
    push_le32(&mut v, ol, Ghost(h3), Ghost(whole));
    push_le32(&mut v, 0, Ghost(h4), Ghost(whole));
    push_le32(&mut v, nl, Ghost(h5), Ghost(whole));
    push_le32(&mut v, 0x704F_6F4E, Ghost(h6), Ghost(whole));
    push_le16(&mut v, 1, Ghost(b1), Ghost(whole));
    push_le32(&mut v, 0, Ghost(b2), Ghost(whole));
    push_le32(&mut v, 0, Ghost(b3), Ghost(whole));
    push_le32(&mut v, 0, Ghost(b4), Ghost(whole));
    push_le32(&mut v, nl, Ghost(b5), Ghost(whole));
    let ghost v_before = v@;
    append_range(&mut v, new, 0, new.len());
    proof {
        assert(nw.subrange(0, nw.len() as int) =~= nw);
        assert(v@ + b6 =~= v_before + (nw + b6));
    }
    push_le32(&mut v, 0, Ghost(b7), Ghost(whole));
    push_le32(&mut v, 0, Ghost(b8), Ghost(whole));
    push_le32(&mut v, 0, Ghost(b9), Ghost(whole));
    push_le32(&mut v, 0, Ghost(e), Ghost(whole));
    proof {
        assert(v@ =~= whole);
        lemma_apply_literal(old@, new@);
    }
    v
}

} // verus!
