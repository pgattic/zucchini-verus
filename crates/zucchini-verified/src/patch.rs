//! Verified patch parser: `parse_patch(bytes)` agrees with
//! `patch_spec::parse_spec(bytes@)` (accept/reject and every parsed field).
//!
//! `PatchReader` holds slices into the patch bytes. Its `View` is `SPatch`.
//! The stream decoders live in `patch_streams`; `ElementReader` hands out fresh
//! sources (`equivalence_source` etc.) whose views are the initial spec states.

#![allow(clippy::question_mark)]

use vstd::prelude::*;

verus! {

use crate::buffer_source::BufferSource;
use crate::patch_spec::*;
use crate::patch_streams::{
    EquivalenceSource, ExtraDataSource, RawDeltaSource, ReferenceDeltaSource, TargetSource,
};

// ---------------------------------------------------------------------------
// Primitive parsers mirroring the cursor primitives of the spec
// ---------------------------------------------------------------------------

/// `patch::ParseBuffer`.
pub fn parse_buffer<'a>(src: &mut BufferSource<'a>) -> (r: Option<&'a [u8]>)
    ensures
        match p_buffer(old(src)@) {
            Some((b, rest)) => r is Some && r->0@ == b && final(src)@ == rest,
            None => r is None,
        },
{
    let size = match src.get_u32_le() {
        Some(v) => v,
        None => return None,
    };
    src.get_region(size as usize)
}

/// `source->GetValue(&header_)`.
pub fn parse_header(src: &mut BufferSource<'_>) -> (r: Option<SPatchHeader>)
    ensures
        match p_header(old(src)@) {
            Some((h, rest)) => r == Some(h) && final(src)@ == rest,
            None => r is None,
        },
{
    let magic = match src.get_u32_le() {
        Some(v) => v,
        None => return None,
    };
    let major_version = match src.get_u16_le() {
        Some(v) => v,
        None => return None,
    };
    let minor_version = match src.get_u16_le() {
        Some(v) => v,
        None => return None,
    };
    let old_size = match src.get_u32_le() {
        Some(v) => v,
        None => return None,
    };
    let old_crc = match src.get_u32_le() {
        Some(v) => v,
        None => return None,
    };
    let new_size = match src.get_u32_le() {
        Some(v) => v,
        None => return None,
    };
    let new_crc = match src.get_u32_le() {
        Some(v) => v,
        None => return None,
    };
    Some(SPatchHeader { magic, major_version, minor_version, old_size, old_crc, new_size, new_crc })
}

/// `source->GetValue(&unsafe_element_header)`.
pub fn parse_element_header(src: &mut BufferSource<'_>) -> (r: Option<SElementHeader>)
    ensures
        match p_element_header(old(src)@) {
            Some((h, rest)) => r == Some(h) && final(src)@ == rest,
            None => r is None,
        },
{
    let old_offset = match src.get_u32_le() {
        Some(v) => v,
        None => return None,
    };
    let old_length = match src.get_u32_le() {
        Some(v) => v,
        None => return None,
    };
    let new_offset = match src.get_u32_le() {
        Some(v) => v,
        None => return None,
    };
    let new_length = match src.get_u32_le() {
        Some(v) => v,
        None => return None,
    };
    let exe_type = match src.get_u32_le() {
        Some(v) => v,
        None => return None,
    };
    let version = match src.get_u16_le() {
        Some(v) => v,
        None => return None,
    };
    Some(SElementHeader { old_offset, old_length, new_offset, new_length, exe_type, version })
}

pub fn exe_known_exec(t: u32) -> (r: bool)
    ensures
        r == exe_known(t),
{
    t == 0x704F_6F4E || t == 0x3638_7850 || t == 0x3436_7850 || t == 0x3638_7845 || t
        == 0x3436_7845 || t == 0x3233_4145 || t == 0x3436_4145 || t == 0x2058_4544 || t
        == 0x2046_545A
}

/// The checks of `patch::ParseElementMatch`.
pub fn check_element_match_exec(h: SElementHeader) -> (r: Option<SElementMatch>)
    ensures
        r == check_element_match(h),
{
    if !exe_known_exec(h.exe_type) || h.version != 1 || h.old_length == 0 || h.new_length == 0 {
        return None;
    }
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

// ---------------------------------------------------------------------------
// ValidateEquivalencesAndExtraData
// ---------------------------------------------------------------------------

/// `RangeIsBounded`.
pub fn range_is_bounded_exec(begin: u32, size: u32, bound: u32) -> (r: bool)
    ensures
        r == range_is_bounded(begin, size, bound as int),
{
    begin < bound && size <= bound - begin
}

/// `PatchElementReader::ValidateEquivalencesAndExtraData`.
pub fn validate_equivalences_and_extra_data(
    em: SElementMatch,
    src_skip: &[u8],
    dst_skip: &[u8],
    copy_count: &[u8],
    extra_len: usize,
) -> (r: bool)
    ensures
        r == validate_spec(em, src_skip@, dst_skip@, copy_count@, extra_len as int),
{
    let ghost full = equivalences_spec(src_skip@, dst_skip@, copy_count@);
    let ghost old_size = em.old_length as int;
    let ghost new_size = em.new_length as int;
    let mut src = EquivalenceSource::new(src_skip, dst_skip, copy_count);
    #[allow(unused_variables, unused_assignments)]
    let mut k: usize = 0;
    let mut total: u64 = 0;
    let mut prev_end: u32 = 0;
    #[allow(unused_variables)]
    let cc_len = copy_count.len();
    let ghost mut cur = src@;
    loop
        invariant_except_break
            src@ == cur,
        invariant
            eq_run(cur).0 == full.skip(k as int),
            k <= full.len(),
            total as int == sum_len(full, k as nat),
            total <= 0xFFFF_FFFFu64,
            prev_end == prev_dst_end(full, k as int),
            forall|i: int| 0 <= i < k ==> #[trigger] eq_ok_at(full, i, old_size, new_size),
            full == equivalences_spec(src_skip@, dst_skip@, copy_count@),
            k + cur.copy_count.len() <= cc_len,
            old_size == em.old_length as int,
            new_size == em.new_length as int,
        ensures
            k == full.len(),
        decreases cur.copy_count.len(),
    {
        let ghost s0 = cur;
        let r = src.get_next();
        match r {
            None => {
                proof {
                    assert(eq_step(s0).0 is None);
                    assert(eq_run(s0).0 == Seq::<Equivalence>::empty());
                    assert(full.skip(k as int).len() == 0);
                }
                break ;
            },
            Some(e) => {
                proof {
                    lemma_eq_step_shrinks(s0);
                    assert(src@.copy_count.len() < s0.copy_count.len());
                    assert(k + 1 <= cc_len);
                    assert(eq_run(s0).0 == seq![e].add(eq_run(src@).0));
                    assert(k < full.len());
                    assert(full.skip(k as int)[0] == full[k as int]);
                    assert(full[k as int] == e);
                    let rest = eq_run(src@).0;
                    assert(forall|i: int| 0 <= i < rest.len() ==> rest[i] == full[k as int + 1 + i]) by {
                        assert forall|i: int| 0 <= i < rest.len() implies rest[i] == full[k as int + 1 + i] by {
                            assert(eq_run(s0).0[i + 1] == rest[i]);
                            assert(full.skip(k as int)[i + 1] == full[k as int + 1 + i]);
                        }
                    }
                    assert(rest.len() == full.len() - k - 1);
                    assert(rest =~= full.skip(k as int + 1));
                }
                let ok_src = range_is_bounded_exec(e.src_offset, e.length, em.old_length);
                let ok_dst = range_is_bounded_exec(e.dst_offset, e.length, em.new_length);
                if !ok_src || !ok_dst {
                    proof {
                        assert(full[k as int] == e);
                        assert(ok_src == range_is_bounded(e.src_offset, e.length, em.old_length as int));
                        assert(ok_dst == range_is_bounded(e.dst_offset, e.length, em.new_length as int));
                        assert(old_size == em.old_length as int);
                        assert(!(range_is_bounded(e.src_offset, e.length, old_size)
                            && range_is_bounded(e.dst_offset, e.length, new_size)));
                        assert(!eq_ok_at(full, k as int, old_size, new_size));
                    }
                    return false;
                }
                let end32: u32 = (e.dst_offset as u64 + e.length as u64) as u32;
                proof {
                    assert(e.dst_offset as int + e.length as int <= em.new_length as int);
                    assert(end32 as int == e.dst_offset as int + e.length as int);
                }
                if prev_end > end32 {
                    proof {
                        assert(prev_dst_end(full, k as int) == prev_end);
                        assert(end32 == dst_end(full[k as int]));
                        assert(!eq_ok_at(full, k as int, old_size, new_size));
                    }
                    return false;
                }
                total += e.length as u64;
                proof {
                    assert(sum_len(full, k as nat + 1) == sum_len(full, k as nat) + e.length as int);
                }
                if total > 0xFFFF_FFFF {
                    proof {
                        lemma_sum_len_mono(full, k as nat + 1, full.len());
                        assert(sum_len(full, full.len()) > 0xFFFF_FFFF);
                    }
                    return false;
                }
                prev_end = end32;
                #[allow(unused_assignments)]
                {
                    k += 1;
                }
                proof {
                    cur = src@;
                }
            },
        }
    }
    proof {
        assert(k == full.len());
        assert(eqs_ok(full, old_size, new_size));
    }
    let new_len = em.new_length as u64;
    new_len >= total && extra_len as u64 == new_len - total
}

// ---------------------------------------------------------------------------
// Pools and elements
// ---------------------------------------------------------------------------

/// One extra-target list: its pool tag and the raw `TargetSource` buffer.
pub struct Pool<'a> {
    pub tag: u8,
    pub buf: &'a [u8],
}

impl<'a> View for Pool<'a> {
    type V = (u8, Seq<u8>);

    open spec fn view(&self) -> (u8, Seq<u8>) {
        (self.tag, self.buf@)
    }
}

pub open spec fn pools_view<'a>(v: Seq<Pool<'a>>) -> Seq<(u8, Seq<u8>)> {
    v.map_values(|p: Pool<'a>| p@)
}


/// Whether some pool already has `tag`.
pub fn pools_contain_exec<'a>(pools: &[Pool<'a>], tag: u8) -> (r: bool)
    ensures
        r == pools_contain(pools_view(pools@), tag),
{
    let mut j: usize = 0;
    while j < pools.len()
        invariant
            j <= pools.len(),
            forall|m: int| 0 <= m < j ==> (#[trigger] pools@[m]).tag != tag,
        decreases pools.len() - j,
    {
        if pools[j].tag == tag {
            proof {
                assert(pools_view(pools@)[j as int].0 == tag);
            }
            return true;
        }
        j += 1;
    }
    proof {
        assert forall|m: int| 0 <= m < pools_view(pools@).len() implies (#[trigger] pools_view(pools@)[m]).0
            != tag by {
            assert(pools_view(pools@)[m] == pools@[m]@);
        }
    }
    false
}
/// The pool loop of `PatchElementReader::Initialize`.
pub fn parse_pools<'a>(src: &mut BufferSource<'a>, count: u32) -> (r: Option<Vec<Pool<'a>>>)
    ensures
        match p_pools(old(src)@, count as nat, Seq::empty()) {
            Some((pools, rest)) => r is Some && pools_view(r->0@) == pools && final(src)@ == rest,
            None => r is None,
        },
{
    let mut pools: Vec<Pool<'a>> = Vec::new();
    let mut i: u32 = 0;
    proof {
        assert(pools_view(pools@) =~= Seq::<(u8, Seq<u8>)>::empty());
    }
    while i < count
        invariant
            i <= count,
            p_pools(old(src)@, count as nat, Seq::empty()) == p_pools(
                src@,
                (count - i) as nat,
                pools_view(pools@),
            ),
        decreases count - i,
    {
        let ghost s0 = src@;
        let tag = match src.get_u8() {
            Some(v) => v,
            None => return None,
        };
        if tag == 0xFF {
            return None;
        }
        if pools_contain_exec(pools.as_slice(), tag) {
            return None;
        }
        let ghost s1 = src@;
        let buf = match parse_buffer(src) {
            Some(b) => b,
            None => return None,
        };
        let ghost acc = pools_view(pools@);
        pools.push(Pool { tag, buf });
        proof {
            assert(pools_view(pools@) =~= acc.push((tag, buf@)));
        }
        i += 1;
    }
    Some(pools)
}

/// One patch element: the validated `ElementMatch` and slices of the raw
/// stream buffers (all inside the patch bytes).
pub struct ElementReader<'a> {
    pub em: SElementMatch,
    pub src_skip: &'a [u8],
    pub dst_skip: &'a [u8],
    pub copy_count: &'a [u8],
    pub extra_data: &'a [u8],
    pub raw_delta_skip: &'a [u8],
    pub raw_delta_diff: &'a [u8],
    pub reference_delta: &'a [u8],
    pub pools: Vec<Pool<'a>>,
}

impl<'a> View for ElementReader<'a> {
    type V = SElement;

    open spec fn view(&self) -> SElement {
        SElement {
            em: self.em,
            src_skip: self.src_skip@,
            dst_skip: self.dst_skip@,
            copy_count: self.copy_count@,
            extra_data: self.extra_data@,
            raw_delta_skip: self.raw_delta_skip@,
            raw_delta_diff: self.raw_delta_diff@,
            reference_delta: self.reference_delta@,
            pools: pools_view(self.pools@),
        }
    }
}

impl<'a> ElementReader<'a> {
    /// Fresh `EquivalenceSource`.
    pub fn equivalence_source(&self) -> (r: EquivalenceSource<'a>)
        ensures
            r@ == eq_init(self@.src_skip, self@.dst_skip, self@.copy_count),
    {
        EquivalenceSource::new(self.src_skip, self.dst_skip, self.copy_count)
    }

    pub fn extra_data_source(&self) -> (r: ExtraDataSource<'a>)
        ensures
            r@ == self@.extra_data,
    {
        ExtraDataSource::new(self.extra_data)
    }

    pub fn raw_delta_source(&self) -> (r: RawDeltaSource<'a>)
        ensures
            r@ == raw_init(self@.raw_delta_skip, self@.raw_delta_diff),
    {
        RawDeltaSource::new(self.raw_delta_skip, self.raw_delta_diff)
    }

    pub fn reference_delta_source(&self) -> (r: ReferenceDeltaSource<'a>)
        ensures
            r@ == self@.reference_delta,
    {
        ReferenceDeltaSource::new(self.reference_delta)
    }

    /// Fresh `TargetSource` for pool `i`.
    pub fn target_source(&self, i: usize) -> (r: TargetSource<'a>)
        requires
            i < self@.pools.len(),
        ensures
            r@ == target_init(self@.pools[i as int].1),
    {
        proof {
            assert(pools_view(self.pools@)[i as int] == self.pools@[i as int]@);
        }
        TargetSource::new(self.pools[i].buf)
    }
}

/// `PatchElementReader::Initialize`.
pub fn parse_element<'a>(src: &mut BufferSource<'a>) -> (r: Option<ElementReader<'a>>)
    ensures
        match p_element(old(src)@) {
            Some((e, rest)) => r is Some && r->0@ == e && final(src)@ == rest,
            None => r is None,
        },
{
    proof {
        reveal(p_element);
    }
    let h = match parse_element_header(src) {
        Some(h) => h,
        None => return None,
    };
    let em = match check_element_match_exec(h) {
        Some(em) => em,
        None => return None,
    };
    let src_skip = match parse_buffer(src) {
        Some(b) => b,
        None => return None,
    };
    let dst_skip = match parse_buffer(src) {
        Some(b) => b,
        None => return None,
    };
    let copy_count = match parse_buffer(src) {
        Some(b) => b,
        None => return None,
    };
    let extra_data = match parse_buffer(src) {
        Some(b) => b,
        None => return None,
    };
    if !validate_equivalences_and_extra_data(em, src_skip, dst_skip, copy_count, extra_data.len()) {
        return None;
    }
    let raw_delta_skip = match parse_buffer(src) {
        Some(b) => b,
        None => return None,
    };
    let raw_delta_diff = match parse_buffer(src) {
        Some(b) => b,
        None => return None,
    };
    let reference_delta = match parse_buffer(src) {
        Some(b) => b,
        None => return None,
    };
    let pool_count = match src.get_u32_le() {
        Some(v) => v,
        None => return None,
    };
    let pools = match parse_pools(src, pool_count) {
        Some(p) => p,
        None => return None,
    };
    Some(
        ElementReader {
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
    )
}

// ---------------------------------------------------------------------------
// Whole patch
// ---------------------------------------------------------------------------

pub struct PatchReader<'a> {
    pub header: SPatchHeader,
    pub elements: Vec<ElementReader<'a>>,
}

pub open spec fn elements_view<'a>(v: Seq<ElementReader<'a>>) -> Seq<SElement> {
    v.map_values(|e: ElementReader<'a>| e@)
}

impl<'a> View for PatchReader<'a> {
    type V = SPatch;

    open spec fn view(&self) -> SPatch {
        SPatch { header: self.header, elements: elements_view(self.elements@) }
    }
}

/// `EnsemblePatchReader::Initialize` on the elements: the loop over
/// `element_count`.
pub fn parse_elements<'a>(
    src: &mut BufferSource<'a>,
    count: u32,
    h: SPatchHeader,
) -> (r: Option<(Vec<ElementReader<'a>>, u32)>)
    ensures
        match p_elements(old(src)@, count as nat, h, 0u32, Seq::empty()) {
            Some((els, cur, rest)) => r is Some && elements_view((r->0).0@) == els && (r->0).1 == cur
                && final(src)@ == rest,
            None => r is None,
        },
{
    let mut elements: Vec<ElementReader<'a>> = Vec::new();
    let mut cur: u32 = 0;
    let mut i: u32 = 0;
    proof {
        assert(elements_view(elements@) =~= Seq::<SElement>::empty());
    }
    while i < count
        invariant
            i <= count,
            p_elements(old(src)@, count as nat, h, 0u32, Seq::empty()) == p_elements(
                src@,
                (count - i) as nat,
                h,
                cur,
                elements_view(elements@),
            ),
        decreases count - i,
    {
        let e = match parse_element(src) {
            Some(e) => e,
            None => return None,
        };
        let new_end = e.em.new_offset as u64 + e.em.new_length as u64;
        // FitsIn(container): offset <= container && container - offset >= size.
        if e.em.old_offset > h.old_size || h.old_size - e.em.old_offset < e.em.old_length {
            return None;
        }
        if e.em.new_offset > h.new_size || h.new_size - e.em.new_offset < e.em.new_length {
            return None;
        }
        if e.em.new_offset != cur {
            return None;
        }
        proof {
            assert(new_end <= 0xFFFF_FFFFu64);
        }
        cur = new_end as u32;
        let ghost acc = elements_view(elements@);
        let ghost ev = e@;
        elements.push(e);
        proof {
            assert(elements_view(elements@) =~= acc.push(ev));
        }
        i += 1;
    }
    Some((elements, cur))
}

/// `EnsemblePatchReader::Initialize` (the `Create` entry point on a buffer).
pub fn parse_patch<'a>(bytes: &'a [u8]) -> (r: Option<PatchReader<'a>>)
    ensures
        r is Some == parse_spec(bytes@) is Some,
        r is Some ==> r->0@ == parse_spec(bytes@)->0,
{
    let mut src = BufferSource::new(bytes);
    let header = match parse_header(&mut src) {
        Some(h) => h,
        None => return None,
    };
    if header.magic != MAGIC {
        return None;
    }
    if header.major_version != MAJOR_VERSION {
        return None;
    }
    let element_count = match src.get_u32_le() {
        Some(v) => v,
        None => return None,
    };
    let (elements, cur) = match parse_elements(&mut src, element_count, header) {
        Some(p) => p,
        None => return None,
    };
    if cur != header.new_size {
        return None;
    }
    if !src.is_empty() {
        return None;
    }
    Some(PatchReader { header, elements })
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    fn create_patch_element() -> Vec<u8> {
        vec![
            // PatchElementHeader
            0x01, 0, 0, 0, // old_offset
            0x51, 0, 0, 0, // old_length
            0x03, 0, 0, 0, // new_offset
            0x13, 0, 0, 0, // new_length
            b'P', b'x', b'8', b'6', // exe_type = EXE_TYPE_WIN32_X86
            0x01, 0x00, // element version
            // EquivalenceSource
            1, 0, 0, 0, // src_skip size
            0x10, // src_skip content
            1, 0, 0, 0, // dst_skip size
            0x00, // dst_skip content
            1, 0, 0, 0, // copy_count size
            0x12, // copy_count content
            // ExtraDataSource
            1, 0, 0, 0, // extra_data size
            0x13, // extra_data content
            // RawDeltaSource
            1, 0, 0, 0, // raw_delta_skip size
            0x14, // raw_delta_skip content
            1, 0, 0, 0, // raw_delta_diff size
            0x15, // raw_delta_diff content
            // ReferenceDeltaSource
            1, 0, 0, 0, // reference_delta size
            0x16, // reference_delta content
            // PatchElementReader
            2, 0, 0, 0, // pool count
            0, // pool_tag
            1, 0, 0, 0, // extra_targets size
            0x17, // extra_targets content
            2, // pool_tag
            1, 0, 0, 0, // extra_targets size
            0x18, // extra_targets content
        ]
    }

    const OFF_OLD_LENGTH: usize = 4;
    const OFF_NEW_LENGTH: usize = 12;
    const OFF_VERSION: usize = 20;

    fn modify_byte(idx: usize, from_val: u8, to_val: u8, data: &mut [u8]) {
        assert_eq!(from_val, data[idx]);
        data[idx] = to_val;
    }

    fn element_ok(data: &[u8]) -> bool {
        let mut s = BufferSource::new(data);
        parse_element(&mut s).is_some()
    }

    #[test]
    fn patch_element_normal() {
        let data = create_patch_element();
        let mut s = BufferSource::new(&data);
        let e = parse_element(&mut s).unwrap();
        assert!(s.is_empty());
        assert_eq!(e.em.exe_type, 0x3638_7850);
        assert_eq!((e.em.old_offset, e.em.old_length), (1, 0x51));
        assert_eq!((e.em.new_offset, e.em.new_length), (3, 0x13));
        assert_eq!(e.src_skip, &[0x10]);
        assert_eq!(e.dst_skip, &[0x00]);
        assert_eq!(e.copy_count, &[0x12]);
        assert_eq!(e.extra_data, &[0x13]);
        assert_eq!(e.raw_delta_skip, &[0x14]);
        assert_eq!(e.raw_delta_diff, &[0x15]);
        assert_eq!(e.reference_delta, &[0x16]);
        assert_eq!(e.pools.len(), 2);
        assert_eq!((e.pools[0].tag, e.pools[0].buf), (0, &[0x17][..]));
        assert_eq!((e.pools[1].tag, e.pools[1].buf), (2, &[0x18][..]));
    }

    #[test]
    fn patch_element_bad_equivalence() {
        let mut data = create_patch_element();
        modify_byte(OFF_OLD_LENGTH, 0x51, 0x04, &mut data); // "old" too small
        assert!(!element_ok(&data));
        let mut data = create_patch_element();
        modify_byte(OFF_NEW_LENGTH, 0x13, 0x05, &mut data); // "new" too small
        assert!(!element_ok(&data));
    }

    #[test]
    fn patch_element_wrong_extra_data() {
        let mut data = create_patch_element();
        modify_byte(OFF_NEW_LENGTH, 0x13, 0x14, &mut data); // insufficient extra data
        assert!(!element_ok(&data));
        let mut data = create_patch_element();
        modify_byte(OFF_NEW_LENGTH, 0x13, 0x12, &mut data); // too much extra data
        assert!(!element_ok(&data));
    }

    #[test]
    fn patch_element_wrong_version() {
        let mut data = create_patch_element();
        modify_byte(OFF_VERSION, 0x01, 0x02, &mut data);
        assert!(!element_ok(&data));
        let mut data = create_patch_element();
        modify_byte(OFF_VERSION, 0x01, 0x00, &mut data);
        assert!(!element_ok(&data));
    }

    #[test]
    fn patch_element_pool_errors() {
        // Pool tag 0xFF is invalid.
        let mut data = create_patch_element();
        let n = data.len();
        data[n - 6] = 0xFF;
        assert!(!element_ok(&data));
        // Duplicate pool tags.
        let mut data = create_patch_element();
        data[n - 6] = 0;
        assert!(!element_ok(&data));
    }

    #[test]
    fn element_match_checks() {
        let em = |old_len: u32, new_len: u32, ty: u32, ver: u16| {
            check_element_match_exec(SElementHeader {
                old_offset: 1,
                old_length: old_len,
                new_offset: 3,
                new_length: new_len,
                exe_type: ty,
                version: ver,
            })
        };
        assert!(em(2, 4, 0x2058_4544, 1).is_some()); // "DEX "
        assert!(em(0, 4, 0x2058_4544, 1).is_none());
        assert!(em(2, 0, 0x2058_4544, 1).is_none());
        assert!(em(2, 4, 0x1234_5678, 1).is_none());
        assert!(em(2, 4, 0xFFFF_FFFF, 1).is_none());
        assert!(em(2, 4, 0x2058_4544, 2).is_none());
    }

    #[test]
    fn buffers() {
        let data = [0u8, 0, 0, 0];
        let mut s = BufferSource::new(&data);
        assert_eq!(parse_buffer(&mut s).unwrap().len(), 0);
        let data = [3u8, 0, 0, 0, 1, 2, 3];
        let mut s = BufferSource::new(&data);
        assert_eq!(parse_buffer(&mut s).unwrap(), &[1, 2, 3]);
        assert!(s.is_empty());
        let data = [3u8, 0, 0, 0, 1, 2];
        let mut s = BufferSource::new(&data);
        assert!(parse_buffer(&mut s).is_none());
    }

    fn eq_tuple(e: Equivalence) -> (u32, u32, u32) {
        (e.src_offset, e.dst_offset, e.length)
    }

    #[test]
    fn equivalence_sources() {
        use crate::patch_streams::EquivalenceSource;
        let mut s = EquivalenceSource::new(&[], &[], &[]);
        assert!(s.get_next().is_none());
        assert!(s.done());

        let mut s = EquivalenceSource::new(&[6, 7], &[7, 1], &[2, 1]);
        assert_eq!(s.get_next().map(eq_tuple), Some((3, 7, 2)));
        assert!(!s.done());
        assert_eq!(s.get_next().map(eq_tuple), Some((1, 10, 1)));
        assert!(s.done());
        assert!(s.get_next().is_none());
    }

    #[test]
    fn raw_delta_sources() {
        use crate::patch_streams::RawDeltaSource;
        let mut s = RawDeltaSource::new(&[1, 3, 0], &[42, 24, 235]);
        let mut got = vec![];
        while let Some(d) = s.get_next() {
            got.push((d.copy_offset, d.diff));
        }
        assert_eq!(got, vec![(1, 42), (5, 24), (6, -21)]);
        assert!(s.done());

        // A zero diff is invalid and stops decoding with leftovers.
        let mut s = RawDeltaSource::new(&[1, 3], &[0, 4]);
        assert!(s.get_next().is_none());
        assert!(!s.done());
    }

    #[test]
    fn reference_and_target_sources() {
        use crate::patch_streams::{ReferenceDeltaSource, TargetSource};
        let mut s = ReferenceDeltaSource::new(&[84, 47]);
        assert_eq!(s.get_next(), Some(42));
        assert_eq!(s.get_next(), Some(-24));
        assert!(s.done());
        assert!(s.get_next().is_none());

        let mut s = TargetSource::new(&[3, 1]);
        assert_eq!(s.get_next(), Some(3));
        assert_eq!(s.get_next(), Some(5));
        assert!(s.done());
        assert!(s.get_next().is_none());
    }

    #[test]
    fn extra_data_source() {
        use crate::patch_streams::ExtraDataSource;
        let mut s = ExtraDataSource::new(&[1, 2, 3, 4, 5]);
        assert_eq!(s.get_next(3), Some(&[1u8, 2, 3][..]));
        assert!(!s.done());
        assert_eq!(s.get_next(2), Some(&[4u8, 5][..]));
        assert!(s.done());
        assert!(s.get_next(2).is_none());
    }

    fn raw_patch(magic: [u8; 4], major: u8, new_size: u8, extra: &[u8]) -> Vec<u8> {
        let mut v = vec![];
        v.extend_from_slice(&magic);
        v.extend_from_slice(&[major, 0x00, 0x00, 0x00]); // major/minor version
        v.extend_from_slice(&[
            0x10, 0x32, 0x54, 0x76, // old_size
            0x00, 0x11, 0x22, 0x33, // old_crc
            new_size, 0x00, 0x00, 0x00, // new_size
            0x44, 0x55, 0x66, 0x77, // new_crc
            1, 0, 0, 0, // number of element
            // PatchElementHeader
            0x01, 0, 0, 0, // old_offset
            0x02, 0, 0, 0, // old_length
            0x00, 0, 0, 0, // new_offset
            new_size, 0, 0, 0, // new_length
            b'P', b'x', b'8', b'6', // exe_type = EXE_TYPE_WIN32_X86
            0x01, 0x00, // element version
            // EquivalenceSource
            0, 0, 0, 0, // src_skip size
            0, 0, 0, 0, // dst_skip size
            0, 0, 0, 0, // copy_count size
            // ExtraDataSource
            extra.len() as u8, 0, 0, 0,
        ]);
        v.extend_from_slice(extra);
        v.extend_from_slice(&[
            // RawDeltaSource
            0, 0, 0, 0, // raw_delta_skip size
            0, 0, 0, 0, // raw_delta_diff size
            // ReferenceDeltaSource
            0, 0, 0, 0, // reference_delta size
            // PatchElementReader
            0, 0, 0, 0, // pool count
        ]);
        v
    }

    #[test]
    fn ensemble_raw_patch() {
        let data = raw_patch(*b"Zucc", 2, 1, &[0x04]);
        let r = parse_patch(&data).unwrap();
        assert_eq!(r.header.magic, 0x6363_755A);
        assert_eq!((r.header.major_version, r.header.minor_version), (2, 0));
        assert_eq!(r.header.old_size, 0x7654_3210);
        assert_eq!(r.header.old_crc, 0x3322_1100);
        assert_eq!(r.header.new_size, 1);
        assert_eq!(r.header.new_crc, 0x7766_5544);
        assert_eq!(r.elements.len(), 1);
        assert_eq!(r.elements[0].extra_data, &[0x04]);
    }

    #[test]
    fn ensemble_rejections() {
        assert!(parse_patch(&raw_patch(*b"Zucc", 2, 3, b"ABC")).is_some());
        assert!(parse_patch(&raw_patch(*b"BBBB", 2, 3, b"ABC")).is_none()); // magic
        assert!(parse_patch(&raw_patch(*b"Zucc", 1, 3, b"ABC")).is_none()); // version
        // Elements do not cover the new file.
        let mut d = raw_patch(*b"Zucc", 2, 3, b"ABC");
        d[16] = 4; // header new_size = 4 != element end
        assert!(parse_patch(&d).is_none());
        // Trailing garbage and truncation.
        let d = raw_patch(*b"Zucc", 2, 3, b"ABC");
        let mut longer = d.clone();
        longer.push(0);
        assert!(parse_patch(&longer).is_none());
        for cut in 0..d.len() {
            assert!(parse_patch(&d[..cut]).is_none());
        }
        assert!(parse_patch(&[]).is_none());
    }
}
