//! Differential tests: the verified patch parser (`parse_patch`) against the
//! unverified `zucchini::patch::reader::EnsemblePatchReader` on valid patches,
//! mutated patches and garbage. Accept/reject must agree; on accept every
//! header field, stream buffer and decoded stream must be equal.

use zucchini::patch::reader::EnsemblePatchReader;
use zucchini::types::PoolTag;
use zucchini::varint::{encode_var_int32, encode_var_uint32};
use zucchini_verified::patch::{PatchReader, parse_patch};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn bytes_below(&mut self, n: u64) -> Vec<u8> {
        let k = self.below(n) as usize;
        self.bytes(k)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// Compares everything observable between the two implementations.
fn compare(patch: &[u8]) -> bool {
    let v = parse_patch(patch);
    let u = EnsemblePatchReader::new(patch);
    assert_eq!(v.is_some(), u.is_ok(), "accept/reject mismatch on {patch:02x?}");
    let (Some(v), Ok(u)) = (v, u) else { return false };
    compare_accepted(&v, &u, patch);
    true
}

fn compare_accepted(v: &PatchReader<'_>, u: &EnsemblePatchReader<'_>, patch: &[u8]) {
    let uh = u.header();
    assert_eq!(v.header.magic, uh.magic);
    assert_eq!(v.header.major_version, uh.major_version);
    assert_eq!(v.header.minor_version, uh.minor_version);
    assert_eq!(v.header.old_size, uh.old_size);
    assert_eq!(v.header.old_crc, uh.old_crc);
    assert_eq!(v.header.new_size, uh.new_size);
    assert_eq!(v.header.new_crc, uh.new_crc);
    assert_eq!(v.elements.len(), u.elements().len(), "{patch:02x?}");
    for (ve, ue) in v.elements.iter().zip(u.elements()) {
        let em = ue.element_match();
        assert_eq!(ve.em.old_offset as usize, em.old_element.offset);
        assert_eq!(ve.em.old_length as usize, em.old_element.size);
        assert_eq!(ve.em.new_offset as usize, em.new_element.offset);
        assert_eq!(ve.em.new_length as usize, em.new_element.size);
        assert_eq!(ve.em.exe_type, em.old_element.exe_type.to_u32());
        assert_eq!(ve.em.exe_type, em.new_element.exe_type.to_u32());

        let ueq = ue.equivalence_source();
        assert_eq!(ve.src_skip, ueq.src_skip());
        assert_eq!(ve.dst_skip, ueq.dst_skip());
        assert_eq!(ve.copy_count, ueq.copy_count());
        assert_eq!(ve.extra_data, ue.extra_data_source().extra_data());
        let urd = ue.raw_delta_source();
        assert_eq!(ve.raw_delta_skip, urd.raw_delta_skip());
        assert_eq!(ve.raw_delta_diff, urd.raw_delta_diff());
        assert_eq!(ve.reference_delta, ue.reference_delta_source().reference_delta());

        // Pools: the unverified reader exposes them by tag (absent = empty).
        for (j, p) in ve.pools.iter().enumerate() {
            assert!(p.tag != 0xFF);
            assert!(ve.pools[..j].iter().all(|q| q.tag != p.tag));
            assert_eq!(p.buf, ue.extra_target_source(PoolTag(p.tag)).extra_targets());
        }
        for tag in 0..=255u8 {
            if !ve.pools.iter().any(|p| p.tag == tag) {
                assert!(ue.extra_target_source(PoolTag(tag)).extra_targets().is_empty());
            }
        }

        compare_streams(ve, ue);
    }
}

fn compare_streams(ve: &zucchini_verified::patch::ElementReader<'_>, ue: &zucchini::patch::reader::PatchElementReader<'_>) {
    // Equivalences.
    let mut a = ve.equivalence_source();
    let mut b = ue.equivalence_source();
    loop {
        let (x, y) = (a.get_next(), b.get_next());
        assert_eq!(
            x.map(|e| (e.src_offset, e.dst_offset, e.length)),
            y.map(|e| (e.src_offset, e.dst_offset, e.length))
        );
        if y.is_none() {
            break;
        }
    }
    assert_eq!(a.done(), b.done());
    // Extra data, in chunks of a few sizes.
    for chunk in [0u32, 1, 3, 7, 1000] {
        let mut a = ve.extra_data_source();
        let mut b = ue.extra_data_source();
        for _ in 0..40 {
            let (x, y) = (a.get_next(chunk), b.get_next(chunk));
            assert_eq!(x, y);
            assert_eq!(a.done(), b.done());
            if y.is_none() {
                break;
            }
        }
    }
    // Raw deltas.
    let mut a = ve.raw_delta_source();
    let mut b = ue.raw_delta_source();
    loop {
        let (x, y) = (a.get_next(), b.get_next());
        assert_eq!(x.map(|d| (d.copy_offset, d.diff)), y.map(|d| (d.copy_offset, d.diff)));
        if y.is_none() {
            break;
        }
    }
    assert_eq!(a.done(), b.done());
    // Reference deltas.
    let mut a = ve.reference_delta_source();
    let mut b = ue.reference_delta_source();
    loop {
        let (x, y) = (a.get_next(), b.get_next());
        assert_eq!(x, y);
        if y.is_none() {
            break;
        }
    }
    assert_eq!(a.done(), b.done());
    // Targets, per pool.
    for (i, p) in ve.pools.iter().enumerate() {
        let mut a = ve.target_source(i);
        let mut b = ue.extra_target_source(PoolTag(p.tag));
        loop {
            let (x, y) = (a.get_next(), b.get_next());
            assert_eq!(x, y);
            if y.is_none() {
                break;
            }
        }
        assert_eq!(a.done(), b.done());
    }
}

// ---------------------------------------------------------------------------
// Patch generators
// ---------------------------------------------------------------------------

/// Offsets of interesting fields inside a synthetic patch, for targeted mutations.
#[derive(Default)]
struct Layout {
    /// Offsets of `u32` length prefixes.
    len_fields: Vec<usize>,
    /// Ranges `(start, len)` of stream contents (varints etc.).
    contents: Vec<(usize, usize)>,
    /// Offsets of the 22-byte element headers and of the 24+4 byte patch header.
    headers: Vec<usize>,
}

fn put_buf(out: &mut Vec<u8>, lay: &mut Layout, content: &[u8]) {
    lay.len_fields.push(out.len());
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    lay.contents.push((out.len(), content.len()));
    out.extend_from_slice(content);
}

const EXE_TYPES: [&[u8; 4]; 9] =
    [b"NoOp", b"Px86", b"Px64", b"Ex86", b"Ex64", b"EA32", b"EA64", b"DEX ", b"ZTF "];

/// A valid patch with random elements and streams (not tied to real files).
fn synth_patch(rng: &mut Rng) -> (Vec<u8>, Layout) {
    let old_size = 60 + rng.below(300) as u32;
    let n_elems = 1 + rng.below(3) as usize;
    let mut elems: Vec<Vec<u8>> = Vec::new();
    let mut lay = Layout::default();
    let mut new_total = 0u32;
    let mut body = Vec::new();
    for _ in 0..n_elems {
        let new_off = new_total;
        let new_len = 10 + rng.below(80) as u32;
        let old_off = rng.below(20) as u32;
        let old_len = 20 + rng.below((old_size - old_off - 20) as u64) as u32;
        let ty = EXE_TYPES[rng.below(9) as usize];
        lay.headers.push(body.len());
        body.extend_from_slice(&old_off.to_le_bytes());
        body.extend_from_slice(&old_len.to_le_bytes());
        body.extend_from_slice(&new_off.to_le_bytes());
        body.extend_from_slice(&new_len.to_le_bytes());
        body.extend_from_slice(ty);
        body.extend_from_slice(&1u16.to_le_bytes());
        // Equivalences: sorted by dst, non-overlapping, in bounds.
        let (mut ss, mut ds, mut cc) = (Vec::new(), Vec::new(), Vec::new());
        let (mut prev_src_end, mut prev_dst_end) = (0u32, 0u32);
        let mut dst = 0u32;
        let mut total = 0u32;
        while dst < new_len && rng.below(4) != 0 {
            dst += rng.below(5) as u32;
            if dst >= new_len {
                break;
            }
            let len = (1 + rng.below(((new_len - dst).min(10)) as u64) as u32).min(old_len);
            let src = rng.below((old_len - len + 1) as u64) as u32;
            encode_var_uint32(len, &mut cc);
            encode_var_int32(src.wrapping_sub(prev_src_end) as i32, &mut ss);
            encode_var_uint32(dst - prev_dst_end, &mut ds);
            prev_src_end = src + len;
            prev_dst_end = dst + len;
            dst += len;
            total += len;
        }
        put_buf(&mut body, &mut lay, &ss);
        put_buf(&mut body, &mut lay, &ds);
        put_buf(&mut body, &mut lay, &cc);
        let extra = rng.bytes((new_len - total) as usize);
        put_buf(&mut body, &mut lay, &extra);
        // Raw deltas.
        let (mut rs, mut rd) = (Vec::new(), Vec::new());
        let mut comp = 0u32;
        for _ in 0..rng.below(8) {
            let off = comp + rng.below(50) as u32;
            encode_var_uint32(off - comp, &mut rs);
            let mut d = rng.next() as u8;
            if d == 0 {
                d = 1;
            }
            rd.push(d);
            comp = off + 1;
        }
        put_buf(&mut body, &mut lay, &rs);
        put_buf(&mut body, &mut lay, &rd);
        // Reference deltas.
        let mut rf = Vec::new();
        for _ in 0..rng.below(8) {
            encode_var_int32(rng.next() as i32, &mut rf);
        }
        put_buf(&mut body, &mut lay, &rf);
        // Pools.
        let tags: Vec<u8> = (0..5u8).filter(|_| rng.below(2) == 0).collect();
        lay.len_fields.push(body.len());
        body.extend_from_slice(&(tags.len() as u32).to_le_bytes());
        for tag in tags {
            body.push(tag);
            let mut t = Vec::new();
            for _ in 0..rng.below(6) {
                encode_var_uint32(rng.below(1000) as u32, &mut t);
            }
            put_buf(&mut body, &mut lay, &t);
        }
        new_total += new_len;
        elems.push(Vec::new());
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"Zucc");
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&(rng.below(3) as u16).to_le_bytes()); // minor is not checked
    out.extend_from_slice(&old_size.to_le_bytes());
    out.extend_from_slice(&(rng.next() as u32).to_le_bytes());
    out.extend_from_slice(&new_total.to_le_bytes());
    out.extend_from_slice(&(rng.next() as u32).to_le_bytes());
    out.extend_from_slice(&(n_elems as u32).to_le_bytes());
    let base = out.len();
    out.extend_from_slice(&body);
    for x in lay.len_fields.iter_mut() {
        *x += base;
    }
    for x in lay.contents.iter_mut() {
        x.0 += base;
    }
    for x in lay.headers.iter_mut() {
        *x += base;
    }
    lay.headers.push(0); // the patch header
    (out, lay)
}

fn random_files(rng: &mut Rng) -> (Vec<u8>, Vec<u8>) {
    let n = rng.below(400) as usize;
    let old = rng.bytes(n);
    let mut new = old.clone();
    for _ in 0..rng.below(6) {
        if new.is_empty() {
            break;
        }
        let i = rng.below(new.len() as u64) as usize;
        match rng.below(3) {
            0 => new[i] = rng.next() as u8,
            1 => {
                let k = (rng.below(20) as usize).min(new.len() - i);
                new.drain(i..i + k);
            }
            _ => {
                let ins = rng.bytes_below(20);
                new.splice(i..i, ins);
            }
        }
    }
    if rng.below(8) == 0 {
        new = rng.bytes_below(300);
    }
    (old, new)
}

fn mutate(rng: &mut Rng, base: &[u8], lay: Option<&Layout>) -> Vec<u8> {
    let mut p = base.to_vec();
    for _ in 0..1 + rng.below(3) {
        if p.is_empty() {
            break;
        }
        let kind = rng.below(if lay.is_some() { 10 } else { 6 });
        match kind {
            0 => {
                let i = rng.below(p.len() as u64) as usize;
                p[i] ^= 1 << rng.below(8);
            }
            1 => {
                let i = rng.below(p.len() as u64) as usize;
                p[i] = rng.next() as u8;
            }
            2 => p.truncate(rng.below(p.len() as u64) as usize),
            3 => p.push(rng.next() as u8),
            4 => {
                // Perturb a u32 at a random position.
                if p.len() >= 4 {
                    let i = rng.below(p.len() as u64 - 3) as usize;
                    let v = u32::from_le_bytes(p[i..i + 4].try_into().unwrap());
                    let nv = match rng.below(5) {
                        0 => v.wrapping_add(1),
                        1 => v.wrapping_sub(1),
                        2 => 0,
                        3 => u32::MAX,
                        _ => rng.next() as u32,
                    };
                    p[i..i + 4].copy_from_slice(&nv.to_le_bytes());
                }
            }
            5 => {
                let i = rng.below(p.len() as u64) as usize;
                p.remove(i);
            }
            6 | 7 => {
                // Stream-length edit on a real length field.
                let lay = lay.unwrap();
                let i = lay.len_fields[rng.below(lay.len_fields.len() as u64) as usize];
                if i + 4 > p.len() {
                    continue;
                }
                let v = u32::from_le_bytes(p[i..i + 4].try_into().unwrap());
                let nv = match rng.below(5) {
                    0 => v.wrapping_add(1),
                    1 => v.wrapping_sub(1),
                    2 => 0,
                    3 => u32::MAX,
                    _ => rng.below(v as u64 + 3) as u32,
                };
                p[i..i + 4].copy_from_slice(&nv.to_le_bytes());
            }
            8 => {
                // Varint perturbation inside a stream.
                let lay = lay.unwrap();
                let (s, l) = lay.contents[rng.below(lay.contents.len() as u64) as usize];
                if l > 0 && s + l <= p.len() {
                    let i = s + rng.below(l as u64) as usize;
                    p[i] = [0x00, 0x7F, 0x80, 0xFF, 0x01, 0x02, 0x81][rng.below(7) as usize];
                }
            }
            _ => {
                // Header field edit (patch header or element header).
                let lay = lay.unwrap();
                let h = lay.headers[rng.below(lay.headers.len() as u64) as usize];
                let i = h + rng.below(22) as usize;
                if i < p.len() {
                    p[i] = rng.next() as u8;
                }
            }
        }
    }
    p
}

#[test]
fn known_valid_synthetic_patches_agree() {
    let mut rng = Rng(0x5EED_0001_0000_0001);
    for _ in 0..500 {
        let (p, _) = synth_patch(&mut rng);
        assert!(compare(&p), "synthetic patch must be accepted: {p:02x?}");
    }
}

#[test]
fn generated_raw_patches_agree() {
    let mut rng = Rng(0x5EED_0002_0000_0002);
    for _ in 0..150 {
        let (old, new) = random_files(&mut rng);
        let patch = zucchini::generate_raw_patch(&old, &new).unwrap();
        let accepted = compare(&patch);
        if !old.is_empty() && !new.is_empty() {
            assert!(accepted);
        }
        for _ in 0..20 {
            let m = mutate(&mut rng, &patch, None);
            compare(&m);
        }
    }
}

#[test]
fn mutated_synthetic_patches_agree() {
    let mut rng = Rng(0x5EED_0003_0000_0003);
    let mut accepted = 0usize;
    let mut total = 0usize;
    for _ in 0..400 {
        let (p, lay) = synth_patch(&mut rng);
        for _ in 0..30 {
            let m = mutate(&mut rng, &p, Some(&lay));
            total += 1;
            accepted += compare(&m) as usize;
        }
    }
    // Both accepted and rejected mutants must be well represented.
    assert!(accepted > total / 50, "accepted {accepted} of {total}");
    assert!(accepted < total, "accepted {accepted} of {total}");
}

#[test]
fn garbage_agrees() {
    let mut rng = Rng(0x5EED_0004_0000_0004);
    for _ in 0..20_000 {
        let n = rng.below(200) as usize;
        let g = rng.bytes(n);
        compare(&g);
    }
    // Valid magic/version with random continuation reaches the element parser.
    for _ in 0..20_000 {
        let mut p = b"Zucc\x02\x00\x00\x00".to_vec();
        p.extend(rng.bytes_below(120));
        if p.len() >= 28 && rng.below(2) == 0 {
            // Plausible element count and sizes.
            p[24..28].copy_from_slice(&((rng.below(3)) as u32).to_le_bytes());
        }
        compare(&p);
    }
}
