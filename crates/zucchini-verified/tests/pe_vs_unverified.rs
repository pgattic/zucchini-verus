//! Differential tests of the verified PE modules (`zucchini_verified::pe`,
//! Phase 6a) against the unverified port in `zucchini::disasm`: PE testdata,
//! mutated/truncated PE headers, random translator units and random reloc /
//! abs32 data. Results (including failure) must be identical and nothing may
//! panic.

#![allow(clippy::too_many_arguments, clippy::ptr_arg, clippy::collapsible_if, clippy::manual_range_patterns, clippy::clone_on_copy)]

use zucchini::disasm::abs32_utils as ra;
use zucchini::disasm::address_translator as rt;
use zucchini::disasm::reloc_win32 as rr;
use zucchini::disasm::win32::UnverifiedWin32 as DisassemblerWin32;
use zucchini::types::{BufferRegion, ExecutableType};
use zucchini_verified::disasm_model::Reference;
use zucchini_verified::pe::abs32_utils as va;
use zucchini_verified::pe::address_translator as vt;
use zucchini_verified::pe::reloc_win32 as vr;
use zucchini_verified::pe::type_win_pe as vp;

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
    /// A u32 from one of several distributions (small, near bounds, uniform).
    fn val(&mut self, small: u32) -> u32 {
        match self.below(12) {
            0 => u32::MAX - self.below(24) as u32,
            1 => (u32::MAX / 2).wrapping_add(self.below(24) as u32).wrapping_sub(12),
            2 => self.next() as u32,
            _ => self.below(small as u64 + 1) as u32,
        }
    }
}

const FILES: [&str; 4] = ["setup1.exe", "setup2.exe", "chrome64_1.exe", "chrome64_2.exe"];

fn load(name: &str) -> Vec<u8> {
    let p = format!("{}/testdata/{}", std::env::var("ZUCCHINI_REFERENCE_DIR").expect("ZUCCHINI_REFERENCE_DIR is unset: run through `nix develop`"), name);
    std::fs::read(p).unwrap()
}

fn is_x64(image: &[u8]) -> bool {
    vp::parse_pe_headers(image, true).is_some()
}

// ---------------------------------------------------------------------------
// Translator
// ---------------------------------------------------------------------------

fn to_r(u: &vt::Unit) -> rt::Unit {
    rt::Unit { offset_begin: u.offset_begin, offset_size: u.offset_size, rva_begin: u.rva_begin, rva_size: u.rva_size }
}

fn same_unit(a: &vt::Unit, b: &rt::Unit) -> bool {
    to_r(a) == *b
}

fn status_eq(v: &vt::TranslatorStatus, r: rt::TranslatorStatus) -> bool {
    use rt::TranslatorStatus as R;
    use vt::TranslatorStatus as V;
    matches!(
        (v, r),
        (V::Success, R::Success)
            | (V::ErrorOverflow, R::ErrorOverflow)
            | (V::ErrorBadOverlap, R::ErrorBadOverlap)
            | (V::ErrorBadOverlapDanglingRva, R::ErrorBadOverlapDanglingRva)
            | (V::ErrorFakeOffsetBeginTooLarge, R::ErrorFakeOffsetBeginTooLarge)
    )
}

fn same_translator(v: &vt::AddressTranslator, r: &rt::AddressTranslator) {
    assert_eq!(v.fake_offset_begin(), r.fake_offset_begin());
    assert_eq!(v.units_sorted_by_offset.len(), r.units_sorted_by_offset().len());
    assert_eq!(v.units_sorted_by_rva.len(), r.units_sorted_by_rva().len());
    for (a, b) in v.units_sorted_by_offset.iter().zip(r.units_sorted_by_offset()) {
        assert!(same_unit(a, b));
    }
    for (a, b) in v.units_sorted_by_rva.iter().zip(r.units_sorted_by_rva()) {
        assert!(same_unit(a, b));
    }
}

fn check_query(v: &vt::AddressTranslator, r: &rt::AddressTranslator, x: u32) {
    assert_eq!(v.offset_to_rva(x), r.offset_to_rva(x), "offset_to_rva({x:#x})");
    assert_eq!(v.rva_to_offset(x), r.rva_to_offset(x), "rva_to_offset({x:#x})");
    assert_eq!(v.is_rva_valid(x), r.is_rva_valid(x), "is_rva_valid({x:#x})");
}

fn init_both(units: &[rt::Unit]) -> (vt::TranslatorStatus, vt::AddressTranslator, rt::TranslatorStatus, rt::AddressTranslator) {
    let mut vtr = vt::AddressTranslator::new();
    let mut rtr = rt::AddressTranslator::new();
    let vu: Vec<vt::Unit> = units
        .iter()
        .map(|u| vt::Unit { offset_begin: u.offset_begin, offset_size: u.offset_size, rva_begin: u.rva_begin, rva_size: u.rva_size })
        .collect();
    let vs = vtr.initialize(vu);
    let rs = rtr.initialize(units.to_vec());
    (vs, vtr, rs, rtr)
}

/// Query points around every unit boundary and the fake-offset region.
fn boundary_queries(r: &rt::AddressTranslator) -> Vec<u32> {
    let mut q = vec![0, 1, u32::MAX, u32::MAX - 1, u32::MAX - 2, u32::MAX / 2, u32::MAX / 2 - 1, u32::MAX / 2 + 1];
    let f = r.fake_offset_begin();
    for u in r.units_sorted_by_offset() {
        for base in [u.offset_begin, u.offset_end(), u.rva_begin, u.rva_end(), f.wrapping_add(u.rva_begin), f.wrapping_add(u.rva_end())] {
            for d in [-2i64, -1, 0, 1, 2] {
                q.push((base as i64 + d) as u32);
            }
        }
    }
    q
}

#[test]
fn translator_random_units() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    let mut successes = 0;
    for it in 0..60_000 {
        let n = rng.below(7) as usize;
        let small = [6u32, 20, 60, 400][rng.below(4) as usize];
        let mut units = Vec::new();
        for _ in 0..n {
            let (ob, rb) = (rng.val(small), rng.val(small));
            let rs = rng.val(small / 2 + 2);
            let os = if rng.below(3) == 0 { rs } else { rng.val(small / 2 + 2) };
            units.push(rt::Unit { offset_begin: ob, offset_size: os, rva_begin: rb, rva_size: rs });
        }
        // Frequently derive units that overlap consistently.
        if n >= 2 && rng.below(2) == 0 {
            let u0 = units[0];
            let d = rng.below(small as u64 / 2 + 1) as u32;
            units[1] = rt::Unit {
                offset_begin: u0.offset_begin.wrapping_add(d),
                offset_size: rng.val(small / 2 + 2),
                rva_begin: u0.rva_begin.wrapping_add(d),
                rva_size: rng.val(small / 2 + 2),
            };
        }
        let (vs, vtr, rs, rtr) = init_both(&units);
        assert!(status_eq(&vs, rs), "iter {it}: {units:?}");
        if rs == rt::TranslatorStatus::Success {
            successes += 1;
            same_translator(&vtr, &rtr);
            for x in boundary_queries(&rtr) {
                check_query(&vtr, &rtr, x);
            }
            for _ in 0..40 {
                check_query(&vtr, &rtr, rng.val(small * 2));
            }
        } else {
            // A failed initialize leaves the translator untouched.
            assert!(vtr.units_sorted_by_offset.is_empty());
            assert_eq!(vtr.fake_offset_begin(), 0);
        }
    }
    assert!(successes > 5_000, "only {successes} successful initializations");
}

// ---------------------------------------------------------------------------
// PE pipeline (what 6b's DisassemblerWin32::parse will do), verified side
// ---------------------------------------------------------------------------

struct VerPe {
    image: Vec<u8>,
    x64: bool,
    image_base: u64,
    reloc_dir: (u32, u32),
    sections: Vec<vp::ImageSectionHeader>,
    translator: vt::AddressTranslator,
}

fn ver_parse(image: &[u8], x64: bool) -> Option<VerPe> {
    let h = vp::parse_pe_headers(image, x64)?;
    let sections = vp::read_sections(image, h.sections_begin, h.number_of_sections)?;
    let mut offset_bound = h.sections_begin as u64;
    let mut units = Vec::new();
    let mut has_text = false;
    for s in &sections {
        let raw = vr::Region { offset: s.file_offset_of_raw_data as usize, size: s.size_of_raw_data as usize };
        if !raw.fits_in(image.len()) {
            return None;
        }
        if !vt::range_is_bounded(s.virtual_address, s.virtual_size, h.rva_bound) {
            return None;
        }
        units.push(vt::Unit {
            offset_begin: s.file_offset_of_raw_data,
            offset_size: s.size_of_raw_data,
            rva_begin: s.virtual_address,
            rva_size: s.virtual_size,
        });
        offset_bound = offset_bound.max(s.file_offset_of_raw_data.wrapping_add(s.size_of_raw_data) as u64);
        if s.is_code_section() {
            has_text = true;
        }
    }
    if offset_bound > image.len() as u64 || !has_text {
        return None;
    }
    let mut translator = vt::AddressTranslator::new();
    if translator.initialize(units) != vt::TranslatorStatus::Success {
        return None;
    }
    Some(VerPe {
        image: image[..offset_bound as usize].to_vec(),
        x64,
        image_base: h.image_base,
        reloc_dir: (h.reloc_dir_rva, h.reloc_dir_size),
        sections,
        translator,
    })
}

fn exe_type(x64: bool) -> ExecutableType {
    if x64 { ExecutableType::Win32X64 } else { ExecutableType::Win32X86 }
}

// ---------------------------------------------------------------------------
// Reloc / abs32 comparison on one image
// ---------------------------------------------------------------------------

fn drain_vrva(r: &mut vr::RelocRvaReaderWin32) -> Vec<(u8, u32, u32)> {
    let mut v = Vec::new();
    while let Some(u) = r.get_next() {
        v.push((u.type_, u.location, u.target_rva));
    }
    v
}

fn drain_rrva(r: &mut rr::RelocRvaReaderWin32) -> Vec<(u8, u32, u32)> {
    let mut v = Vec::new();
    while let Some(u) = r.get_next() {
        v.push((u.type_, u.location, u.target_rva));
    }
    v
}

fn bitness_pair(x64: bool) -> (va::Bitness, ra::Bitness) {
    if x64 { (va::Bitness::Bit64, ra::Bitness::Bit64) } else { (va::Bitness::Bit32, ra::Bitness::Bit32) }
}

/// Compares reloc block discovery and reloc readers over many ranges.
/// Returns the verified reloc block offsets (if the region is well formed).
fn compare_relocs(
    rng: &mut Rng,
    image: &[u8],
    region: (usize, usize),
    vtr: &vt::AddressTranslator,
    rtr: &rt::AddressTranslator,
    reloc_type: u16,
    ranges: usize,
) -> Option<Vec<u32>> {
    let mut vblocks = Vec::new();
    let mut rblocks = Vec::new();
    let vok = vr::find_reloc_blocks(image, vr::Region { offset: region.0, size: region.1 }, &mut vblocks);
    let rok = rr::find_reloc_blocks(image, BufferRegion { offset: region.0, size: region.1 }, &mut rblocks);
    assert_eq!(vok, rok, "find_reloc_blocks {region:?}");
    if !vok {
        return None;
    }
    assert_eq!(vblocks, rblocks);
    let size = image.len() as u32;
    let mut rngs: Vec<(u32, u32)> = vec![(0, size), (0, 0), (size, size), (size, 0)];
    let (rlo, rhi) = (region.0 as u32, region.0.saturating_add(region.1) as u32);
    for d in [0u32, 1, 2, 3, 8, 9, 10, 11] {
        rngs.push((rlo, rhi.wrapping_add(d)));
        rngs.push((rlo.wrapping_add(d), rhi));
        rngs.push((rlo.wrapping_sub(d), rhi));
    }
    for _ in 0..ranges {
        let (a, b) = if rng.below(2) == 0 {
            (rlo.wrapping_add(rng.below(40) as u32).wrapping_sub(5), rhi.wrapping_add(rng.below(24) as u32).wrapping_sub(3))
        } else {
            (rng.val(size), rng.val(size))
        };
        rngs.push((a, b));
        rngs.push((b, a));
    }
    for (lo, hi) in rngs {
        let vrr = vr::RelocRvaReaderWin32::new(image, vr::Region { offset: region.0, size: region.1 }, &vblocks, lo, hi);
        let rrr = rr::RelocRvaReaderWin32::new(image, BufferRegion { offset: region.0, size: region.1 }, &rblocks, lo, hi);
        match (vrr, rrr) {
            (Ok(mut a), Ok(mut b)) => {
                let (mut a2, mut b2) = (a, b.clone());
                assert_eq!(drain_vrva(&mut a), drain_rrva(&mut b), "rva reader [{lo:#x},{hi:#x})");
                // Reference reader on a copy.
                let mut vrd = vr::RelocReaderWin32::new(a2, reloc_type, size, vtr);
                let mut rrd = rr::RelocReaderWin32::new(b2.clone(), reloc_type, size, rtr);
                loop {
                    let x = vrd.get_next();
                    let y = rrd.get_next();
                    assert_eq!(x, y, "reloc reader [{lo:#x},{hi:#x})");
                    if x.is_none() {
                        break;
                    }
                    let x = x.unwrap();
                    assert!(x.location >= lo && x.location as u64 + 2 <= hi as u64);
                }
                // Reader with a tighter offset_bound.
                let bound = rng.val(size);
                a2 = a2.clone();
                b2 = b2.clone();
                let mut vrd = vr::RelocReaderWin32::new(a2, reloc_type, bound, vtr);
                let mut rrd = rr::RelocReaderWin32::new(b2, reloc_type, bound, rtr);
                loop {
                    let x = vrd.get_next();
                    assert_eq!(x, rrd.get_next());
                    if x.is_none() {
                        break;
                    }
                }
            }
            (Err(_), Err(_)) => {}
            (a, b) => panic!("reloc rva reader new [{lo:#x},{hi:#x}): verified ok={} port ok={}", a.is_ok(), b.is_ok()),
        }
    }
    Some(vblocks)
}

fn drain_vabs_units(e: &mut va::Abs32RvaExtractorWin32) -> Vec<(u32, u32)> {
    let mut v = Vec::new();
    while let Some(u) = e.get_next() {
        v.push((u.location, u.target_rva));
    }
    v
}

fn drain_rabs_units(e: &mut ra::Abs32RvaExtractorWin32) -> Vec<(u32, u32)> {
    let mut v = Vec::new();
    while let Some(u) = e.get_next() {
        v.push((u.location, u.target_rva));
    }
    v
}

/// Abs32 pipeline on `image` with the given sorted `locations` and random
/// ranges / writes.
fn compare_abs32(
    rng: &mut Rng,
    image: &[u8],
    x64: bool,
    image_base: u64,
    vtr: &vt::AddressTranslator,
    rtr: &rt::AddressTranslator,
    locations: &[u32],
    ranges: usize,
) {
    let (vb, rb) = bitness_pair(x64);
    let width = if x64 { 8u32 } else { 4 };
    let vaddr = va::AbsoluteAddress::new(vb, image_base);
    let raddr = ra::AbsoluteAddress::new(rb, image_base);
    assert_eq!(vaddr.is_ok(), raddr.is_ok());
    let (vaddr, raddr) = match (vaddr, raddr) {
        (Ok(a), Ok(b)) => (a, b),
        _ => return,
    };
    let size = image.len() as u32;
    let mut rrs: Vec<(u32, u32)> = vec![(0, size), (0, 0), (size, size), (size, 0)];
    for _ in 0..ranges {
        let (a, b) = (rng.val(size), rng.val(size));
        rrs.push((a.min(b), a.max(b)));
        rrs.push((a, b));
        // Boundaries at/inside reference bodies.
        if !locations.is_empty() {
            let l = locations[rng.below(locations.len() as u64) as usize];
            let d = rng.below(width as u64 + 2) as u32;
            rrs.push((l.wrapping_add(d), l.wrapping_add(rng.below(64) as u32)));
            rrs.push((l.wrapping_sub(rng.below(8) as u32), l.wrapping_add(d)));
        }
    }
    for (lo, hi) in rrs {
        let ve = va::Abs32RvaExtractorWin32::new(image, vaddr, locations, lo, hi);
        let re = ra::Abs32RvaExtractorWin32::new(image, raddr, locations, lo, hi);
        match (ve, re) {
            (Ok(mut a), Ok(mut b)) => {
                let (a2, b2) = (a, b.clone());
                assert_eq!(drain_vabs_units(&mut a), drain_rabs_units(&mut b), "extractor [{lo:#x},{hi:#x})");
                let mut vrd = va::Abs32ReaderWin32::new(a2, vtr);
                let mut rrd = ra::Abs32ReaderWin32::new(b2, rtr);
                loop {
                    let x = vrd.get_next();
                    assert_eq!(x, rrd.get_next(), "abs32 reader [{lo:#x},{hi:#x})");
                    if x.is_none() {
                        break;
                    }
                    let x = x.unwrap();
                    assert!(x.location >= lo && (x.location as u64) < hi as u64);
                }
            }
            (Err(_), Err(_)) => {}
            (a, b) => panic!("abs32 extractor new [{lo:#x},{hi:#x}): verified ok={} port ok={}", a.is_ok(), b.is_ok()),
        }
    }

    // Writers: random references (in/out of range targets and locations).
    let mut vimg = image.to_vec();
    let mut rimg = image.to_vec();
    let mut vw = va::Abs32WriterWin32::new(vaddr, vtr.clone_translator());
    let mut rw = ra::Abs32WriterWin32::new(raddr, rtr.clone());
    for _ in 0..(if image.len() > 100_000 { 30 } else { 200 }) {
        let loc = match rng.below(4) {
            0 if !locations.is_empty() => locations[rng.below(locations.len() as u64) as usize],
            1 => rng.val(size),
            _ => rng.below(size as u64 + 10) as u32,
        };
        let target = if rng.below(2) == 0 { rng.below(size as u64 + 20) as u32 } else { rng.val(size) };
        let r = Reference { location: loc, target };
        let before = vimg.clone();
        vw.put_next(&mut vimg, r);
        rw.put_next(&mut rimg, r);
        assert_eq!(vimg, rimg, "abs32 writer {r:?}");
        frame_ok(&before, &vimg, loc as usize, width as usize);
    }
}

fn compare_reloc_writer(
    rng: &mut Rng,
    image: &[u8],
    blocks: &[u32],
    reloc_type: u16,
    vtr: &vt::AddressTranslator,
    rtr: &rt::AddressTranslator,
) {
    let mut vimg = image.to_vec();
    let mut rimg = image.to_vec();
    let mut vw = vr::RelocWriterWin32::new(reloc_type, blocks.to_vec(), vtr.clone_translator());
    let mut rw = rr::RelocWriterWin32::new(reloc_type, blocks.to_vec(), rtr.clone());
    let size = image.len() as u32;
    for _ in 0..(if image.len() > 100_000 { 30 } else { 200 }) {
        let loc = match rng.below(4) {
            0 if !blocks.is_empty() => blocks[rng.below(blocks.len() as u64) as usize].wrapping_add(rng.below(40) as u32),
            1 => rng.val(size),
            _ => rng.below(size as u64 + 10) as u32,
        };
        let target = if rng.below(2) == 0 { rng.below(size as u64 + 20) as u32 } else { rng.val(size) };
        let r = Reference { location: loc, target };
        let before = vimg.clone();
        let a = vw.put_next(&mut vimg, r);
        let b = rw.put_next(&mut rimg, r);
        assert_eq!(a.is_ok(), b.is_ok(), "reloc writer {r:?}");
        assert_eq!(vimg, rimg, "reloc writer {r:?}");
        frame_ok(&before, &vimg, loc as usize, 2);
    }
}

/// Everything compared for one image / bitness. Returns whether the image
/// parsed as a PE (in both implementations).
fn compare_pe(rng: &mut Rng, image: &[u8], x64: bool, ranges: usize) -> bool {
    let ver = ver_parse(image, x64);
    let port = DisassemblerWin32::parse(image, exe_type(x64));
    assert_eq!(ver.is_some(), port.is_some(), "parse x64={x64}");
    let (ver, mut port) = match (ver, port) {
        (Some(a), Some(b)) => (a, b),
        _ => return false,
    };
    assert_eq!(ver.image.len(), port.size());
    same_translator(&ver.translator, port.translator());
    let rtr = port.translator().clone();
    let vtr = &ver.translator;
    let img = &ver.image;
    let size = img.len() as u32;

    // Translator queries: every RVA of every section (+ margin) and every
    // offset when `ranges >= 100` (testdata); strided samples otherwise.
    let step = if ranges >= 100 { 1 } else { 1 + rng.below(997) as usize };
    for s in &ver.sections {
        let lo = s.virtual_address.saturating_sub(3);
        let hi = s.virtual_address.saturating_add(s.virtual_size).saturating_add(3).min(lo + 0x20_0000);
        for x in (lo..hi).step_by(step) {
            assert_eq!(vtr.rva_to_offset(x), rtr.rva_to_offset(x));
            assert_eq!(vtr.is_rva_valid(x), rtr.is_rva_valid(x));
        }
    }
    for x in (0..size.saturating_add(8)).step_by(step) {
        assert_eq!(vtr.offset_to_rva(x), rtr.offset_to_rva(x));
    }
    for x in boundary_queries(&rtr) {
        check_query(vtr, &rtr, x);
    }
    for _ in 0..2000 {
        check_query(vtr, &rtr, rng.val(size.max(16)));
    }

    // Relocs.
    let reloc_type = if ver.x64 { 10 } else { 3 };
    let relocs_offset = vtr.rva_to_offset(ver.reloc_dir.0);
    assert_eq!(relocs_offset, rtr.rva_to_offset(ver.reloc_dir.0));
    let region = (relocs_offset as usize, ver.reloc_dir.1 as usize);
    let mut abs_locs: Vec<u32> = Vec::new();
    let mut blocks = None;
    if relocs_offset != vt::INVALID_OFFSET && (vr::Region { offset: region.0, size: region.1 }).fits_in(img.len()) {
        blocks = compare_relocs(rng, img, region, vtr, &rtr, reloc_type, ranges);
    }
    if let Some(b) = &blocks {
        // Preliminary abs32 locations = all reloc targets.
        let vrr = vr::RelocRvaReaderWin32::new(img, vr::Region { offset: region.0, size: region.1 }, b, 0, size).unwrap();
        let mut rd = vr::RelocReaderWin32::new(vrr, reloc_type, size, vtr);
        while let Some(r) = rd.get_next() {
            abs_locs.push(r.target);
        }
        compare_reloc_writer(rng, img, b, reloc_type, vtr, &rtr);
    }
    abs_locs.sort_unstable();

    // abs32 location pipeline (Parse-time).
    let width = if ver.x64 { 8 } else { 4 };
    let (vb, rb) = bitness_pair(ver.x64);
    let vaddr = va::AbsoluteAddress::new(vb, ver.image_base);
    let raddr = ra::AbsoluteAddress::new(rb, ver.image_base);
    assert_eq!(vaddr.is_ok(), raddr.is_ok());
    let mut vl = abs_locs.clone();
    let mut rl = abs_locs.clone();
    if let (Ok(a), Ok(b)) = (vaddr, raddr) {
        let x = va::remove_untranslatable_abs32(img, a, vtr, &mut vl);
        let y = ra::remove_untranslatable_abs32(img, b, &rtr, &mut rl);
        assert_eq!(x.ok(), y.ok());
        assert_eq!(vl, rl);
    }
    assert_eq!(va::remove_overlapping_abs32_locations(width, &mut vl), ra::remove_overlapping_abs32_locations(width, &mut rl));
    assert_eq!(vl, rl);
    assert_eq!(&vl[..], port.abs32_locations());

    compare_abs32(rng, img, ver.x64, ver.image_base, vtr, &rtr, &vl, ranges);
    // Also on the unfiltered (overlapping, untranslatable) location list.
    compare_abs32(rng, img, ver.x64, ver.image_base, vtr, &rtr, &abs_locs, ranges / 2);
    true
}

#[test]
fn testdata_pe() {
    let mut rng = Rng(0xC0FFEE);
    for f in FILES {
        let image = load(f);
        let x64 = is_x64(&image);
        assert!(compare_pe(&mut rng, &image, x64, 300), "{f} must parse");
        // The wrong bitness must be rejected identically.
        assert!(!compare_pe(&mut rng, &image, !x64, 10), "{f} wrong bitness");
    }
}

// ---------------------------------------------------------------------------
// Mutated / truncated PE headers
// ---------------------------------------------------------------------------

fn mutate(rng: &mut Rng, image: &[u8], hdr_end: usize, reloc: Option<(usize, usize)>) -> Vec<u8> {
    let mut v = image.to_vec();
    let n = 1 + rng.below(6) as usize;
    for _ in 0..n {
        let pos = match rng.below(5) {
            0 | 1 | 2 => rng.below(hdr_end.min(v.len()) as u64) as usize,
            3 => match reloc {
                Some((o, s)) if s > 0 && o + s <= v.len() => o + rng.below(s as u64) as usize,
                _ => rng.below(v.len() as u64) as usize,
            },
            _ => rng.below(v.len() as u64) as usize,
        };
        match rng.below(4) {
            0 => v[pos] ^= 1 << rng.below(8),
            1 => v[pos] = rng.next() as u8,
            2 => v[pos] = 0xFF,
            _ => v[pos] = 0,
        }
    }
    if rng.below(4) == 0 {
        let cut = rng.below(v.len() as u64 + 1) as usize;
        v.truncate(cut.max(1));
    }
    v
}

#[test]
fn mutated_pe_headers() {
    let mut rng = Rng(0xDEAD_BEEF_1234_5678);
    let mut parsed = 0usize;
    let mut total = 0usize;
    for f in FILES {
        let image = load(f);
        let x64 = is_x64(&image);
        let p = ver_parse(&image, x64).unwrap();
        let region = {
            let o = p.translator.rva_to_offset(p.reloc_dir.0) as usize;
            Some((o, p.reloc_dir.1 as usize))
        };
        let hdr_end = 0x400;
        for it in 0..700 {
            let m = mutate(&mut rng, &image, hdr_end, region);
            for x in [x64, !x64] {
                total += 1;
                if compare_pe(&mut rng, &m, x, 12) {
                    parsed += 1;
                }
            }
            let _ = it;
        }
    }
    assert!(parsed > 200, "only {parsed}/{total} mutants parsed");
}

#[test]
fn truncated_pe() {
    let mut rng = Rng(77);
    let image = load("setup1.exe");
    let x64 = is_x64(&image);
    // Every truncation point inside the headers, then a sample of the rest.
    let mut cuts: Vec<usize> = (0..0x400).collect();
    for _ in 0..200 {
        cuts.push(rng.below(image.len() as u64) as usize);
    }
    for c in cuts {
        compare_pe(&mut rng, &image[..c], x64, 4);
    }
}

// ---------------------------------------------------------------------------
// Random reloc / abs32 data with random translators (no PE structure)
// ---------------------------------------------------------------------------

fn random_blocks(rng: &mut Rng, image: &mut Vec<u8>, at: usize) -> usize {
    // Writes 0-4 plausible reloc blocks at `at`; returns the region size.
    let mut pos = at;
    let nb = 1 + rng.below(4);
    for _ in 0..nb {
        let units = if rng.below(8) == 0 { rng.below(6) as usize } else { 2 * rng.below(4) as usize };
        let size = 8 + units * 2;
        
        if pos + size > image.len() {
            break;
        }
        let hi = (rng.below(0x40) as u32) << 12;
        image[pos..pos + 4].copy_from_slice(&hi.to_le_bytes());
        let sz = if rng.below(10) == 0 { rng.next() as u32 } else { size as u32 };
        image[pos + 4..pos + 8].copy_from_slice(&sz.to_le_bytes());
        for u in 0..units {
            let ty = [0u16, 3, 10, 3, 10, rng.below(16) as u16][rng.below(6) as usize];
            let e = (ty << 12) | rng.below(0x1000) as u16;
            image[pos + 8 + u * 2..pos + 10 + u * 2].copy_from_slice(&e.to_le_bytes());
        }
        pos += size;
    }
    pos - at
}

#[test]
fn random_reloc_and_abs32() {
    let mut rng = Rng(0x0BAD_CAFE_1111);
    let mut with_blocks = 0usize;
    for it in 0..4000 {
        let len = 16 + rng.below(240) as usize;
        let mut image: Vec<u8> = (0..len).map(|_| if rng.below(3) == 0 { rng.next() as u8 } else { 0 }).collect();
        let at = rng.below(len as u64 / 2) as usize;
        let rsz = random_blocks(&mut rng, &mut image, at);
        // Random translator over the image (usually one or two units).
        let base = if rng.below(10) == 0 { rng.val(0x2000) } else { rng.below(0x2000) as u32 };
        let nunits = 1 + rng.below(3) as usize;
        let mut units = Vec::new();
        for k in 0..nunits {
            let ob = (len as u32 / nunits as u32) * k as u32;
            let os = len as u32 / nunits as u32;
            units.push(rt::Unit {
                offset_begin: ob,
                offset_size: os,
                rva_begin: base.wrapping_add(ob),
                rva_size: os + rng.below(8) as u32,
            });
        }
        let (vs, vtr, rs, rtr) = init_both(&units);
        assert!(status_eq(&vs, rs));
        if rs != rt::TranslatorStatus::Success {
            continue;
        }
        let x64 = rng.below(2) == 0;
        let region = if rng.below(8) == 0 { (rng.below(len as u64 + 4) as usize, rng.below(len as u64 + 4) as usize) } else { (at, rsz) };
        let reloc_type = if x64 { 10 } else { 3 };
        let blocks = compare_relocs(&mut rng, &image, region, &vtr, &rtr, reloc_type, 30);
        if let Some(b) = &blocks {
            with_blocks += (!b.is_empty()) as usize;
            compare_reloc_writer(&mut rng, &image, b, reloc_type, &vtr, &rtr);
        }
        // abs32: image base chosen so that some stored values translate.
        let image_base = if x64 { (rng.below(0x100) << 32) | base.wrapping_sub(rng.below(8) as u32) as u64 } else { base.wrapping_sub(rng.below(8) as u32) as u64 };
        // Locations: random (possibly unsorted / overlapping) and sorted ones.
        let mut locs: Vec<u32> = (0..rng.below(12)).map(|_| rng.below(len as u64 + 6) as u32).collect();
        // Unsorted input is outside the contract (C++ `std::lower_bound` on
        // unsorted data is unspecified): only require that the verified code
        // does not panic on it.
        {
            let (vb0, _) = bitness_pair(x64);
            if let Ok(a) = va::AbsoluteAddress::new(vb0, image_base) {
                if let Ok(mut e) = va::Abs32RvaExtractorWin32::new(&image, a, &locs, rng.val(len as u32), rng.val(len as u32)) {
                    let _ = drain_vabs_units(&mut e);
                }
            }
        }
        locs.sort_unstable();
        let width = if x64 { 8 } else { 4 };
        let (vb, rb) = bitness_pair(x64);
        if let (Ok(a), Ok(b)) = (va::AbsoluteAddress::new(vb, image_base), ra::AbsoluteAddress::new(rb, image_base)) {
            let mut vl = locs.clone();
            let mut rl = locs.clone();
            let x = va::remove_untranslatable_abs32(&image, a, &vtr, &mut vl);
            let y = ra::remove_untranslatable_abs32(&image, b, &rtr, &mut rl);
            assert_eq!(x.ok(), y.ok(), "iter {it}");
            assert_eq!(vl, rl);
        }
        let mut vl = locs.clone();
        let mut rl = locs.clone();
        assert_eq!(va::remove_overlapping_abs32_locations(width, &mut vl), ra::remove_overlapping_abs32_locations(width, &mut rl));
        assert_eq!(vl, rl);
        compare_abs32(&mut rng, &image, x64, image_base, &vtr, &rtr, &locs, 20);
    }
    assert!(with_blocks > 800, "only {with_blocks} iterations had reloc blocks");
}

#[test]
fn random_header_readers() {
    let mut rng = Rng(5);
    for _ in 0..20000 {
        let len = rng.below(64) as usize;
        let b: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let off = if rng.below(4) == 0 { usize::MAX - rng.below(4) as usize } else { rng.below(70) as usize };
        assert_eq!(vp::read_u16(&b, off), zucchini::disasm::type_win_pe::read_u16(&b, off));
        assert_eq!(vp::read_u32(&b, off), zucchini::disasm::type_win_pe::read_u32(&b, off));
        assert_eq!(vp::read_u64(&b, off), zucchini::disasm::type_win_pe::read_u64(&b, off));
        let v = vp::ImageSectionHeader::parse(&b, off);
        let r = zucchini::disasm::type_win_pe::ImageSectionHeader::parse(&b, off.min(1 << 40));
        assert_eq!(v.is_some(), r.is_some() && off <= (1 << 40));
        if let (Some(v), Some(r)) = (v, r) {
            assert_eq!(
                (v.virtual_size, v.virtual_address, v.size_of_raw_data, v.file_offset_of_raw_data, v.characteristics),
                (r.virtual_size, r.virtual_address, r.size_of_raw_data, r.file_offset_of_raw_data, r.characteristics)
            );
            assert_eq!(v.is_code_section(), r.is_code_section());
        }
    }
}

/// Bytes outside `[loc, loc + width)` are unchanged (and the length is kept).
fn frame_ok(before: &[u8], after: &[u8], loc: usize, width: usize) {
    assert_eq!(before.len(), after.len());
    let a = loc.min(before.len());
    let b = loc.saturating_add(width).min(before.len());
    assert!(before[..a] == after[..a], "write modified bytes before {loc:#x}");
    assert!(before[b..] == after[b..], "write modified bytes after {loc:#x}+{width}");
}
