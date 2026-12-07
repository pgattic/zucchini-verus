//! Ports of the unit tests of the former unverified `rel32_finder.rs` (x86 /
//! x64 parts, `rel32_finder_x86_unittest.cc`) and `rel32_utils.rs`
//! (`rel32_utils_unittest.cc`) running against the Verus-verified
//! `zucchini_verified::pe::{rel32_finder, rel32_utils}`.
//!
//! Not ported: `rel32_finder_scan`, which drove the generic `Rel32Finder` loop
//! with an injected mock scanner. The verified finder inlines the Intel scanner
//! (no scanner trait), and the loop contract (`find_next` / `accept`) is
//! exercised by `x86_find_next`, `x86_accept` and the Verus proofs.

use zucchini_verified::disasm_model::Reference;
use zucchini_verified::pe::address_translator::{AddressTranslator, TranslatorStatus, Unit};
use zucchini_verified::pe::rel32_finder::{Abs32GapFinder, Rel32FinderIntel};
use zucchini_verified::pe::rel32_utils::{Rel32ReaderX86, Rel32WriterX86};

fn trivial_translator(size: usize) -> AddressTranslator {
    let mut t = AddressTranslator::new();
    let s = size as u32;
    assert!(
        t.initialize(vec![Unit { offset_begin: 0, offset_size: s, rva_begin: 0, rva_size: s }])
            == TranslatorStatus::Success
    );
    t
}

#[test]
fn abs32_gap_finder() {
    let run = |rlo: usize, rhi: usize, locs: &[u32], width: usize| -> String {
        assert!(rlo <= 99 && rhi <= 99);
        let mut g = Abs32GapFinder::new(rlo, rhi, locs, width);
        let mut out = String::new();
        while g.find_next() {
            out.push_str(&format!("[{},{})", g.gap_lo, g.gap_hi));
        }
        out
    };
    assert_eq!(run(0, 0, &[], 4), "");
    assert_eq!(run(9, 9, &[], 4), "");
    assert_eq!(run(8, 8, &[8], 4), "");
    assert_eq!(run(8, 8, &[0, 12], 4), "");
    assert_eq!(run(0, 99, &[], 4), "[0,99)");
    assert_eq!(run(20, 21, &[], 4), "[20,21)");
    assert_eq!(run(51, 55, &[], 4), "[51,55)");
    assert_eq!(run(10, 20, &[5], 4), "[10,20)");
    assert_eq!(run(10, 20, &[6], 4), "[10,20)");
    assert_eq!(run(10, 20, &[7], 4), "[11,20)");
    assert_eq!(run(10, 20, &[8], 4), "[12,20)");
    assert_eq!(run(10, 20, &[9], 4), "[13,20)");
    assert_eq!(run(10, 20, &[10], 4), "[14,20)");
    assert_eq!(run(10, 20, &[11], 4), "[10,11)[15,20)");
    assert_eq!(run(10, 20, &[15], 4), "[10,15)[19,20)");
    assert_eq!(run(10, 20, &[16], 4), "[10,16)");
    assert_eq!(run(10, 20, &[17], 4), "[10,17)");
    assert_eq!(run(10, 20, &[18], 4), "[10,18)");
    assert_eq!(run(10, 20, &[19], 4), "[10,19)");
    assert_eq!(run(10, 20, &[20], 4), "[10,20)");
    assert_eq!(run(10, 20, &[21], 4), "[10,20)");
    for (hi, loc) in [(11, 7), (11, 8), (11, 9), (11, 10), (12, 8), (12, 9), (12, 10), (13, 9), (13, 10), (14, 10)] {
        assert_eq!(run(10, hi, &[loc], 4), "");
    }
    assert_eq!(run(10, 14, &[8, 12], 4), "");
    assert_eq!(run(20, 25, &[20], 4), "[24,25)");
    assert_eq!(run(20, 25, &[21], 4), "[20,21)");
    assert_eq!(run(20, 26, &[21], 4), "[20,21)[25,26)");
    assert_eq!(run(40, 60, &[36, 60], 4), "[40,60)");
    assert_eq!(run(41, 61, &[0, 10, 20, 30, 34, 62, 68, 80], 4), "[41,61)");
    assert_eq!(run(10, 20, &[9, 11, 14, 15, 19], 1), "[10,11)[12,14)[16,19)");
    assert_eq!(run(10, 11, &[10], 1), "");
    assert_eq!(run(17, 31, &[15, 23, 26, 31], 3), "[18,23)[29,31)");
    assert_eq!(run(17, 31, &[14, 22, 26, 30], 3), "[17,22)[25,26)[29,30)");
    assert_eq!(run(10, 20, &[11], 8), "[10,11)[19,20)");
    assert_eq!(run(8, 25, &[2, 6, 15, 20, 27], 4), "[10,15)[19,20)[24,25)");
    assert_eq!(run(0, 50, &[25, 45], 4), "[0,25)[29,45)[49,50)");
    assert_eq!(run(10, 50, &[20, 24], 4), "[10,20)[28,50)");
    assert_eq!(
        run(49, 87, &[10, 20, 30, 40, 50, 60, 70, 80, 90], 4),
        "[49,50)[54,60)[64,70)[74,80)[84,87)"
    );
    assert_eq!(run(0, 50, &[10, 20, 25], 4), "[0,10)[14,20)[24,25)[29,50)");
}

#[rustfmt::skip]
const DATA_X86: [u8; 0x6F] = [
    0x55,
    0x8B, 0xEC,
    0xE8, 0, 0, 0, 0,
    0xE9, 0, 0, 0, 0,
    0x0F, 0x80, 0, 0, 0, 0,
    0x0F, 0x81, 0, 0, 0, 0,
    0x0F, 0x82, 0, 0, 0, 0,
    0x0F, 0x83, 0, 0, 0, 0,
    0x0F, 0x84, 0, 0, 0, 0,
    0x0F, 0x85, 0, 0, 0, 0,
    0x0F, 0x86, 0, 0, 0, 0,
    0x0F, 0x87, 0, 0, 0, 0,
    0x0F, 0x88, 0, 0, 0, 0,
    0x0F, 0x89, 0, 0, 0, 0,
    0x0F, 0x8A, 0, 0, 0, 0,
    0x0F, 0x8B, 0, 0, 0, 0,
    0x0F, 0x8C, 0, 0, 0, 0,
    0x0F, 0x8D, 0, 0, 0, 0,
    0x0F, 0x8E, 0, 0, 0, 0,
    0x0F, 0x8F, 0, 0, 0, 0,
    0x5D,
    0xC3,
];
const ABS32_X86: [u32; 8] = [0x08, 0x17, 0x26, 0x2A, 0x40, 0x51, 0x5F, 0x63];

#[test]
fn x86_find_next() {
    let tr = trivial_translator(DATA_X86.len());
    let mut f = Rel32FinderIntel::new(false);
    f.set_region(0, DATA_X86.len());
    let expected = [
        (0x04, 0x04), (0x09, 0x09), (0x0E, 0x0F), (0x14, 0x15), (0x1A, 0x1B), (0x20, 0x21),
        (0x26, 0x27), (0x2C, 0x2D), (0x32, 0x33), (0x38, 0x39), (0x3E, 0x3F), (0x44, 0x45),
        (0x4A, 0x4B), (0x50, 0x51), (0x56, 0x57), (0x5C, 0x5D), (0x62, 0x63), (0x68, 0x69),
    ];
    for (cursor, loc) in expected {
        assert!(f.find_next(&DATA_X86, &tr));
        let r = f.rel32;
        assert_eq!(f.region_begin, cursor);
        assert_eq!(r.location as usize, loc);
        assert_eq!(f.accept_it, loc + 4);
        assert!(!r.can_point_outside_section);
        f.accept();
    }
    assert!(!f.find_next(&DATA_X86, &tr));
}

fn integrated(data: &[u8], abs: &[u32], width: usize, x64: bool) -> Vec<(u32, u32)> {
    let tr = trivial_translator(data.len());
    let mut f = Rel32FinderIntel::new(x64);
    let mut gaps = Abs32GapFinder::new(0, data.len(), abs, width);
    let mut out = Vec::new();
    while gaps.find_next() {
        f.set_region(gaps.gap_lo, gaps.gap_hi);
        while f.find_next(data, &tr) {
            let r = f.rel32;
            f.accept();
            out.push((r.location, r.target_rva));
        }
    }
    out
}

#[test]
fn x86_integrated() {
    let got = integrated(&DATA_X86, &ABS32_X86, 4, false);
    let exp = vec![
        (0x04, 0x08), (0x0F, 0x13), (0x21, 0x25), (0x33, 0x37), (0x39, 0x3D),
        (0x4B, 0x4F), (0x57, 0x5B), (0x69, 0x6D),
    ];
    assert_eq!(got, exp);
}

#[test]
fn x86_accept() {
    let data = [0xB9, 0, 0, 0, 0xE9, 0xE8, 0, 0, 0, 0xE9, 0xE8, 0, 0, 0, 0xE9];
    let tr = trivial_translator(data.len());
    let mut f = Rel32FinderIntel::new(false);
    f.set_region(0, data.len());
    assert!(f.find_next(&data, &tr));
    assert_eq!(f.rel32.location, 0x05);
    f.accept();
    assert!(f.find_next(&data, &tr));
    assert_eq!(f.rel32.location, 0x0A);
    assert!(f.find_next(&data, &tr));
    assert_eq!(f.rel32.location, 0x0B);
}

#[rustfmt::skip]
const DATA_X64: [u8; 0xE7] = [
    0x55,
    0x8B, 0xEC,
    0xE8, 0, 0, 0, 0,
    0xE9, 0, 0, 0, 0,
    0x0F, 0x80, 0, 0, 0, 0,
    0x0F, 0x81, 0, 0, 0, 0,
    0x0F, 0x82, 0, 0, 0, 0,
    0x0F, 0x83, 0, 0, 0, 0,
    0x0F, 0x84, 0, 0, 0, 0,
    0x0F, 0x85, 0, 0, 0, 0,
    0x0F, 0x86, 0, 0, 0, 0,
    0x0F, 0x87, 0, 0, 0, 0,
    0x0F, 0x88, 0, 0, 0, 0,
    0x0F, 0x89, 0, 0, 0, 0,
    0x0F, 0x8A, 0, 0, 0, 0,
    0x0F, 0x8B, 0, 0, 0, 0,
    0x0F, 0x8C, 0, 0, 0, 0,
    0x0F, 0x8D, 0, 0, 0, 0,
    0x0F, 0x8E, 0, 0, 0, 0,
    0x0F, 0x8F, 0, 0, 0, 0,
    0xFF, 0x15, 0, 0, 0, 0,
    0xFF, 0x25, 0, 0, 0, 0,
    0x8B, 0x05, 0, 0, 0, 0,
    0x8B, 0x3D, 0, 0, 0, 0,
    0x8D, 0x05, 0, 0, 0, 0,
    0x8D, 0x3D, 0, 0, 0, 0,
    0x48, 0x8B, 0x05, 0, 0, 0, 0,
    0x48, 0x8B, 0x3D, 0, 0, 0, 0,
    0x48, 0x8D, 0x05, 0, 0, 0, 0,
    0x48, 0x8D, 0x3D, 0, 0, 0, 0,
    0x4C, 0x8B, 0x05, 0, 0, 0, 0,
    0x4C, 0x8B, 0x3D, 0, 0, 0, 0,
    0x4C, 0x8D, 0x05, 0, 0, 0, 0,
    0x4C, 0x8D, 0x3D, 0, 0, 0, 0,
    0x66, 0x8B, 0x05, 0, 0, 0, 0,
    0x66, 0x8B, 0x3D, 0, 0, 0, 0,
    0x66, 0x8D, 0x05, 0, 0, 0, 0,
    0x66, 0x8D, 0x3D, 0, 0, 0, 0,
    0x5D,
    0xC3,
];
const ABS32_X64: [u32; 9] = [0x0C, 0x1F, 0x33, 0x3B, 0x49, 0x6A, 0x99, 0xB3, 0xCC];

#[test]
fn x64_find_next() {
    let tr = trivial_translator(DATA_X64.len());
    let mut f = Rel32FinderIntel::new(true);
    f.set_region(0, DATA_X64.len());
    let jumps = [
        (0x04, 0x04), (0x09, 0x09), (0x0E, 0x0F), (0x14, 0x15), (0x1A, 0x1B), (0x20, 0x21),
        (0x26, 0x27), (0x2C, 0x2D), (0x32, 0x33), (0x38, 0x39), (0x3E, 0x3F), (0x44, 0x45),
        (0x4A, 0x4B), (0x50, 0x51), (0x56, 0x57), (0x5C, 0x5D), (0x62, 0x63), (0x68, 0x69),
    ];
    let rip = [
        (0x6E, 0x6F), (0x74, 0x75), (0x7A, 0x7B), (0x80, 0x81), (0x86, 0x87), (0x8C, 0x8D),
        (0x93, 0x94), (0x9A, 0x9B), (0xA1, 0xA2), (0xA8, 0xA9), (0xAF, 0xB0), (0xB6, 0xB7),
        (0xBD, 0xBE), (0xC4, 0xC5), (0xCB, 0xCC), (0xD2, 0xD3), (0xD9, 0xDA), (0xE0, 0xE1),
    ];
    for (list, outside) in [(&jumps[..], false), (&rip[..], true)] {
        for &(cursor, loc) in list {
            assert!(f.find_next(&DATA_X64, &tr));
            let r = f.rel32;
            assert_eq!(f.region_begin, cursor);
            assert_eq!(r.location as usize, loc);
            assert_eq!(f.accept_it, loc + 4);
            assert_eq!(r.can_point_outside_section, outside);
            f.accept();
        }
    }
    assert!(!f.find_next(&DATA_X64, &tr));
}

#[test]
fn x64_integrated() {
    let got = integrated(&DATA_X64, &ABS32_X64, 8, true);
    let exp = vec![
        (0x04, 0x08), (0x1B, 0x1F), (0x2D, 0x31), (0x45, 0x49), (0x57, 0x5B), (0x5D, 0x61),
        (0x63, 0x67), (0x75, 0x79), (0x7B, 0x7F), (0x81, 0x85), (0x87, 0x8B), (0x8D, 0x91),
        (0x94, 0x98), (0xA9, 0xAD), (0xBE, 0xC2), (0xC5, 0xC9), (0xDA, 0xDE), (0xE1, 0xE5),
    ];
    assert_eq!(got, exp);
}

fn translator() -> AddressTranslator {
    let mut t = AddressTranslator::new();
    let st = t.initialize(vec![Unit {
        offset_begin: 0,
        offset_size: 0x0010_0000,
        rva_begin: 0x0003_0000,
        rva_size: 0x0010_0000,
    }]);
    assert!(st == TranslatorStatus::Success);
    t
}

fn r(l: u32, t: u32) -> Reference {
    Reference { location: l, target: t }
}

fn collect(mut rd: Rel32ReaderX86<'_>) -> Vec<Reference> {
    let mut v = Vec::new();
    while let Some(x) = rd.get_next() {
        v.push(x);
    }
    v
}

#[test]
fn reader_x86() {
    let tr = translator();
    let bytes: Vec<u8> = vec![
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x04, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
        0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xF4, 0xFF, 0xFF, 0xFF, 0xE4, 0xFF, 0xFF, 0xFF,
    ];
    let locs = [0x08, 0x10, 0x18, 0x1C];
    assert_eq!(
        collect(Rel32ReaderX86::new(&bytes, 0, 0x20, &locs, &tr)),
        vec![r(8, 0x10), r(0x10, 0x14), r(0x18, 0x10), r(0x1C, 4)]
    );
    assert_eq!(
        collect(Rel32ReaderX86::new(&bytes, 0, 0x1C, &locs, &tr)),
        vec![r(8, 0x10), r(0x10, 0x14), r(0x18, 0x10)]
    );
    assert_eq!(collect(Rel32ReaderX86::new(&bytes, 0x0C, 0x18, &locs, &tr)), vec![r(0x10, 0x14)]);
}

#[test]
fn writer_x86() {
    let mut w = Rel32WriterX86::new(translator());
    let mut bytes = vec![0xFFu8; 32];
    let rd = |b: &[u8], o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    w.put_next(&mut bytes, r(8, 0x10)).unwrap();
    assert_eq!(rd(&bytes, 8), 4);
    w.put_next(&mut bytes, r(0x10, 0x14)).unwrap();
    assert_eq!(rd(&bytes, 0x10), 0);
    w.put_next(&mut bytes, r(0x18, 0x10)).unwrap();
    assert_eq!(rd(&bytes, 0x18), 0xFFFF_FFF4);
    w.put_next(&mut bytes, r(0x1C, 4)).unwrap();
    assert_eq!(rd(&bytes, 0x1C), 0xFFFF_FFE4);
    let exp: Vec<u8> = vec![
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x04, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
        0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xF4, 0xFF, 0xFF, 0xFF, 0xE4, 0xFF, 0xFF, 0xFF,
    ];
    assert_eq!(bytes, exp);
    assert!(w.put_next(&mut bytes, r(0x1E, 0x10)).is_err());
}
