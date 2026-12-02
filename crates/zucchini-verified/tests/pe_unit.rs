//! Ports of the C++ unit tests for the PE modules (via the unverified port's
//! Rust tests, same expectations) running against the verified code:
//! `address_translator_unittest.cc`, `reloc_win32_unittest.cc`,
//! `abs32_utils_unittest.cc`.

use zucchini_verified::disasm_model::Reference;
use zucchini_verified::pe::abs32_utils::*;
use zucchini_verified::pe::address_translator::{
    AddressTranslator, TranslatorStatus as S, Unit, INVALID_OFFSET, INVALID_RVA,
};
use zucchini_verified::pe::reloc_win32::*;

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace().map(|b| u8::from_str_radix(b, 16).unwrap()).collect()
}

fn u(offset_begin: u32, offset_size: u32, rva_begin: u32, rva_size: u32) -> Unit {
    Unit { offset_begin, offset_size, rva_begin, rva_size }
}

fn tup(u: &Unit) -> (u32, u32, u32, u32) {
    (u.offset_begin, u.offset_size, u.rva_begin, u.rva_size)
}

fn by_off(t: &AddressTranslator) -> Vec<(u32, u32, u32, u32)> {
    t.units_sorted_by_offset.iter().map(tup).collect()
}

fn by_rva(t: &AddressTranslator) -> Vec<(u32, u32, u32, u32)> {
    t.units_sorted_by_rva.iter().map(tup).collect()
}

fn same(a: S, b: S) -> bool {
    a == b
}

/// Parses "..AAA...|....aaaa"-style specs (see the C++ unit test).
fn init_with_strings(t: &mut AddressTranslator, specs: &[&str]) -> S {
    let mut units = Vec::new();
    for s in specs {
        let sep = s.find('|').unwrap();
        let (s1, s2) = (&s[..sep], &s[sep + 1..]);
        let first = |t: &str| t.bytes().position(|c| c != b'.').unwrap_or(t.len()) as u32;
        let count = |t: &str| t.bytes().filter(|&c| c != b'.' && c != b'!').count() as u32;
        units.push(u(first(s1), count(s1), first(s2), count(s2)));
    }
    t.initialize(units)
}

fn simple(specs: &[&str], expected: S, name: &str) {
    let mut t = AddressTranslator::new();
    assert!(same(init_with_strings(&mut t, specs), expected), "{name}");
}

fn two_unit(unit_str1: &str, cases: &[(&str, S)]) {
    for (i, (s2, expected)) in cases.iter().enumerate() {
        let name = format!("Case #{i}: {s2}");
        simple(&[unit_str1, s2], *expected, &name);
        simple(&[s2, unit_str1], *expected, &name);
    }
}

#[test]
fn translator_empty() {
    let mut t = AddressTranslator::new();
    assert!(t.initialize(vec![]) == S::Success);
    let fake = t.fake_offset_begin();
    assert_eq!(t.offset_to_rva(0), INVALID_RVA);
    assert_eq!(t.offset_to_rva(100), INVALID_RVA);
    assert_eq!(t.rva_to_offset(0), INVALID_OFFSET);
    assert_eq!(t.rva_to_offset(100), INVALID_OFFSET);
    assert_eq!(t.offset_to_rva(fake), INVALID_RVA);
}

#[test]
fn translator_single() {
    let mut t = AddressTranslator::new();
    assert!(t.initialize(vec![u(10, 20, 100, 20)]) == S::Success);
    assert_eq!(t.fake_offset_begin(), 30);
    for (i, e) in [(0, INVALID_RVA), (9, INVALID_RVA), (10, 100), (20, 110), (29, 119), (30, INVALID_RVA)] {
        assert_eq!(t.offset_to_rva(i), e);
    }
    for (i, e) in
        [(0, INVALID_OFFSET), (99, INVALID_OFFSET), (100, 10), (110, 20), (119, 29), (120, INVALID_OFFSET)]
    {
        assert_eq!(t.rva_to_offset(i), e);
    }
}

#[test]
fn translator_single_dangling_rva() {
    let mut t = AddressTranslator::new();
    assert!(t.initialize(vec![u(10, 20, 100, 27)]) == S::Success);
    let f = t.fake_offset_begin();
    assert_eq!(f, 30);
    for (i, e) in [
        (0, INVALID_RVA),
        (9, INVALID_RVA),
        (10, 100),
        (20, 110),
        (29, 119),
        (30, INVALID_RVA),
        (f + 100, INVALID_RVA),
        (f + 119, INVALID_RVA),
        (f + 120, 120),
        (f + 126, 126),
        (f + 127, INVALID_RVA),
    ] {
        assert_eq!(t.offset_to_rva(i), e, "{i}");
    }
    for (i, e) in [
        (0, INVALID_OFFSET),
        (99, INVALID_OFFSET),
        (100, 10),
        (110, 20),
        (119, 29),
        (120, f + 120),
        (126, f + 126),
        (127, INVALID_OFFSET),
    ] {
        assert_eq!(t.rva_to_offset(i), e, "{i}");
    }
}

#[test]
fn translator_basic_usage() {
    let mut t = AddressTranslator::new();
    let r = t.initialize(vec![u(10, 20, 200, 25), u(40, 30, 300, 20), u(50, 20, 310, 20), u(70, 40, 100, 20), u(90, 20, 120, 20)]);
    assert!(r == S::Success);
    let f = t.fake_offset_begin();
    assert_eq!(f, 110);
    for (i, e) in [
        (0, INVALID_RVA),
        (9, INVALID_RVA),
        (10, 200),
        (20, 210),
        (29, 219),
        (30, INVALID_RVA),
        (39, INVALID_RVA),
        (40, 300),
        (55, 315),
        (69, 329),
        (70, 100),
        (90, 120),
        (109, 139),
        (110, INVALID_RVA),
        (f + 220, 220),
        (f + 224, 224),
        (f + 225, INVALID_RVA),
    ] {
        assert_eq!(t.offset_to_rva(i), e, "{i}");
    }
    for (i, e) in [
        (0, INVALID_OFFSET),
        (99, INVALID_OFFSET),
        (100, 70),
        (120, 90),
        (139, 109),
        (140, INVALID_OFFSET),
        (199, INVALID_OFFSET),
        (200, 10),
        (210, 20),
        (219, 29),
        (225, INVALID_OFFSET),
        (299, INVALID_OFFSET),
        (300, 40),
        (315, 55),
        (329, 69),
        (330, INVALID_OFFSET),
        (220, f + 220),
        (224, f + 224),
        (225, INVALID_OFFSET),
    ] {
        assert_eq!(t.rva_to_offset(i), e, "{i}");
    }
}

#[test]
fn translator_overflow() {
    let mut t = AddressTranslator::new();
    assert!(t.initialize(vec![u(0, 0xC000_0000, 0, 0xC000_0000)]) == S::ErrorOverflow);
    let mut t = AddressTranslator::new();
    assert!(t.initialize(vec![u(0, 0, 0, 0xC000_0000)]) == S::ErrorOverflow);
    let mut t = AddressTranslator::new();
    assert!(
        t.initialize(vec![u(32, 0, 32, 0x5000_0000), u(0x5000_0000, 16, 0, 16)])
            == S::ErrorFakeOffsetBeginTooLarge
    );
}

#[test]
fn translator_add_unit_as_string() {
    let mut t = AddressTranslator::new();
    assert!(init_with_strings(&mut t, &["..A..|.aaa."]) == S::Success);
    assert_eq!(tup(&t.units_sorted_by_offset[0]), (2, 1, 1, 3));
    let mut t = AddressTranslator::new();
    assert!(init_with_strings(&mut t, &[".....!...|.bbbbbb..."]) == S::Success);
    assert_eq!(tup(&t.units_sorted_by_offset[0]), (5, 0, 1, 6));
}

#[test]
fn translator_overlap_from_comment() {
    let ok = S::Success;
    let cases = [
        ("..ssssffff..", "..SSSSFFFF..", ok),
        ("..ssssffff..", "..SSSS..FFFF..", ok),
        ("..ssssffff..", "..FFFF..SSSS..", ok),
        ("..ssssffff..", "..SSOOFF..", S::ErrorBadOverlap),
        ("..sssooofff..", "..SSSOOOFFF..", ok),
        ("..sssooofff..", "..SSSSSOFFFFF..", S::ErrorBadOverlap),
        ("..sssooofff..", "..FFOOOOSS..", S::ErrorBadOverlap),
        ("..sssooofff..", "..SSSOOOF..", ok),
        ("..sssooosss..", "..SSSOOOS..", ok),
        ("..sssooofff..", "..SSSOO..", ok),
        ("..sssooofff..", "..SSSOFFF..", S::ErrorBadOverlapDanglingRva),
        ("..sssooosss..", "..SSSOOSSSS..", S::ErrorBadOverlapDanglingRva),
        ("..oooooo..", "..OOO..", ok),
    ];
    for (idx, (rva, off, expected)) in cases.iter().enumerate() {
        let base = format!("{off}|{rva}");
        let to_period = |s: &str, ch: char| s.replace(ch, ".");
        let s1 = to_period(&to_period(&base, 'S'), 's');
        let s2 = to_period(&to_period(&base, 'F'), 'f');
        simple(&[&s1, &s2], *expected, &format!("Case #{idx}"));
    }
}

#[test]
fn translator_overlap() {
    let ok = S::Success;
    let bad = S::ErrorBadOverlap;
    two_unit(
        "....AAA.......|.....aaa......",
        &[
            ("....BBB.......|.....bbb......", ok),
            ("..BBB.........|...bbb........", ok),
            ("......BBB.....|.......bbb....", ok),
            ("..BBBBBBBBB...|...bbb........", ok),
            ("......BBBBBBBB|.......bbb....", ok),
            ("....BBB.......|.......bbb....", bad),
            ("..BBB.........|.......bbb....", bad),
            (".......BBB....|.......bbb....", bad),
            ("....BBB.......|..........bbb.", bad),
            ("..........BBB.|.......bbb....", bad),
            ("......BBB.....|.....bbb......", bad),
            ("......BBB.....|..bbb.........", bad),
            ("......BBB.....|bbb...........", bad),
            ("BBB...........|bbb...........", ok),
            ("........BBB...|.........bbb..", ok),
            ("BBB...........|..........bbb.", ok),
            (".BBB..........|..bbb.........", ok),
            (".......BBB....|........bbb...", ok),
            (".BBB..........|........bbb...", ok),
            ("BBBBBB........|bbb...........", ok),
            ("........BBBB..|.........bbb..", ok),
            ("BBBBBB........|..........bbb.", ok),
            (".BBBBBB.......|..bbb.........", ok),
            (".......BBBBB..|........bbb...", ok),
            ("..BBB.........|........bbb...", bad),
            ("...BB.........|....bb........", ok),
            ("....BB........|.....bb.......", ok),
            (".......BB.....|........bb....", ok),
            ("...BBBBBB.....|....bbbbbb....", ok),
            ("..BBBBBB......|...bbbbbb.....", ok),
            ("......BBBBBB..|.......bbbbbb.", ok),
            ("BBBBBBBBBBBBBB|bbbbbbbbbbbbbb", bad),
            ("B.............|b.............", ok),
            ("B.............|.............b", ok),
            ("....B.........|.....b........", ok),
            ("....B.........|......b.......", bad),
            ("....BBB.......|.....bb.......", ok),
            ("....BBBB......|.....bbb......", ok),
            (".........BBBBB|.b............", ok),
            ("....AAA.......|.....!........", ok),
            ("....!.........|.....!........", ok),
            ("....!.........|..........!...", ok),
        ],
    );
}

#[test]
fn translator_overlap_offset_multiple() {
    simple(&["A..|a....", ".A.|..a..", "..A|....a"], S::Success, "0");
    simple(&["..A|a....", ".AA|..a..", "AAA|....a"], S::Success, "1");
    simple(&["A..|a....", ".A.|..a..", ".A.|....a"], S::ErrorBadOverlap, "2");
}

#[test]
fn translator_overlap_dangling() {
    let ok = S::Success;
    let dang = S::ErrorBadOverlapDanglingRva;
    let bad = S::ErrorBadOverlap;
    two_unit(
        "....AAA.......|.....aaaaaa...",
        &[
            ("....BBB.......|.....bbbbbb...", ok),
            ("....BBB.......|.....bbbbb....", ok),
            ("....BBB.......|.....bbbb.....", ok),
            ("....BBB.......|.....bbb......", ok),
            (".....BBB......|......bbb.....", dang),
            (".....BB.......|......bbb.....", ok),
            ("....BBB.......|.....bbbbbbbb.", ok),
            ("..BBBBB.......|...bbbbbbbb...", ok),
            ("......!.......|.bbb..........", bad),
            ("..BBBBB.......|...bbbbb......", ok),
            (".......BBB....|.bbb..........", ok),
            (".......BBB....|.bbbb.........", ok),
            (".......!......|.bbbb.........", ok),
            ("......!.......|.......!......", ok),
            ("......!.......|.......b......", dang),
            ("......B.......|.......b......", ok),
            ("......BBBB....|.......bbbb...", dang),
            ("......BB......|.......bb.....", dang),
            ("......BB......|bb............", bad),
        ],
    );
}

fn permutations(items: &mut Vec<&'static str>, k: usize, out: &mut Vec<Vec<&'static str>>) {
    if k == items.len() {
        out.push(items.clone());
        return;
    }
    for i in k..items.len() {
        items.swap(k, i);
        permutations(items, k + 1, out);
        items.swap(k, i);
    }
}

#[test]
fn translator_merge() {
    let mut c1 = vec![
        "AAA.......|.aaa......",
        "AA........|.aa.......",
        "..AAA.....|...aaa....",
        "....A.....|.....a....",
        ".....AAA..|......aaa.",
        "........A.|.........a",
    ];
    let mut perms = Vec::new();
    permutations(&mut c1, 0, &mut perms);
    assert_eq!(perms.len(), 720);
    for p in &perms {
        let mut t = AddressTranslator::new();
        assert!(init_with_strings(&mut t, p) == S::Success);
        assert_eq!(t.fake_offset_begin(), 9);
        assert_eq!(by_off(&t), vec![(0, 9, 1, 9)]);
        assert_eq!(by_rva(&t), vec![(0, 9, 1, 9)]);
    }

    let mut c2 = vec![
        ".....A..|.a......",
        "......A.|..a.....",
        "A.......|...a....",
        ".A......|....a...",
        "..A.....|.....a..",
    ];
    let mut perms = Vec::new();
    permutations(&mut c2, 0, &mut perms);
    for p in &perms {
        let mut t = AddressTranslator::new();
        assert!(init_with_strings(&mut t, p) == S::Success);
        assert_eq!(t.fake_offset_begin(), 7);
        let (e1, e2) = ((0, 3, 3, 3), (5, 2, 1, 2));
        assert_eq!(by_off(&t), vec![e1, e2]);
        assert_eq!(by_rva(&t), vec![e2, e1]);
    }
}

#[test]
fn translator_rva_validity() {
    let mut t = AddressTranslator::new();
    assert!(t.initialize(vec![u(0, 8, 0x1000, 8), u(8, 8, 0x3000, 12)]) == S::Success);
    assert!(t.is_rva_valid(0x1000));
    assert!(t.is_rva_valid(0x1007));
    assert!(!t.is_rva_valid(0x1008));
    assert!(t.is_rva_valid(0x300B));
    assert!(!t.is_rva_valid(INVALID_RVA));
}

// ---------------------------------------------------------------------------
// reloc_win32
// ---------------------------------------------------------------------------

type RU = (u8, u32, u32);

fn ru(t: u8, l: u32, r: u32) -> RU {
    (t, l, r)
}

struct Fx {
    image: Vec<u8>,
    region: Region,
    offsets: Vec<u32>,
}

impl Fx {
    fn init(image: Vec<u8>, region: Region) -> (Fx, bool) {
        let mut offsets = Vec::new();
        let ok = find_reloc_blocks(&image, region, &mut offsets);
        (Fx { image, region, offsets }, ok)
    }
    fn emit_all(&self, lo: u32, hi: u32) -> Vec<RU> {
        let mut r = RelocRvaReaderWin32::new(&self.image, self.region, &self.offsets, lo, hi).unwrap();
        let mut v = Vec::new();
        while let Some(u) = r.get_next() {
            v.push((u.type_, u.location, u.target_rva));
        }
        v
    }
}

fn sub(v: &[RU], a: usize, b: usize) -> Vec<RU> {
    v[a..b].to_vec()
}

fn cat(a: &[RU], b: &[RU]) -> Vec<RU> {
    let mut v = a.to_vec();
    v.extend_from_slice(b);
    v
}

#[test]
fn rva_reader_empty() {
    let (fx, ok) = Fx::init(vec![], Region { offset: 0, size: 0 });
    assert!(ok);
    assert!(fx.offsets.is_empty());
    assert!(fx.emit_all(0, 0).is_empty());

    let (fx, ok) = Fx::init(hex("AA BB CC DD EE FF"), Region { offset: 2, size: 0 });
    assert!(ok);
    assert!(fx.offsets.is_empty());
    assert!(fx.emit_all(2, 2).is_empty());

    let img = hex("00 C0 00 00 08 00 00 00");
    let n = img.len();
    let (fx, ok) = Fx::init(img, Region { offset: 0, size: n });
    assert!(ok);
    assert_eq!(fx.offsets, vec![0]);
    assert!(fx.emit_all(0, 8).is_empty());
}

#[test]
fn rva_reader_bad() {
    for s in [
        "00 C0 00 00 07 00 00",
        "00 C0 00 00 08 00 00",
        "00 C0 00 00 0A 00 00 00 66 31",
        "00 C0 00 00 0C 00 00 00 66 31 88 31 FF",
    ] {
        let img = hex(s);
        let n = img.len();
        let (_, ok) = Fx::init(img, Region { offset: 0, size: n });
        assert!(!ok, "{s}");
    }
}

#[test]
fn rva_reader_single() {
    let img = hex(
        "FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF \
         00 C0 00 00 10 00 00 00 66 31 88 32 42 33 FF 0F \
         FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF",
    );
    let b0 = 16u32;
    let exp0 = [ru(3, b0 + 8, 0xC166), ru(3, b0 + 10, 0xC288), ru(3, b0 + 12, 0xC342), ru(0, b0 + 14, 0xCFFF)];
    let (fx, ok) = Fx::init(img, Region { offset: 16, size: 16 });
    assert!(ok);
    assert_eq!(fx.emit_all(b0, b0 + 16), exp0.to_vec());
    assert!(fx.emit_all(b0, b0).is_empty());
    assert!(fx.emit_all(b0, b0 + 8).is_empty());
    assert!(fx.emit_all(b0, b0 + 9).is_empty());
    assert_eq!(fx.emit_all(b0, b0 + 10), sub(&exp0, 0, 1));
    assert_eq!(fx.emit_all(b0 + 8, b0 + 10), sub(&exp0, 0, 1));
    assert!(fx.emit_all(b0 + 9, b0 + 10).is_empty());
    assert_eq!(fx.emit_all(b0, b0 + 15), sub(&exp0, 0, 3));
    assert_eq!(fx.emit_all(b0 + 11, b0 + 15), sub(&exp0, 2, 3));
}

#[test]
fn rva_reader_multi() {
    let img = hex(
        "FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF \
         00 C0 00 00 10 00 00 00 66 31 88 32 42 33 FF 0F \
         00 20 01 00 0C 00 00 00 66 31 88 32 \
         00 40 02 00 14 00 00 00 00 A0 10 A0 20 A0 28 A0 3C A0 70 A1 \
         FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF",
    );
    let image_size = img.len() as u32;
    let b0 = 16u32;
    let b1 = b0 + 16;
    let b2 = b1 + 12;
    let be = b2 + 20;
    let exp0 = [ru(3, b0 + 8, 0xC166), ru(3, b0 + 10, 0xC288), ru(3, b0 + 12, 0xC342), ru(0, b0 + 14, 0xCFFF)];
    let exp1 = [ru(3, b0 + 24, 0x12166), ru(3, b0 + 26, 0x12288)];
    let exp2 = [
        ru(10, b0 + 36, 0x24000),
        ru(10, b0 + 38, 0x24010),
        ru(10, b0 + 40, 0x24020),
        ru(10, b0 + 42, 0x24028),
        ru(10, b0 + 44, 0x2403C),
        ru(10, b0 + 46, 0x24170),
    ];
    let (fx, ok) = Fx::init(img, Region { offset: b0 as usize, size: (be - b0) as usize });
    assert!(ok);
    assert_eq!(fx.offsets, vec![b0, b1, b2]);
    let all = cat(&cat(&exp0, &exp1), &exp2);
    assert_eq!(fx.emit_all(b0, be), all);
    assert_eq!(fx.emit_all(0, image_size), all);
    assert_eq!(fx.emit_all(b0, b1), exp0.to_vec());
    assert_eq!(fx.emit_all(b1, b2), exp1.to_vec());
    assert_eq!(fx.emit_all(b2, be), exp2.to_vec());
    assert!(fx.emit_all(0, b0).is_empty());
    assert!(fx.emit_all(be, image_size).is_empty());
    assert_eq!(fx.emit_all(b0 + 5, b1), exp0.to_vec());
    assert_eq!(fx.emit_all(b0 + 8, b1), exp0.to_vec());
    assert_eq!(fx.emit_all(b0 + 9, b1), sub(&exp0, 1, 4));
    assert_eq!(fx.emit_all(b0, b0 + 15), sub(&exp0, 0, 3));
    assert_eq!(fx.emit_all(b0, b0 + 14), sub(&exp0, 0, 3));
    assert_eq!(fx.emit_all(b0 + 8, b0 + 10), sub(&exp0, 0, 1));
    assert_eq!(fx.emit_all(b1 + 10, b1 + 12), sub(&exp1, 1, 2));
    assert_eq!(fx.emit_all(b2 + 12, b2 + 16), sub(&exp2, 2, 4));
    assert!(fx.emit_all(b0, b0).is_empty());
    assert!(fx.emit_all(b0, b0 + 8).is_empty());
    assert!(fx.emit_all(b2 + 10, b2 + 11).is_empty());
    assert!(fx.emit_all(b2 + 11, b2 + 12).is_empty());
    assert_eq!(fx.emit_all(b0 - 5, be), all);
    assert_eq!(fx.emit_all(b0 + 6, be), all);
    assert_eq!(fx.emit_all(b0 + 6, b2 + 18), cat(&cat(&exp0, &exp1), &sub(&exp2, 0, 5)));
    let tail = cat(&sub(&exp0, 2, 4), &sub(&exp1, 0, 1));
    assert_eq!(fx.emit_all(b0 + 12, b1 + 10), tail);
    assert_eq!(fx.emit_all(b0 + 11, b1 + 10), tail);
    assert_eq!(fx.emit_all(b0 + 12, b1 + 11), tail);
    assert_eq!(fx.emit_all(b1 + 10, b2 + 5), sub(&exp1, 1, 2));
    assert_eq!(fx.emit_all(b1 + 10, be + 5), cat(&sub(&exp1, 1, 2), &exp2));
    assert!(fx.emit_all(b0 + 15, b1 + 9).is_empty());
}

#[test]
fn reloc_read_write() {
    let base_rva = 0x40000u32;
    let mut image = vec![0xFFu8; 0x3000];
    let reloc = hex(
        "00 10 04 00 10 00 00 00 C0 32 18 A3 F8 A7 FF 0F \
         00 20 04 00 10 00 00 00 80 A0 65 31 F8 37 BC 3A",
    );
    let region = Region { offset: 0x600, size: reloc.len() };
    image[0x600..0x600 + reloc.len()].copy_from_slice(&reloc);
    let size = image.len() as u32;
    let mut translator = AddressTranslator::new();
    translator.initialize(vec![u(0, size, base_rva, size)]);
    let mut offsets = Vec::new();
    assert!(find_reloc_blocks(&image, region, &mut offsets));
    assert_eq!(offsets, vec![0x600, 0x610]);

    let rr = RelocRvaReaderWin32::new(&image, region, &offsets, 0, size).unwrap();
    let mut reader = RelocReaderWin32::new(rr, 3, size - 4 + 1, &translator);
    let mut refs = Vec::new();
    while let Some(r) = reader.get_next() {
        refs.push(r);
    }
    let exp: Vec<Reference> = [(0x608, 0x12C0), (0x61A, 0x2165), (0x61C, 0x27F8), (0x61E, 0x2ABC)]
        .iter()
        .map(|&(l, t)| Reference { location: l, target: t })
        .collect();
    assert_eq!(refs, exp);

    let mut writer = RelocWriterWin32::new(3, offsets.clone(), translator.clone_translator());
    writer.put_next(&mut image, Reference { location: 0x608, target: 0x1F83 }).unwrap();
    let exp1 = hex(
        "00 10 04 00 10 00 00 00 83 3F 18 A3 F8 A7 FF 0F \
         00 20 04 00 10 00 00 00 80 A0 65 31 F8 37 BC 3A",
    );
    assert_eq!(&image[0x600..0x620], &exp1[..]);
    writer.put_next(&mut image, Reference { location: 0x61C, target: 0x2950 }).unwrap();
    let exp2 = hex(
        "00 10 04 00 10 00 00 00 83 3F 18 A3 F8 A7 FF 0F \
         00 20 04 00 10 00 00 00 80 A0 65 31 50 39 BC 3A",
    );
    assert_eq!(&image[0x600..0x620], &exp2[..]);
}

// ---------------------------------------------------------------------------
// abs32_utils
// ---------------------------------------------------------------------------

fn shift_translator(image_size: usize, rva_begin: u32) -> AddressTranslator {
    let mut t = AddressTranslator::new();
    let s = image_size as u32;
    assert!(t.initialize(vec![u(0, s, rva_begin, s)]) == S::Success);
    t
}

fn addr_value_to_rva(value: u64, addr: &mut AbsoluteAddress) -> u32 {
    addr.set_value(value);
    addr.to_rva()
}

#[test]
fn absolute_address_32() {
    let mut data = hex("00 00 32 00  21 43 65 4A  00 00 00 00  FF FF FF FF  FF FF 31 00");
    let mut a = AbsoluteAddress::new(Bitness::Bit32, 0x0032_0000).unwrap();
    assert!(a.read(0x0, &data));
    assert_eq!(a.to_rva(), 0);
    assert!(a.read(0x4, &data));
    assert_eq!(a.to_rva(), 0x4A33_4321);
    assert!(a.read(0x8, &data));
    assert_eq!(a.to_rva(), INVALID_RVA);
    assert!(a.read(0xC, &data));
    assert_eq!(a.to_rva(), INVALID_RVA);
    assert!(a.read(0x10, &data));
    assert_eq!(a.to_rva(), INVALID_RVA);
    for off in [0x11, 0x14, 0x10_0000, 0x8000_0000, 0xFFFF_FFFF] {
        assert!(!a.read(off, &data));
    }
    assert!(a.from_rva(0x1122_3344));
    assert!(a.write(0x2, &mut data));
    assert!(a.write(0x10, &mut data));
    let exp = hex("00 00  44 33 54 11  65 4A 00 00 00 00 FF FF FF FF  44 33 54 11");
    assert_eq!(data, exp);
    assert!(!a.write(0x11, &mut data));
    assert!(!a.write(0xFFFF_FFFF, &mut data));
    assert_eq!(data, exp);
}

#[test]
fn absolute_address_32_overflow() {
    let mut a = AbsoluteAddress::new(Bitness::Bit32, 0xC000_0000).unwrap();
    assert!(a.from_rva(0));
    assert!(a.from_rva(0x1122_3344));
    assert!(a.from_rva(0x3FFF_FFFF));
    assert!(!a.from_rva(0x4000_0000));
    assert!(!a.from_rva(0x4000_0001));
    assert!(!a.from_rva(0x8000_0000));
    assert!(!a.from_rva(0xFFFF_FFFF));
    assert_eq!(addr_value_to_rva(0xC000_0000, &mut a), 0);
    assert_eq!(addr_value_to_rva(0xBFFF_FFFF, &mut a), INVALID_RVA);
    assert_eq!(addr_value_to_rva(0, &mut a), INVALID_RVA);
    assert_eq!(addr_value_to_rva(0xFFFF_FFFF, &mut a), 0x3FFF_FFFF);
    assert!(AbsoluteAddress::new(Bitness::Bit32, 0x1_0000_0000).is_err());
}

#[test]
fn absolute_address_64() {
    let mut data = hex(
        "00 00 00 00 64 00 00 00  21 43 65 4A 64 00 00 00 \
         00 00 00 00 00 00 00 00  FF FF FF FF FF FF FF FF \
         00 00 00 00 64 00 00 80  FF FF FF FF 63 00 00 00",
    );
    let mut a = AbsoluteAddress::new(Bitness::Bit64, 0x0000_0064_0000_0000).unwrap();
    assert!(a.read(0x0, &data));
    assert_eq!(a.to_rva(), 0);
    assert!(a.read(0x8, &data));
    assert_eq!(a.to_rva(), 0x4A65_4321);
    for off in [0x10, 0x18, 0x20, 0x28] {
        assert!(a.read(off, &data));
        assert_eq!(a.to_rva(), INVALID_RVA);
    }
    for off in [0x29, 0x30, 0x10_0000, 0x8000_0000, 0xFFFF_FFFF] {
        assert!(!a.read(off, &data));
    }
    assert!(a.from_rva(0x1122_3344));
    assert!(a.write(0x13, &mut data));
    assert!(a.write(0x20, &mut data));
    let exp = hex(
        "00 00 00 00 64 00 00 00  21 43 65 4A 64 00 00 00 \
         00 00 00 44 33 22 11 64  00 00 00 FF FF FF FF FF \
         44 33 22 11 64 00 00 00  FF FF FF FF 63 00 00 00",
    );
    assert_eq!(data, exp);
    assert!(!a.write(0x29, &mut data));
    assert!(!a.write(0x30, &mut data));
    assert!(!a.write(0xFFFF_FFFF, &mut data));
    assert_eq!(data, exp);
    assert!(!a.from_rva(0xFFFF_FFFF));
}

#[test]
fn absolute_address_64_overflow() {
    let mut a = AbsoluteAddress::new(Bitness::Bit64, 0xFFFF_FFFF_C000_0000).unwrap();
    assert!(a.from_rva(0));
    assert!(a.from_rva(0x1122_3344));
    assert!(a.from_rva(0x3FFF_FFFF));
    assert!(!a.from_rva(0x4000_0000));
    assert!(!a.from_rva(0x4000_0001));
    assert!(!a.from_rva(0x8000_0000));
    assert!(!a.from_rva(0xFFFF_FFFF));
    assert_eq!(addr_value_to_rva(0xFFFF_FFFF_C000_0000, &mut a), 0);
    assert_eq!(addr_value_to_rva(0xFFFF_FFFF_BFFF_FFFF, &mut a), INVALID_RVA);
    assert_eq!(addr_value_to_rva(0, &mut a), INVALID_RVA);
    assert_eq!(addr_value_to_rva(0xFFFF_FFFF_0000_0000, &mut a), INVALID_RVA);
    assert_eq!(addr_value_to_rva(0xFFFF_FFFF_FFFF_FFFF, &mut a), 0x3FFF_FFFF);

    let mut a = AbsoluteAddress::new(Bitness::Bit64, 0xC000_0000).unwrap();
    assert!(a.from_rva(0x4000_0000));
    assert!(a.from_rva(0x4000_0001));
    assert!(!a.from_rva(0x8000_0000));
    assert_eq!(addr_value_to_rva(0xC000_0000, &mut a), 0);
    assert_eq!(addr_value_to_rva(0xBFFF_FFFF, &mut a), INVALID_RVA);
    assert_eq!(addr_value_to_rva(0xFFFF_FFFF, &mut a), 0x3FFF_FFFF);

    let mut a = AbsoluteAddress::new(Bitness::Bit64, 0xC000_0000_0000_0000).unwrap();
    assert!(a.from_rva(0x4000_0001));
    assert!(!a.from_rva(0x8000_0000));
    assert_eq!(addr_value_to_rva(0xBFFF_FFFF_FFFF_FFFF, &mut a), INVALID_RVA);
    assert_eq!(addr_value_to_rva(0xC000_0000_3FFF_FFFF, &mut a), 0x3FFF_FFFF);
    assert_eq!(addr_value_to_rva(0xFFFF_FFFF_FFFF_FFFF, &mut a), INVALID_RVA);
}

fn r(l: u32, t: u32) -> Reference {
    Reference { location: l, target: t }
}

fn read_all(
    data: &[u8],
    bitness: Bitness,
    base: u64,
    locs: &[u32],
    lo: u32,
    hi: u32,
    rva_begin: u32,
) -> Vec<Reference> {
    let addr = AbsoluteAddress::new(bitness, base).unwrap();
    let ex = Abs32RvaExtractorWin32::new(data, addr, locs, lo, hi).unwrap();
    let tr = shift_translator(data.len(), rva_begin);
    let mut reader = Abs32ReaderWin32::new(ex, &tr);
    let mut got = Vec::new();
    while let Some(x) = reader.get_next() {
        got.push(x);
    }
    got
}

#[test]
fn win32_read32() {
    let base = 0xA000_0000u64;
    let rb = 0x00C0_0000u32;
    let alt = "04 00 C0 A0 FF FF FF FF 0C 00 C0 A0 FF FF FF FF \
               14 00 C0 A0 FF FF FF FF 1C 00 C0 A0 FF FF FF FF";
    let all = [0u32, 8, 0x10, 0x18];
    let run = |data: &str, locs: &[u32], lo, hi, exp: &[Reference]| {
        assert_eq!(read_all(&hex(data), Bitness::Bit32, base, locs, lo, hi, rb), exp.to_vec());
    };
    run("FF FF FF FF 0F 00 C0 A0 00 00 C0 A0 FF FF FF FF", &[4, 8], 0, 0x10, &[r(4, 0xF), r(8, 0)]);
    run("FF FF FF FF 10 00 C0 A0 FF FF BF A0 FF FF FF FF", &[4, 8], 0, 0x10, &[]);
    run("FF FF FF FF FF FF FF FF 00 00 00 00 FF FF FF FF", &[4, 8], 0, 0x10, &[]);
    run(
        "08 00 C0 A0 FF FF FF FF FF FF FF FF 04 00 C0 A0",
        &[0, 0xC, 0x10, 0x1000, 0x8000_0000, 0xFFFF_FFFF],
        0,
        0x10,
        &[r(0, 8), r(0xC, 4)],
    );
    run("FF FF FF 09 00 C0 A0 FF FF FF FF FF FF FF FF FF FF FF FF", &[3], 0, 0x13, &[r(3, 9)]);
    run("FF FF FF FF 0C 00 C0 A0 00 00 C0 A0 FF FF FF FF", &[], 0, 0x10, &[]);
    run(alt, &all, 0, 0x20, &[r(0, 4), r(8, 0xC), r(0x10, 0x14), r(0x18, 0x1C)]);
    run(alt, &all, 4, 0x17, &[r(8, 0xC), r(0x10, 0x14)]);
    run(alt, &all, 0xC, 0x10, &[]);
    run(alt, &all, 0x14, 0x14, &[]);
    run(alt, &all, 0x20, 0x20, &[]);
    run(
        "FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF FF \
         06 00 C0 A0 2C 00 C0 A0 FF FF C0 A0 2B 00 C0 A0 \
         FF 06 00 C0 A0 00 00 C0 A0 FF FF FF FF FF FF FF",
        &[0x10, 0x14, 0x18, 0x1C, 0x21, 0x25, 0xAAAA],
        7,
        0x25,
        &[r(0x10, 6), r(0x14, 0x2C), r(0x1C, 0x2B), r(0x21, 6)],
    );
}

#[test]
fn win32_read64() {
    let data = hex(
        "FF FF FF FF FF FF FF FF 00 00 C0 A0 26 59 41 31 \
         06 00 C0 A0 26 59 41 31 02 00 C0 A0 26 59 41 31 \
         FF FF FF BF 26 59 41 31 FF FF FF FF FF FF FF FF \
         02 00 C0 A0 26 59 41 31 07 00 C0 A0 26 59 41 31",
    );
    let locs = [0x8, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40];
    let got = read_all(&data, Bitness::Bit64, 0x3141_5926_A000_0000, &locs, 0x10, 0x38, 0x00C0_0000);
    assert_eq!(got, vec![r(0x10, 6), r(0x18, 2), r(0x30, 2)]);
}

#[test]
fn win32_read_fail() {
    let data = vec![0xFFu8; 32];
    let try_make = |bitness: Bitness, locs: &[u32], lo: u32, hi: u32| -> bool {
        let addr = AbsoluteAddress::new(bitness, 0xA000_0000).unwrap();
        Abs32RvaExtractorWin32::new(&data, addr, locs, lo, hi).is_ok()
    };
    let b32 = Bitness::Bit32;
    assert!(try_make(b32, &[8, 24], 0, 32));
    assert!(!try_make(b32, &[4, 24], 32, 0));
    assert!(try_make(b32, &[8, 24], 0, 12));
    assert!(try_make(b32, &[8, 24], 0, 28));
    assert!(try_make(b32, &[8, 24], 8, 32));
    assert!(try_make(b32, &[8, 24], 24, 32));
    assert!(!try_make(b32, &[8, 24], 0, 11));
    assert!(!try_make(b32, &[8, 24], 26, 32));
    assert!(try_make(b32, &[8, 24], 12, 24));
    let b64 = Bitness::Bit64;
    assert!(try_make(b64, &[6, 22], 0, 32));
    assert!(!try_make(b64, &[], 32, 31));
    assert!(try_make(b64, &[6, 22], 0, 14));
    assert!(try_make(b64, &[6, 22], 0, 30));
    assert!(try_make(b64, &[6, 22], 6, 32));
    assert!(try_make(b64, &[6, 22], 22, 32));
    assert!(!try_make(b64, &[6, 22], 0, 29));
    assert!(!try_make(b64, &[6, 22], 7, 32));
    assert!(try_make(b64, &[6, 22], 14, 20));
    assert!(try_make(b64, &[16], 16, 24));
    assert!(!try_make(b64, &[16], 18, 18));
}

#[test]
fn win32_write32() {
    let mut data = vec![0xFFu8; 0x30];
    let addr = AbsoluteAddress::new(Bitness::Bit32, 0xA000_0000).unwrap();
    let tr = shift_translator(data.len(), 0x00C0_0000);
    let mut w = Abs32WriterWin32::new(addr, tr);
    for (l, t) in [(0x02, 0x10), (0x0B, 0x21), (0x16, 0x10), (0x2C, 0x00)] {
        w.put_next(&mut data, r(l, t));
    }
    for (l, t) in [(0x2D, 0x20), (0x8000_0000, 0x20), (0xFFFF_FFFF, 0x20), (0x1C, 0x1111), (0x10, 0xFFFF_FF00)] {
        w.put_next(&mut data, r(l, t));
    }
    let exp = hex(
        "FF FF 10 00 C0 A0 FF FF FF FF FF 21 00 C0 A0 FF \
         FF FF FF FF FF FF 10 00 C0 A0 FF FF FF FF FF FF \
         FF FF FF FF FF FF FF FF FF FF FF FF 00 00 C0 A0",
    );
    assert_eq!(data, exp);
}

#[test]
fn win32_write64() {
    let mut data = vec![0xFFu8; 0x30];
    let addr = AbsoluteAddress::new(Bitness::Bit64, 0x3141_5926_A000_0000).unwrap();
    let tr = shift_translator(data.len(), 0x00C0_0000);
    let mut w = Abs32WriterWin32::new(addr, tr);
    for (l, t) in [(0x02, 0x10), (0x0B, 0x21), (0x16, 0x10), (0x28, 0x00)] {
        w.put_next(&mut data, r(l, t));
    }
    for (l, t) in [(0x29, 0x20), (0x8000_0000, 0x20), (0xFFFF_FFFF, 0x20), (0x1C, 0x1111), (0x10, 0xFFFF_FF00)] {
        w.put_next(&mut data, r(l, t));
    }
    let exp = hex(
        "FF FF 10 00 C0 A0 26 59 41 31 FF 21 00 C0 A0 26 \
         59 41 31 FF FF FF 10 00 C0 A0 26 59 41 31 FF FF \
         FF FF FF FF FF FF FF FF 00 00 C0 A0 26 59 41 31",
    );
    assert_eq!(data, exp);
}

#[test]
fn remove_untranslatable() {
    let mut translator = AddressTranslator::new();
    let st = translator.initialize(vec![u(0x04, 0x28, 0x1A00, 0x28), u(0x30, 0x30, 0x3A00, 0x600)]);
    assert!(st == S::Success);
    let data = hex(
        "FF FF FF FF  0B 3A CD 2B  00 00 00  04 3A CD 2B  00 \
         FC 3F CD 2B  14 1A CD 2B  44 00 00 00  CC 00 00 00 \
         00 00 55 00  00 00  1E 1A CD 2B  00 99  FF FF FF FF \
         10 3A CD 2B  22 00 00 00  00 00 00 11  00 00 00 00 \
         66 00 00 00  28 1A CD 2B  00 00 CD 2B  27 1A CD 2B \
         FF 39 CD 2B  00 00 00 00  18 1A CD 2B  00 00 00 00 \
         FF FF FF FF  FF FF FF FF",
    );
    let mut locations = vec![0x04, 0x0B, 0x10, 0x14, 0x26, 0x30, 0x44, 0x48, 0x4C, 0x50, 0x54, 0x58];
    let exp = vec![0x04, 0x0B, 0x10, 0x14, 0x26, 0x30, 0x4C, 0x58];
    let addr = AbsoluteAddress::new(Bitness::Bit32, 0x2BCD_0000).unwrap();
    let removed = remove_untranslatable_abs32(&data, addr, &translator, &mut locations).unwrap();
    assert_eq!(removed, 4);
    assert_eq!(locations, exp);
}

#[test]
fn remove_overlapping() {
    let run = |width: u32, exp: &[u32], locs: &[u32]| {
        let mut l = locs.to_vec();
        let removed = remove_overlapping_abs32_locations(width, &mut l);
        assert_eq!(removed, locs.len() - exp.len(), "{locs:?}");
        assert_eq!(l, exp, "{locs:?}");
    };
    run(4, &[], &[]);
    run(4, &[4], &[4]);
    run(4, &[4, 10], &[4, 10]);
    run(4, &[4, 8], &[4, 8]);
    run(4, &[4], &[4, 7]);
    run(4, &[4], &[4, 4]);
    run(4, &[4, 8], &[4, 7, 8]);
    run(4, &[4, 10], &[4, 7, 10]);
    run(4, &[4, 9], &[4, 9, 10]);
    run(4, &[3], &[3, 5, 6]);
    run(4, &[3, 7], &[3, 4, 5, 6, 7, 8, 9, 10]);
    run(4, &[3, 7, 11], &[3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    run(4, &[4, 8, 12], &[4, 6, 8, 10, 12]);
    run(4, &[4, 8, 12, 16], &[4, 8, 12, 16]);
    run(4, &[4, 8, 12], &[4, 8, 9, 12]);
    run(4, &[4], &[4, 4, 4, 4, 4, 4]);
    run(4, &[3], &[3, 4, 4, 4, 5, 5]);
    run(4, &[3, 7], &[3, 4, 4, 4, 7, 7, 8]);
    run(4, &[10, 20, 30, 40], &[10, 20, 22, 22, 30, 40]);
    run(4, &[1000000, 1000004], &[1000000, 1000004]);
    run(4, &[1000000], &[1000000, 1000002]);

    run(8, &[], &[]);
    run(8, &[4], &[4]);
    run(8, &[4, 20], &[4, 20]);
    run(8, &[4, 12], &[4, 12]);
    run(8, &[4], &[4, 11]);
    run(8, &[4], &[4, 5]);
    run(8, &[4], &[4, 4]);
    run(8, &[4, 12, 20], &[4, 12, 20]);
    run(8, &[1, 9, 17], &[1, 9, 17]);
    run(8, &[1, 17], &[1, 8, 17]);
    run(8, &[1, 10], &[1, 10, 17]);
    run(8, &[3, 11], &[3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    run(8, &[4, 12], &[4, 6, 8, 10, 12]);
    run(8, &[4, 12], &[4, 12, 16]);
    run(8, &[4, 12, 20, 28], &[4, 12, 20, 28]);
    run(8, &[4], &[4, 4, 4, 4, 5, 5]);
    run(8, &[3, 11], &[3, 4, 4, 4, 11, 11, 12]);
    run(8, &[10, 20, 30, 40], &[10, 20, 22, 22, 30, 40]);
    run(8, &[1000000, 1000008], &[1000000, 1000008]);
    run(8, &[1000000], &[1000000, 1000004]);
}
