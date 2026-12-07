//! Ports of the unit tests of the former unverified `rel32_finder_arm.rs` /
//! `rel32_utils_arm.rs` (derived from `rel32_finder_unittest.cc` and
//! `rel32_utils_unittest.cc`) running against the Verus-verified
//! `zucchini_verified::arm::{rel32_finder, rel32_utils}`.

use zucchini_verified::arm::rel32_finder::{ArmFinderMode, Rel32FinderArm};
use zucchini_verified::arm::rel32_utils as vu;
use zucchini_verified::arm::utils::ArmAddrType as T;
use zucchini_verified::disasm_model::Reference as VRef;
use zucchini_verified::pe::address_translator as vt;
use zucchini_verified::pe::rel32_finder::Abs32GapFinder as VGap;

type Found = (u32, u32, &'static str);

fn v_name(t: Option<T>) -> &'static str {
    match t {
        Some(T::A24) => "A24",
        Some(T::T8) => "T8",
        Some(T::T11) => "T11",
        Some(T::T20) => "T20",
        Some(T::T24) => "T24",
        Some(T::Immd14) => "Immd14",
        Some(T::Immd19) => "Immd19",
        Some(T::Immd26) => "Immd26",
        None => "None",
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    A32,
    T32,
    A64,
}

fn vmode(m: Mode) -> ArmFinderMode {
    match m {
        Mode::A32 => ArmFinderMode::AArch32Arm,
        Mode::T32 => ArmFinderMode::AArch32Thumb2,
        Mode::A64 => ArmFinderMode::AArch64,
    }
}
fn ver_extract(
    image: &[u8],
    tr: &vt::AddressTranslator,
    abs32: &[u32],
    width: usize,
    mode: Mode,
    lo: usize,
    hi: usize,
) -> Vec<Found> {
    let mut out = Vec::new();
    let mut f = Rel32FinderArm::new(vmode(mode));
    let mut gaps = VGap::new(lo, hi, abs32, width);
    while gaps.find_next() {
        f.set_region(gaps.gap_lo, gaps.gap_hi);
        while f.find_next(image, tr) {
            let r = f.rel32;
            out.push((r.location, r.target_rva, v_name(r.addr_type)));
            f.accept();
        }
    }
    out
}

// ---------------------------------------------------------------------------
// The port's unit-test expectations (rel32_finder_arm.rs / rel32_utils_arm.rs)
// ---------------------------------------------------------------------------

fn trivial(size: usize) -> vt::AddressTranslator {
    let mut t = vt::AddressTranslator::new();
    let s = size as u32;
    assert!(t.initialize(vec![vt::Unit { offset_begin: 0, offset_size: s, rva_begin: 0, rva_size: s }]) == vt::TranslatorStatus::Success);
    t
}

fn translator(image_size: u32, rva_begin: u32) -> vt::AddressTranslator {
    let mut t = vt::AddressTranslator::new();
    let st = t.initialize(vec![vt::Unit { offset_begin: 0, offset_size: image_size, rva_begin, rva_size: image_size }]);
    assert!(st == vt::TranslatorStatus::Success);
    t
}

fn run_finder(data: &[u8], abs32: &[u32], width: usize, mode: Mode) -> Vec<Found> {
    ver_extract(data, &trivial(data.len()), abs32, width, mode, 0, data.len())
}

#[rustfmt::skip]
const DATA_A32: [u8; 0x1C] = [
    0x00, 0x01, 0x02, 0xEA, 0x00, 0x01, 0x02, 0xEA, 0x00, 0x01, 0x02, 0xEA, 0x00, 0x01, 0x02, 0xEA,
    0x00, 0x01, 0x02, 0xEA, 0x00, 0x01, 0x02, 0xEA, 0x00, 0x01, 0x02, 0xEA,
];

#[test]
fn unit_finder_a32() {
    let e = |l: u32, t: u32| (l, t, "A24");
    assert_eq!(
        vec![e(0, 0x80408), e(4, 0x8040C), e(8, 0x80410), e(0xC, 0x80414), e(0x10, 0x80418), e(0x14, 0x8041C), e(0x18, 0x80420)],
        run_finder(&DATA_A32, &[], 4, Mode::A32)
    );
    assert_eq!(vec![e(0, 0x80408), e(0xC, 0x80414), e(0x18, 0x80420)], run_finder(&DATA_A32, &[0x6, 0x13], 4, Mode::A32));
}

#[rustfmt::skip]
const DATA_T32: [u8; 0x3C] = [
    0x00, 0xDE, 0x00, 0xDE, 0x00, 0xDE, 0x00, 0xDE,
    0x00, 0xE0, 0x00, 0xE0, 0x00, 0xE0, 0x00, 0xE0,
    0x00, 0xF0, 0x00, 0x80, 0x00, 0xF0, 0x00, 0x80, 0x00, 0xF0, 0x00, 0x80, 0x00, 0xF0, 0x00, 0x80,
    0x00, 0xF0, 0x00, 0xB8, 0x00, 0xF0, 0x00, 0xB8,
    0xFE, 0xDE,
    0x00, 0xF0, 0x00, 0xF8,
    0x00, 0xF0, 0x00, 0xE8,
    0x00, 0x0B,
    0x00, 0xF0, 0x00, 0xE8,
    0x00, 0xF0, 0x00, 0xB8,
];

#[test]
fn unit_finder_t32() {
    let r = |l: u32, t: u32, n: &'static str| (l, t, n);
    let expected = vec![
        r(0x00, 0x04, "T8"), r(0x02, 0x06, "T8"), r(0x04, 0x08, "T8"), r(0x06, 0x0A, "T8"),
        r(0x08, 0x0C, "T11"), r(0x0A, 0x0E, "T11"), r(0x0C, 0x10, "T11"), r(0x0E, 0x12, "T11"),
        r(0x10, 0x14, "T20"), r(0x14, 0x18, "T20"), r(0x18, 0x1C, "T20"), r(0x1C, 0x20, "T20"),
        r(0x20, 0x24, "T24"), r(0x24, 0x28, "T24"), r(0x28, 0x28, "T8"), r(0x2A, 0x2E, "T24"),
        r(0x2E, 0x30, "T24"), r(0x34, 0x38, "T24"), r(0x38, 0x3C, "T24"),
    ];
    assert_eq!(expected, run_finder(&DATA_T32, &[], 4, Mode::T32));
    let expected = vec![
        r(0x00, 0x04, "T8"), r(0x02, 0x06, "T8"), r(0x0A, 0x0E, "T11"), r(0x0C, 0x10, "T11"),
        r(0x14, 0x18, "T20"), r(0x1C, 0x20, "T20"), r(0x20, 0x24, "T24"), r(0x34, 0x38, "T24"),
        r(0x38, 0x3C, "T24"),
    ];
    assert_eq!(expected, run_finder(&DATA_T32, &[0x05, 0x0E, 0x18, 0x27], 4, Mode::T32));
}

#[rustfmt::skip]
const DATA_A64: [u8; 0x28] = [
    0x0E, 0x00, 0x00, 0x36, 0x0E, 0x00, 0x00, 0x36, 0x0E, 0x00, 0x00, 0x36,
    0x0E, 0x00, 0x00, 0x54, 0x0E, 0x00, 0x00, 0x54, 0x0E, 0x00, 0x00, 0x54,
    0x00, 0x00, 0x00, 0x94, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x94, 0x00, 0x00, 0x00, 0x14,
];

#[test]
fn unit_finder_a64() {
    let r = |l: u32, n: &'static str| (l, l, n);
    assert_eq!(
        vec![r(0, "Immd14"), r(4, "Immd14"), r(8, "Immd14"), r(0xC, "Immd19"), r(0x10, "Immd19"), r(0x14, "Immd19"),
             r(0x18, "Immd26"), r(0x1C, "Immd26"), r(0x20, "Immd26"), r(0x24, "Immd26")],
        run_finder(&DATA_A64, &[], 8, Mode::A64)
    );
    assert_eq!(
        vec![r(0, "Immd14"), r(0x10, "Immd19"), r(0x1C, "Immd26"), r(0x20, "Immd26"), r(0x24, "Immd26")],
        run_finder(&DATA_A64, &[0x07, 0x14], 8, Mode::A64)
    );
}

#[test]
fn unit_empty_and_tiny_regions() {
    let tr = trivial(DATA_A64.len());
    let mut f = Rel32FinderArm::new(ArmFinderMode::AArch64);
    f.set_region(1, 4);
    assert!(!f.find_next(&DATA_A64, &tr));
    assert!(f.rel32.addr_type.is_none());
    f.set_region(0x20, 0x1000);
    assert!(f.find_next(&DATA_A64, &tr));
    assert_eq!(f.rel32.location, 0x20);
    f.set_region(0x1000, 0x2000);
    assert!(!f.find_next(&DATA_A64, &tr));
    let mut f = Rel32FinderArm::new(ArmFinderMode::AArch32Thumb2);
    f.set_region(0x3B, 0x3C);
    assert!(!f.find_next(&DATA_T32, &tr));
}

fn r(l: u32, t: u32) -> VRef {
    VRef { location: l, target: t }
}

fn check_reader(t: T, expected: &[VRef], tr: &vt::AddressTranslator, bytes: &[u8], locs: &[u32], lo: u32, hi: u32) {
    let mut rd = vu::Rel32ReaderArm::new(t, bytes, lo, hi, locs, tr);
    for e in expected {
        assert_eq!(Some(*e), rd.get_next());
    }
    assert_eq!(None, rd.get_next());
}

#[test]
fn unit_reader_aarch32() {
    let tr = translator(0x0010_0000, 0x0003_0000);
    #[rustfmt::skip]
    let bytes: Vec<u8> = vec![
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0x00, 0x00, 0x00, 0xEA, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xEB, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFC, 0xFF, 0xFF, 0xEB, 0xF8, 0xFF, 0xFF, 0xEA,
    ];
    let locs = [0x08, 0x10, 0x18, 0x1C];
    check_reader(T::A24, &[r(8, 0x10), r(0x10, 0x14), r(0x18, 0x10), r(0x1C, 4)], &tr, &bytes, &locs, 0, 0x20);
    check_reader(T::A24, &[r(8, 0x10), r(0x10, 0x14), r(0x18, 0x10)], &tr, &bytes, &locs, 0, 0x1C);
    check_reader(T::A24, &[r(0x10, 0x14)], &tr, &bytes, &locs, 0x0C, 0x18);
    check_reader(T::A24, &[], &tr, &bytes, &[0x1E, 0x100], 0, 0x200);
}

fn put(t: T, tr: &vt::AddressTranslator, bytes: &mut [u8], rf: VRef) {
    let mut w = vu::Rel32WriterArm::new(t, tr.clone_translator());
    w.put_next(bytes, rf).unwrap();
}

#[test]
fn unit_writer_aarch32_easy() {
    let tr = translator(0x0010_0000, 0x0003_0000);
    #[rustfmt::skip]
    let mut bytes: Vec<u8> = vec![
        0xFF, 0xFF, 0x01, 0xDE, 0xFF, 0xFF, 0xFF, 0xFF,
        0x01, 0xE0, 0xFF, 0xFF, 0x80, 0xF3, 0x00, 0x80,
    ];
    put(T::T8, &tr, &mut bytes, r(2, 4));
    assert_eq!(&bytes[2..4], &[0xFF, 0xDE]);
    put(T::T8, &tr, &mut bytes, r(2, 0x0A));
    assert_eq!(&bytes[2..4], &[0x02, 0xDE]);
    put(T::T11, &tr, &mut bytes, r(8, 8));
    assert_eq!(&bytes[8..10], &[0xFE, 0xE7]);
    put(T::T11, &tr, &mut bytes, r(8, 0x10));
    assert_eq!(&bytes[8..10], &[0x02, 0xE0]);
    put(T::T20, &tr, &mut bytes, r(0x0C, 0x0A));
    assert_eq!(&bytes[0x0C..0x10], &[0xBF, 0xF7, 0xFD, 0xAF]);
    put(T::T20, &tr, &mut bytes, r(0x0C, 0x10));
    assert_eq!(&bytes[0x0C..0x10], &[0x80, 0xF3, 0x00, 0x80]);
}

#[test]
fn unit_writer_aarch32_hard() {
    let tr = translator(0x1000_0000, 0x0C03_0000);
    #[rustfmt::skip]
    let mut bytes: Vec<u8> = vec![
        0xFF, 0xFF, 0x00, 0xF0, 0x00, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF,
        0x00, 0xF0, 0x7A, 0xE8, 0xFF, 0xFF, 0x00, 0xF0, 0x7A, 0xE8,
    ];
    put(T::T24, &tr, &mut bytes, r(2, 0));
    assert_eq!(&bytes[2..6], &[0xFF, 0xF7, 0xFD, 0xBF]);
    put(T::T24, &tr, &mut bytes, r(2, 8));
    assert_eq!(&bytes[2..6], &[0x00, 0xF0, 0x01, 0xB8]);
    put(T::T24, &tr, &mut bytes, r(0x0A, 0x10));
    assert_eq!(&bytes[0x0A..0x0E], &[0x00, 0xF0, 0x02, 0xE8]);
    put(T::T24, &tr, &mut bytes, r(0x0A, 0x100));
    assert_eq!(&bytes[0x0A..0x0E], &[0x00, 0xF0, 0x7A, 0xE8]);
    put(T::T24, &tr, &mut bytes, r(0x0A, 0));
    assert_eq!(&bytes[0x0A..0x0E], &[0xFF, 0xF7, 0xFA, 0xEF]);
    put(T::T24, &tr, &mut bytes, r(0x10, 0x10));
    assert_eq!(&bytes[0x10..0x14], &[0xFF, 0xF7, 0xFE, 0xEF]);
    put(T::T24, &tr, &mut bytes, r(0x10, 0x108));
    assert_eq!(&bytes[0x10..0x14], &[0x00, 0xF0, 0x7A, 0xE8]);
}

#[test]
fn unit_switch_to_thumb2() {
    let tr = translator(0x1000_0000, 0x0803_0000);
    let mut bytes: Vec<u8> = vec![0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFA];
    put(T::A24, &tr, &mut bytes, r(4, 0x100));
    assert_eq!(&bytes[4..8], &[0x3D, 0x00, 0x00, 0xFA]);
    put(T::A24, &tr, &mut bytes, r(4, 0x52));
    assert_eq!(&bytes[4..8], &[0x11, 0x00, 0x00, 0xFB]);
    put(T::A24, &tr, &mut bytes, r(4, 0x0C));
    assert_eq!(&bytes[4..8], &[0x00, 0x00, 0x00, 0xFA]);
}

#[test]
fn unit_writer_rejection_and_bounds() {
    let tr = translator(0x100, 0);
    let mut bytes = vec![0x00, 0x00, 0x00, 0xEA, 0, 0, 0, 0];
    let mut w = vu::Rel32WriterArm::new(T::A24, tr.clone_translator());
    assert!(matches!(w.put_next_checked(&mut bytes, r(0, 6)), Ok(false)));
    assert_eq!(&bytes[..4], &[0x00, 0x00, 0x00, 0xEA]);
    assert!(matches!(w.put_next_checked(&mut bytes, r(0, 0x10)), Ok(true)));
    assert!(w.put_next(&mut bytes, r(6, 0x10)).is_err());
}

fn check_copy(t: T, exp_1_to_2: &[u8], exp_2_to_1: &[u8], b1: &[u8], b2: &[u8]) {
    let run = |exp: &[u8], input: &[u8], out: &[u8]| {
        let mut out = out.to_vec();
        if exp.is_empty() {
            assert!(!vu::arm_copy_disp(t, input, 0, &mut out, 0));
        } else {
            assert!(vu::arm_copy_disp(t, input, 0, &mut out, 0));
            assert_eq!(exp, &out[..]);
        }
    };
    run(exp_1_to_2, b1, b2);
    run(exp_2_to_1, b2, b1);
}

#[test]
fn unit_copy_disp() {
    let fail: [u8; 0] = [];
    check_copy(T::A24, &[0x12, 0x34, 0x56, 0xEB], &[0xA0, 0xC0, 0x0E, 0x2A], &[0x12, 0x34, 0x56, 0x2A], &[0xA0, 0xC0, 0x0E, 0xEB]);
    check_copy(T::T8, &[0x12, 0xD5], &[0xAB, 0xD8], &[0x12, 0xD8], &[0xAB, 0xD5]);
    check_copy(T::T11, &[0xF5, 0xE0], &[0x12, 0xE7], &[0xF5, 0xE0], &[0x12, 0xE7]);
    check_copy(T::T8, &fail, &fail, &[0xF5, 0xE0], &[0x12, 0xE7]);
    check_copy(T::T20, &[0x41, 0xF2, 0xA5, 0x88], &[0x04, 0xF3, 0x3C, 0xA2], &[0x01, 0xF3, 0xA5, 0x88], &[0x44, 0xF2, 0x3C, 0xA2]);
    check_copy(T::T20, &[0x7F, 0xF6, 0xFF, 0xAF], &[0x00, 0xF3, 0x00, 0x80], &[0x3F, 0xF7, 0xFF, 0xAF], &[0x40, 0xF2, 0x00, 0x80]);
    check_copy(T::A24, &fail, &fail, &[0x41, 0xF2, 0xA5, 0x88], &[0x84, 0xF3, 0x3C, 0xA2]);
    check_copy(T::T24, &[0xFF, 0xF7, 0xFF, 0xFF], &[0x00, 0xF0, 0x00, 0x90], &[0xFF, 0xF7, 0xFF, 0xBF], &[0x00, 0xF0, 0x00, 0xD0]);
    check_copy(T::T24, &fail, &[0x00, 0xF0, 0x00, 0x90], &[0xFF, 0xF7, 0xFF, 0xBF], &[0x00, 0xF0, 0x00, 0xC0]);
    check_copy(T::T24, &[0xFF, 0xF7, 0xFE, 0xEF], &[0x00, 0xF0, 0x00, 0x90], &[0xFF, 0xF7, 0xFE, 0xBF], &[0x00, 0xF0, 0x00, 0xC0]);
    check_copy(T::Immd26, &[0x12, 0x34, 0x56, 0x94], &[0xA1, 0xC0, 0x0E, 0x17], &[0x12, 0x34, 0x56, 0x14], &[0xA1, 0xC0, 0x0E, 0x97]);
    check_copy(T::Immd19, &[0x24, 0x12, 0x34, 0x54], &[0xD7, 0xA5, 0xFC, 0xB4], &[0x37, 0x12, 0x34, 0xB4], &[0xC4, 0xA5, 0xFC, 0x54]);
    check_copy(T::Immd14, &[0x00, 0x00, 0x00, 0x36], &[0xFF, 0xFF, 0xFF, 0xB7], &[0x1F, 0x00, 0xF8, 0xB7], &[0xE0, 0xFF, 0x07, 0x36]);
    check_copy(T::Immd26, &fail, &fail, &[0x1F, 0x00, 0xF8, 0xB7], &[0xE0, 0xFF, 0x07, 0x36]);
}

#[test]
fn unit_reader_writer_aarch64() {
    let tr = translator(0x0010_0000, 0x0003_0000);
    #[rustfmt::skip]
    let bytes: Vec<u8> = vec![
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0x02, 0x00, 0x00, 0x14, 0xFF, 0xFF, 0xFF, 0xFF,
        0x25, 0x00, 0x00, 0x35, 0xFF, 0xFF, 0xFF, 0xFF,
        0xCA, 0xFF, 0xFF, 0x54, 0x4C, 0xFF, 0x8F, 0x36,
    ];
    check_reader(T::Immd26, &[r(8, 0x10)], &tr, &bytes, &[8], 0, 0x20);
    check_reader(T::Immd19, &[r(0x10, 0x14), r(0x18, 0x10)], &tr, &bytes, &[0x10, 0x18], 0, 0x20);
    check_reader(T::Immd14, &[r(0x1C, 4)], &tr, &bytes, &[0x1C], 0, 0x20);
    let mut bytes = bytes;
    put(T::Immd26, &tr, &mut bytes, r(8, 0));
    assert_eq!(&bytes[8..12], &[0xFE, 0xFF, 0xFF, 0x17]);
    put(T::Immd19, &tr, &mut bytes, r(0x10, 0));
    assert_eq!(&bytes[0x10..0x14], &[0x85, 0xFF, 0xFF, 0x35]);
    put(T::Immd19, &tr, &mut bytes, r(0x18, 0x1C));
    assert_eq!(&bytes[0x18..0x1C], &[0x2A, 0x00, 0x00, 0x54]);
    put(T::Immd14, &tr, &mut bytes, r(0x1C, 0x10));
    assert_eq!(&bytes[0x1C..0x20], &[0xAC, 0xFF, 0x8F, 0x36]);
}

#[test]
fn unit_mixer() {
    let old = [0x12u8, 0x34, 0x56, 0x2A, 0, 0, 0, 0];
    let new = [0xA0u8, 0xC0, 0x0E, 0xEB, 0, 0, 0, 0];
    let m = vu::Rel32MixerArm::new(T::A24, &old, &new);
    let bytes = |x: Result<vu::MixedReference, _>| x.map(|m| m.bytes[..m.len].to_vec()).ok();
    assert_eq!(Some(vec![0x12, 0x34, 0x56, 0xEB]), bytes(m.mix(0, 0)));
    assert_eq!(Some(vec![0xA0, 0xC0, 0x0E, 0xEB]), bytes(m.mix(4, 0)));
    let old16 = [0xF5u8, 0xE0];
    let new16 = [0x12u8, 0xE7];
    let m16 = vu::Rel32MixerArm::new(T::T11, &old16, &new16);
    assert_eq!(Some(vec![0xF5, 0xE0]), bytes(m16.mix(0, 0)));
    assert!(m16.mix(1, 0).is_err());
    assert!(m16.mix(0, 1).is_err());
    assert!(m.mix(0, u32::MAX).is_err());
    let old_b = [0xFFu8, 0xF7, 0xFF, 0xBF];
    let new_blx = [0x00u8, 0xF0, 0x00, 0xC0];
    let m24 = vu::Rel32MixerArm::new(T::T24, &old_b, &new_blx);
    assert_eq!(Some(new_blx.to_vec()), bytes(m24.mix(0, 0)));
}

/// Port of `prop_writer_reader_roundtrip`: a successful write is read back.
#[test]
fn unit_prop_writer_reader_roundtrip() {
    let tr = translator(0x1_0000, 0x0010_0000);
    let mut s = 77u64 | 1;
    let mut next = move || {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        (s.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as u32
    };
    let mut ok = 0;
    for _ in 0..20_000 {
        let loc = (next() % 0x3000) & !3;
        let tgt = (next() % 0x1_0000) & !3;
        let mut img = vec![0u8; 0x1_0000];
        // BL (A24) with cond AL and a random payload.
        let code = 0xEB00_0000 | (next() & 0xFF_FFFF);
        img[loc as usize..loc as usize + 4].copy_from_slice(&code.to_le_bytes());
        let mut w = vu::Rel32WriterArm::new(T::A24, tr.clone_translator());
        if w.put_next_checked(&mut img, VRef { location: loc, target: tgt }).unwrap() {
            ok += 1;
            let locs = [loc];
            let mut rd = vu::Rel32ReaderArm::new(T::A24, &img, 0, 0x1_0000, &locs, &tr);
            assert_eq!(Some(VRef { location: loc, target: tgt }), rd.get_next());
        }
    }
    assert!(ok > 1000);
}
