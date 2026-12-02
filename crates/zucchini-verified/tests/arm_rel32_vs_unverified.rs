//! Differential tests of `zucchini_verified::arm::{rel32_finder, rel32_utils}`
//! against the unverified port: finders (AArch32 ARM / Thumb2, AArch64) on random
//! byte regions and on the `.text` of the ARM ELF fixtures (skipped when
//! `ZUCCHINI_ELF_TESTDATA` is unset), with and without abs32 gaps; readers,
//! writers, `arm_copy_disp` and the mixer on random references.

mod arm_common;

use arm_common::*;
use zucchini::disasm::arm_utils as pa;
use zucchini::disasm::rel32_finder as pf;
use zucchini::disasm::rel32_finder_arm as pfa;
use zucchini::disasm::rel32_utils_arm as pu;
use zucchini::disasm::rel32_utils_arm::ReferenceMixer;
use zucchini::types::Reference as PRef;
use zucchini_verified::arm::rel32_finder::{ArmFinderMode, Rel32FinderArm};
use zucchini_verified::arm::rel32_utils as vu;
use zucchini_verified::arm::utils::ArmAddrType as T;
use zucchini_verified::disasm_model::Reference as VRef;
use zucchini_verified::pe::address_translator as vt;
use zucchini_verified::pe::rel32_finder::Abs32GapFinder as VGap;

type Found = (u32, u32, &'static str);

fn p32_name(t: pa::AArch32AddrType) -> &'static str {
    match t {
        pa::AArch32AddrType::A24 => "A24",
        pa::AArch32AddrType::T8 => "T8",
        pa::AArch32AddrType::T11 => "T11",
        pa::AArch32AddrType::T20 => "T20",
        pa::AArch32AddrType::T24 => "T24",
        pa::AArch32AddrType::None => "None",
    }
}
fn p64_name(t: pa::AArch64AddrType) -> &'static str {
    match t {
        pa::AArch64AddrType::Immd14 => "Immd14",
        pa::AArch64AddrType::Immd19 => "Immd19",
        pa::AArch64AddrType::Immd26 => "Immd26",
        pa::AArch64AddrType::None => "None",
    }
}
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
const MODES: [Mode; 3] = [Mode::A32, Mode::T32, Mode::A64];

fn vmode(m: Mode) -> ArmFinderMode {
    match m {
        Mode::A32 => ArmFinderMode::AArch32Arm,
        Mode::T32 => ArmFinderMode::AArch32Thumb2,
        Mode::A64 => ArmFinderMode::AArch64,
    }
}

/// Port: nested abs32-gap / finder loops over `[lo, hi)`.
fn port_extract(
    image: &[u8],
    tr: &zucchini::disasm::address_translator::AddressTranslator,
    abs32: &[u32],
    width: usize,
    mode: Mode,
    lo: usize,
    hi: usize,
) -> Vec<Found> {
    let mut out = Vec::new();
    macro_rules! run {
        ($f:expr, $name:ident) => {{
            let mut f = $f;
            let mut gaps = pf::Abs32GapFinder::new((lo, hi), abs32, width);
            while gaps.find_next() {
                f.set_region(gaps.gap());
                while f.find_next() {
                    let r = f.rel32();
                    out.push((r.location, r.target_rva, $name(r.addr_type)));
                    f.accept();
                }
            }
        }};
    }
    match mode {
        Mode::A32 => run!(pfa::Rel32FinderAArch32::new_aarch32(image, tr, false), p32_name),
        Mode::T32 => run!(pfa::Rel32FinderAArch32::new_aarch32(image, tr, true), p32_name),
        Mode::A64 => run!(pfa::Rel32FinderAArch64::new_aarch64(image, tr), p64_name),
    }
    out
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

/// Plain finder run over `[b, e)` (no gaps; `e` may exceed the image).
fn port_plain(image: &[u8], tr: &zucchini::disasm::address_translator::AddressTranslator, mode: Mode, b: usize, e: usize) -> Vec<Found> {
    let mut out = Vec::new();
    macro_rules! run {
        ($f:expr, $name:ident) => {{
            let mut f = $f;
            f.set_region((b, e));
            while f.find_next() {
                let r = f.rel32();
                out.push((r.location, r.target_rva, $name(r.addr_type)));
                f.accept();
            }
            let r = f.rel32();
            out.push((r.location, r.target_rva, $name(r.addr_type)));
        }};
    }
    match mode {
        Mode::A32 => run!(pfa::Rel32FinderAArch32::new_aarch32(image, tr, false), p32_name),
        Mode::T32 => run!(pfa::Rel32FinderAArch32::new_aarch32(image, tr, true), p32_name),
        Mode::A64 => run!(pfa::Rel32FinderAArch64::new_aarch64(image, tr), p64_name),
    }
    out
}

fn ver_plain(image: &[u8], tr: &vt::AddressTranslator, mode: Mode, b: usize, e: usize) -> Vec<Found> {
    let mut out = Vec::new();
    let mut f = Rel32FinderArm::new(vmode(mode));
    f.set_region(b, e);
    while f.find_next(image, tr) {
        let r = f.rel32;
        out.push((r.location, r.target_rva, v_name(r.addr_type)));
        f.accept();
    }
    let r = f.rel32;
    out.push((r.location, r.target_rva, v_name(r.addr_type)));
    out
}

/// Random image mixing random words with valid branch encodings of random types.
fn gen_image(rng: &mut Rng, size: usize, density: u64) -> Vec<u8> {
    let mut img = vec![0u8; size];
    for b in img.iter_mut() {
        *b = rng.u32() as u8;
    }
    let n = size / 2;
    for _ in 0..(n as u64 * density / 8) {
        let t = ALL[rng.below(8) as usize];
        let pos = rng.below(size as u64 + 1) as usize;
        let pos = if rng.below(2) == 0 { pos & !3 } else { pos & !1 };
        let c = gen_branch(rng, t);
        let mut tmp = img.clone();
        if p_store(t, &mut tmp, pos, c) {
            img = tmp;
        }
    }
    img
}

fn gen_branch(rng: &mut Rng, t: T) -> u32 {
    let r = rng.u32();
    let small = (rng.below(2) == 0) as u32;
    let r = if small == 1 { r & 0x00FF_00FF | (if rng.below(2) == 0 { 0xFF00_FF00 } else { 0 }) } else { r };
    match t {
        T::A24 => (r & 0xF0FF_FFFF) | 0x0A00_0000 | (rng.below(2) as u32) << 24 | if rng.below(8) == 0 { 0xF000_0000 } else { 0xE000_0000 },
        T::T8 => (r & 0x0FFF) | 0xD000,
        T::T11 => (r & 0x07FF) | 0xE000,
        T::T20 => (r & !0xF800_D000) | 0xF000_8000,
        T::T24 => (r & !0xF800_D000) | [0xF000_9000, 0xF000_D000, 0xF000_C000][rng.below(3) as usize],
        T::Immd14 => (r & !0x7F00_0000) | 0x3600_0000 | (rng.below(2) as u32) << 24 | (rng.below(2) as u32) << 31,
        T::Immd19 => match rng.below(3) {
            0 => (r & 0x00FF_FFEF) | 0x5400_0000,
            1 => (r & !0x7F00_0000) | 0x3400_0000 | (rng.below(2) as u32) << 24 | (rng.below(2) as u32) << 31,
            _ => (r & !0x7F00_0000) | 0x3500_0000,
        },
        T::Immd26 => (r & 0x03FF_FFFF) | 0x1400_0000 | (rng.below(2) as u32) << 31,
    }
}

fn gen_abs32(rng: &mut Rng, size: usize, width: usize) -> Vec<u32> {
    let mut locs = Vec::new();
    let mut pos = rng.below(24) as usize;
    let sparse = rng.below(4) != 0;
    while pos < size + 4 {
        if sparse && rng.below(3) != 0 {
            pos += rng.below(40) as usize + 1;
            continue;
        }
        locs.push(pos as u32);
        pos += width + rng.below(24) as usize;
    }
    locs
}

#[test]
fn finders_random() {
    let mut rng = Rng::new(0xFEED_FACE);
    let mut total = [0usize; 3];
    for iter in 0..4000 {
        let size = match rng.below(6) {
            0 => rng.below(12) as usize,
            1 => rng.below(64) as usize,
            _ => rng.below(700) as usize,
        };
        let dens = rng.below(9);
        let img = gen_image(&mut rng, size, dens);
        let (ptr, vtr) = simple_translators(&mut rng, size as u32);
        for (mi, &mode) in MODES.iter().enumerate() {
            let width = if mode == Mode::A64 { 8 } else { 4 };
            let abs32 = if iter % 3 == 0 { Vec::new() } else { gen_abs32(&mut rng, size, width) };
            // Whole image, and random sub-ranges inside the image.
            for k in 0..4 {
                let (lo, hi) = if k == 0 {
                    (0, size)
                } else {
                    let a = rng.below(size as u64 + 1) as usize;
                    let b = rng.below(size as u64 + 1) as usize;
                    (a.min(b), a.max(b))
                };
                let p = port_extract(&img, &ptr, &abs32, width, mode, lo, hi);
                let v = ver_extract(&img, &vtr, &abs32, width, mode, lo, hi);
                assert_eq!(p, v, "iter {iter} mode {mode:?} region {lo}..{hi}");
                total[mi] += p.len();
            }
            // Plain finder with arbitrary (possibly out-of-image) regions.
            for _ in 0..3 {
                let a = rng.below(size as u64 + 8) as usize;
                let b = a + rng.below(size as u64 + 16) as usize;
                let p = port_plain(&img, &ptr, mode, a, b);
                let v = ver_plain(&img, &vtr, mode, a, b);
                assert_eq!(p, v, "iter {iter} mode {mode:?} plain {a}..{b}");
            }
        }
    }
    eprintln!("random finder results: A32 {} T32 {} A64 {}", total[0], total[1], total[2]);
    assert!(total.iter().all(|&n| n > 5000));
}

#[test]
fn finders_elf_fixtures() {
    if std::env::var("ZUCCHINI_ELF_TESTDATA").is_err() {
        eprintln!("ZUCCHINI_ELF_TESTDATA is unset: skipping");
        return;
    }
    let mut rng = Rng::new(0xABCD);
    for name in ELF_FIXTURES {
        let image = elf_file(name).unwrap();
        let text = elf_text(&image).unwrap_or_else(|| panic!("{name}: no .text"));
        let (lo, hi) = (text.offset, text.offset + text.size);
        assert!(hi <= image.len());
        let (ptr, vtr) = translators(&[vt::Unit {
            offset_begin: text.offset as u32,
            offset_size: text.size as u32,
            rva_begin: text.addr,
            rva_size: text.size as u32,
        }]);
        // Abs32 gaps: sparse random locations inside .text.
        let mut abs8 = Vec::new();
        let mut pos = lo;
        while pos + 8 < hi {
            pos += 8 + rng.below(400) as usize;
            if pos + 8 < hi {
                abs8.push(pos as u32);
            }
        }
        for &mode in &MODES {
            let width = if mode == Mode::A64 { 8 } else { 4 };
            let abs: Vec<u32> = abs8.clone();
            for with_gaps in [false, true] {
                let a: &[u32] = if with_gaps { &abs } else { &[] };
                let p = port_extract(&image, &ptr, a, width, mode, lo, hi);
                let v = ver_extract(&image, &vtr, a, width, mode, lo, hi);
                assert_eq!(p.len(), v.len(), "{name} {mode:?} gaps={with_gaps}");
                assert_eq!(p, v, "{name} {mode:?} gaps={with_gaps}");
                eprintln!("{name} {mode:?} gaps={with_gaps}: {} references", p.len());
                assert!(!p.is_empty());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Readers, writers, copy_disp, mixer
// ---------------------------------------------------------------------------

/// Image filled with branch codes of type `t` at random aligned positions.
fn gen_typed_image(rng: &mut Rng, t: T, size: usize) -> (Vec<u8>, Vec<u32>) {
    let mut img: Vec<u8> = (0..size).map(|_| rng.u32() as u8).collect();
    let mut locs = Vec::new();
    let step = width(t);
    let mut pos = 0;
    while pos + step <= size {
        if rng.below(2) == 0 {
            let c = gen_branch(rng, t);
            assert!(p_store(t, &mut img, pos, if step == 2 { c & 0xFFFF } else { c }));
            locs.push(pos as u32);
        }
        pos += if rng.below(8) == 0 { step + 2 } else { step };
    }
    (img, locs)
}

fn port_reader_all(t: T, tr: &zucchini::disasm::address_translator::AddressTranslator, img: &[u8], locs: &[u32], lo: u32, hi: u32) -> Vec<(u32, u32)> {
    with_port!(t, TT => {
        let mut rd = pu::Rel32ReaderArm::<TT>::new(tr, img, locs, lo, hi);
        let mut v = Vec::new();
        while let Some(r) = rd.get_next() {
            v.push((r.location, r.target));
        }
        v
    })
}

fn ver_reader_all(t: T, tr: &vt::AddressTranslator, img: &[u8], locs: &[u32], lo: u32, hi: u32) -> Vec<(u32, u32)> {
    let mut rd = vu::Rel32ReaderArm::new(t, img, lo, hi, locs, tr);
    let mut v = Vec::new();
    while let Some(r) = rd.get_next() {
        assert!(r.location >= lo && r.location < hi, "reader stays in [lo, hi)");
        v.push((r.location, r.target));
    }
    v
}

#[test]
fn readers_random() {
    let mut rng = Rng::new(0x5EED);
    let mut total = 0;
    for _ in 0..1500 {
        for &t in ALL.iter() {
            let size = 8 + rng.below(300) as usize;
            let (img, mut locs) = gen_typed_image(&mut rng, t, size);
            // Add out-of-image locations at the end (sorted).
            if rng.below(3) == 0 {
                locs.push(size as u32 - 1);
                locs.push(size as u32 + rng.below(50) as u32);
            }
            let (ptr, vtr) = simple_translators(&mut rng, size as u32);
            let a = rng.below(size as u64 + 20) as u32;
            let b = rng.below(size as u64 + 20) as u32;
            let (lo, hi) = if rng.below(4) == 0 { (0, size as u32 + 100) } else { (a.min(b), a.max(b)) };
            let p = port_reader_all(t, &ptr, &img, &locs, lo, hi);
            let v = ver_reader_all(t, &vtr, &img, &locs, lo, hi);
            assert_eq!(p, v, "{t:?} lo={lo} hi={hi}");
            total += p.len();
        }
    }
    eprintln!("reader references: {total}");
    assert!(total > 2_000, "{total}");
}

fn port_put(t: T, tr: &zucchini::disasm::address_translator::AddressTranslator, img: &mut [u8], r: VRef) -> Result<bool, ()> {
    with_port!(t, TT => {
        let mut w = pu::Rel32WriterArm::<TT>::new(tr.clone());
        w.put_next_checked(img, PRef { location: r.location, target: r.target }).map_err(|_| ())
    })
}

#[test]
fn writers_random() {
    let mut rng = Rng::new(0xC0DE);
    let (mut ok, mut rej, mut err) = (0, 0, 0);
    for _ in 0..2500 {
        for &t in ALL.iter() {
            let size = 8 + rng.below(200) as usize;
            let (img, locs) = gen_typed_image(&mut rng, t, size);
            let (ptr, vtr) = simple_translators(&mut rng, size as u32);
            let mut a = img.clone();
            let mut b = img.clone();
            let mut w = vu::Rel32WriterArm::new(t, vtr.clone_translator());
            // Sequence of writes on the same image (stateless writer).
            for _ in 0..6 {
                let location = match rng.below(8) {
                    0 => rng.below(size as u64 + 6) as u32,
                    1 => u32::MAX - rng.below(3) as u32,
                    _ if locs.is_empty() => 0,
                    _ => locs[rng.below(locs.len() as u64) as usize],
                };
                let target = match rng.below(8) {
                    0 => 0xFFFF_FFFE,
                    1 => rng.below(size as u64 + 40) as u32,
                    _ => (rng.below(size as u64) as u32) & !(rng.below(4) as u32),
                };
                let r = VRef { location, target };
                let before = a.clone();
                let rv = w.put_next_checked(&mut a, r).map_err(|_| ());
                let rp = port_put(t, &ptr, &mut b, r);
                assert_eq!(rv, rp, "{t:?} {r:?}");
                assert_eq!(a, b, "{t:?} {r:?}");
                match rv {
                    Ok(true) => ok += 1,
                    Ok(false) => rej += 1,
                    Err(()) => err += 1,
                }
                // Only [location, location + width) may change.
                for j in 0..a.len() {
                    let l = location as usize;
                    if !(l <= j && j < l + width(t)) {
                        assert_eq!(a[j], before[j]);
                    }
                }
                if rv != Ok(true) {
                    assert_eq!(a, before);
                }
            }
        }
    }
    eprintln!("writer: {ok} written, {rej} rejected, {err} errors");
    assert!(ok > 5000 && rej > 1000 && err > 100);
}

fn port_copy(t: T, src: &[u8], si: usize, dst: &mut [u8], di: usize) -> bool {
    with_port!(t, TT => pu::arm_copy_disp::<TT>(src, si, dst, di))
}

#[test]
fn copy_disp_and_mixer_random() {
    let mut rng = Rng::new(0xD15B);
    let (mut copied, mut failed) = (0, 0);
    for _ in 0..3000 {
        for &t in ALL.iter() {
            let n1 = 4 + rng.below(40) as usize;
            let n2 = 4 + rng.below(40) as usize;
            // Source and destination: typed images (so copies often succeed),
            // sometimes cross-typed.
            let ts = if rng.below(10) == 0 { ALL[rng.below(8) as usize] } else { t };
            let td = if rng.below(10) == 0 { ALL[rng.below(8) as usize] } else { t };
            let (src, sl) = gen_typed_image(&mut rng, ts, n1);
            let (dst, dl) = gen_typed_image(&mut rng, td, n2);
            let si = if !sl.is_empty() && rng.below(4) != 0 { sl[rng.below(sl.len() as u64) as usize] as usize } else { rng.below(n1 as u64 + 3) as usize };
            let di = if !dl.is_empty() && rng.below(4) != 0 { dl[rng.below(dl.len() as u64) as usize] as usize } else { rng.below(n2 as u64 + 3) as usize };
            let mut a = dst.clone();
            let mut b = dst.clone();
            let ra = vu::arm_copy_disp(t, &src, si, &mut a, di);
            let rb = port_copy(t, &src, si, &mut b, di);
            assert_eq!(ra, rb, "copy {t:?} {si} {di}");
            assert_eq!(a, b);
            if ra {
                copied += 1;
            } else {
                failed += 1;
                assert_eq!(a, dst);
            }
            for j in 0..a.len() {
                if !(di <= j && j < di + width(t)) {
                    assert_eq!(a[j], dst[j]);
                }
            }

            // Mixer.
            let s_off = si as u32;
            let d_off = if rng.below(40) == 0 { u32::MAX - 1 } else { di as u32 };
            let pm = with_port!(t, TT => pu::Rel32MixerArm::<TT>::new(&src, &dst).mix(s_off, d_off).map(|m| m.as_slice().to_vec()).map_err(|_| ()));
            let vm = vu::Rel32MixerArm::new(t, &src, &dst)
                .mix(s_off, d_off)
                .map(|m| m.bytes[..m.len].to_vec())
                .map_err(|_| ());
            assert_eq!(pm, vm, "mix {t:?} {s_off} {d_off}");
            if let Ok(bytes) = &vm {
                assert_eq!(bytes.len(), width(t));
            }
        }
    }
    eprintln!("copy_disp: {copied} ok, {failed} failed");
    assert!(copied > 3000 && failed > 300, "{copied} {failed}");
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
