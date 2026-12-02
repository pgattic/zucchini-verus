//! Differential tests (Phase 7c): the verified ELF ARM disassemblers that back
//! `Disassembler::ElfAArch32 / ElfAArch64` against the unverified port
//! (`UnverifiedElfAArch32/64`), on the ARM fixtures (`$ZUCCHINI_ELF_TESTDATA`,
//! skipped with a note if unset) and on thousands of mutated / truncated
//! images, including variants that force THUMB2 mode (misaligned `sh_addr` /
//! `sh_size`) so the Thumb2 finder runs on real bytes. Parse acceptance, size,
//! groups, THUMB2 classification per section, rel32 locations per address
//! type, every reference type over the full range and many `[lo, hi)` windows
//! (failures included), writers on random reference streams, mixers on random
//! (src, dst) pairs and detection must be identical; nothing may panic.

use zucchini::disasm::elf::quick_detect_elf;
use zucchini::disasm::elf::detect_elf_unverified;
use zucchini::disasm::elf_arm::{
    is_exec_section_thumb2 as u_is_thumb2, ElfAArch32Traits, ElfAArch64Traits, UnverifiedElfAArch32,
    UnverifiedElfAArch64,
};
use zucchini::disasm::elf_verified::{is_exec_section_thumb2 as v_is_thumb2, quick_detect_elf_intel};
use zucchini::disasm::{detect_elf, DisassemblerElfAArch32, DisassemblerElfAArch64};
use zucchini::types::{Reference, TypeTag};
use zucchini_verified::elf::disassembler_elf::quick_detect_elf as v_quick;
use zucchini_verified::elf::ElfKind;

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
        self.next() % n.max(1)
    }
    fn val(&mut self, small: u32) -> u32 {
        match self.below(12) {
            0 => u32::MAX - self.below(24) as u32,
            1 => (u32::MAX / 2).wrapping_add(self.below(24) as u32).wrapping_sub(12),
            2 => self.next() as u32,
            _ => self.below(small as u64 + 1) as u32,
        }
    }
}

fn elf_file(rel: &str) -> Option<Vec<u8>> {
    let root = std::env::var("ZUCCHINI_ELF_TESTDATA").ok()?;
    let p = format!("{root}/{rel}");
    Some(std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}")))
}

macro_rules! skip_without_data {
    () => {
        if std::env::var("ZUCCHINI_ELF_TESTDATA").is_err() {
            eprintln!("ZUCCHINI_ELF_TESTDATA is unset: skipping");
            return;
        }
    };
}

/// (name, image, is AArch64) of the ARM fixtures.
fn arm_files() -> Vec<(&'static str, Vec<u8>, bool)> {
    vec![
        ("a64 coreutils", elf_file("aarch64/coreutils/bin/coreutils").unwrap(), true),
        ("a64 coreutils-full", elf_file("aarch64/coreutils-full/bin/coreutils").unwrap(), true),
        ("a64 hello", elf_file("aarch64/hello/bin/hello").unwrap(), true),
        ("a32 coreutils", elf_file("armv7l/coreutils/bin/coreutils").unwrap(), false),
        ("a32 sed", elf_file("armv7l/gnused/bin/sed").unwrap(), false),
        ("a32 grep", elf_file("armv7l/gnugrep/bin/grep").unwrap(), false),
    ]
}

type Refs = Result<Vec<Reference>, ()>;

enum U {
    A32(UnverifiedElfAArch32),
    A64(UnverifiedElfAArch64),
}
enum V {
    A32(DisassemblerElfAArch32),
    A64(DisassemblerElfAArch64),
}
macro_rules! each {
    ($e:expr, $d:ident => $body:expr) => {
        match $e {
            U::A32($d) => $body,
            U::A64($d) => $body,
        }
    };
}
macro_rules! veach {
    ($e:expr, $d:ident => $body:expr) => {
        match $e {
            V::A32($d) => $body,
            V::A64($d) => $body,
        }
    };
}

struct Pair {
    v: V,
    u: U,
    a64: bool,
}

fn norm(r: Result<Vec<Reference>, zucchini::status::Error>) -> Refs {
    r.map_err(|_| ())
}

/// Number of rel32 types of the architecture.
fn n_rel32(a64: bool) -> usize {
    if a64 { 3 } else { 5 }
}

/// Thumb2 classification of every exec section (verified vs unverified), returned for coverage.
fn check_thumb2(p: &Pair) -> Vec<bool> {
    let (V::A32(v), U::A32(u)) = (&p.v, &p.u) else { return vec![] };
    let vh = &v.base().exec_headers;
    let uh = u.base().exec_headers();
    assert_eq!(vh.len(), uh.len());
    let mut out = vec![];
    for (a, b) in vh.iter().zip(uh) {
        let x = v_is_thumb2(&v.base().image, a);
        let y = u_is_thumb2(u.base().image(), b);
        assert_eq!(x, y, "thumb2 classification of section at {:#x}", a.sh_offset);
        out.push(x);
    }
    out
}

fn make_pair(image: &[u8], a64: bool) -> Option<Pair> {
    let (v, u) = if a64 {
        (DisassemblerElfAArch64::parse(image).map(V::A64), UnverifiedElfAArch64::parse(image).map(U::A64))
    } else {
        (DisassemblerElfAArch32::parse(image).map(V::A32), UnverifiedElfAArch32::parse(image).map(U::A32))
    };
    assert_eq!(v.is_some(), u.is_some(), "parse acceptance a64={a64}");
    let (v, u) = (v?, u?);
    assert_eq!(veach!(&v, d => d.size()), each!(&u, d => d.size()));
    assert_eq!(veach!(&v, d => d.exe_type()), each!(&u, d => d.exe_type()));
    assert_eq!(veach!(&v, d => d.num_equivalence_iterations()), each!(&u, d => d.num_equivalence_iterations()));
    assert_eq!(veach!(&v, d => d.reference_groups()), each!(&u, d => d.reference_groups()));
    // Base state.
    let vb = veach!(&v, d => d.base());
    let (usize_, uabs, udims, uexec) = each!(&u, d => {
        let b = d.base();
        (
            b.size(),
            b.abs32_locations().to_vec(),
            b.reloc_section_dims().iter().map(|x| (x.region.offset, x.region.size, x.entry_size)).collect::<Vec<_>>(),
            b.exec_headers().iter().map(|h| (h.sh_type, h.sh_flags, h.sh_addr, h.sh_offset, h.sh_size, h.sh_entsize)).collect::<Vec<_>>(),
        )
    });
    assert_eq!(vb.image.len(), usize_);
    assert_eq!(vb.abs32_locations, uabs);
    let vd: Vec<_> = vb.reloc_section_dims.iter().map(|d| (d.region.offset, d.region.size, d.entry_size)).collect();
    assert_eq!(vd, udims);
    let ve: Vec<_> = vb
        .exec_headers
        .iter()
        .map(|h| (h.sh_type, h.sh_flags, h.sh_addr, h.sh_offset, h.sh_size, h.sh_entsize))
        .collect();
    assert_eq!(ve, uexec);
    for t in 0..7 {
        assert_eq!(
            veach!(&v, d => d.rel32_locations(t).to_vec()),
            each!(&u, d => d.rel32_locations(t).to_vec()),
            "rel32 locations of type {t}"
        );
    }
    let p = Pair { v, u, a64 };
    check_thumb2(&p);
    Some(p)
}

fn read(p: &mut Pair, tag: u8, lo: u32, hi: u32) -> Refs {
    let a = norm(veach!(&mut p.v, d => d.try_read_references(TypeTag(tag), lo, hi)));
    let b = norm(each!(&mut p.u, d => d.try_read_references(TypeTag(tag), lo, hi)));
    assert_eq!(a, b, "read tag={tag} [{lo:#x},{hi:#x})");
    a
}

fn windows(rng: &mut Rng, size: u32, refs: &[Reference], count: usize) -> Vec<(u32, u32)> {
    let mut w = vec![(0, size), (0, 0), (size, size), (0, u32::MAX), (5, 3), (u32::MAX, u32::MAX)];
    for _ in 0..count {
        let (a, b) = match rng.below(4) {
            0 if !refs.is_empty() => {
                let r = refs[rng.below(refs.len() as u64) as usize].location;
                let d = |rng: &mut Rng| (rng.below(27) as i64 - 13).max(-(r as i64)) as i32;
                let a = r.wrapping_add(d(rng) as u32);
                let b = a.wrapping_add(rng.below(60) as u32);
                (a, b)
            }
            1 => (rng.val(size), rng.val(size)),
            _ => {
                let a = rng.below(size as u64 + 1) as u32;
                let b = (a as u64 + rng.below(0x8000)).min(size as u64) as u32;
                (a, b)
            }
        };
        w.push((a, b));
    }
    w
}

/// Writers on random reference streams for every tag (known and unknown).
fn compare_writers(rng: &mut Rng, image: &[u8], p: &mut Pair, refs: &[Vec<Reference>], n: usize) {
    let size = veach!(&p.v, d => d.size()) as u32;
    let ntags = 2 + n_rel32(p.a64) as u8 + 2;
    for tag in 0..ntags {
        let mut stream: Vec<Reference> = Vec::new();
        let base: &[Reference] = refs.get(tag as usize).map_or(&[], |v| v.as_slice());
        for _ in 0..n {
            let r = if !base.is_empty() && rng.below(4) != 0 {
                let mut r = base[rng.below(base.len() as u64) as usize];
                match rng.below(4) {
                    0 => r.target = rng.val(size),
                    1 => r.target = r.target.wrapping_add(rng.below(64) as u32),
                    2 => r.target = r.target.wrapping_add(rng.below(1 << 26) as u32 & !1),
                    _ => {}
                }
                r
            } else {
                Reference { location: rng.val(size), target: rng.val(size) }
            };
            stream.push(r);
        }
        let mut wv = veach!(&mut p.v, d => d.make_writer(TypeTag(tag)));
        let mut wu = each!(&mut p.u, d => d.make_writer(TypeTag(tag)));
        let (mut iv, mut iu) = (image.to_vec(), image.to_vec());
        for r in &stream {
            let a = wv.put_next(&mut iv, *r).is_ok();
            let b = wu.put_next(&mut iu, *r).is_ok();
            assert_eq!(a, b, "writer tag={tag} result for {r:?}");
        }
        assert!(iv == iu, "writer tag={tag}: images differ");
    }
}

/// Mixers on random (src, dst) pairs: references of the old image against a mutated new image.
fn compare_mixers(rng: &mut Rng, image: &[u8], p: &Pair, refs: &[Vec<Reference>], n: usize) {
    let size = veach!(&p.v, d => d.size()) as u32;
    let mut dst = image.to_vec();
    for _ in 0..(image.len() / 50).min(2000) {
        if let Some(b) = dst.get_mut(rng.below(image.len() as u64) as usize) {
            *b = rng.next() as u8;
        }
    }
    for tag in 0..(2 + n_rel32(p.a64) as u8 + 2) {
        for (src_img, dst_img) in [(image, dst.as_slice()), (dst.as_slice(), image), (image, image)] {
            let mv = veach!(&p.v, d => d.make_mixer(TypeTag(tag), src_img, dst_img));
            let mu = each!(&p.u, d => d.make_mixer(TypeTag(tag), src_img, dst_img));
            assert_eq!(mv.is_some(), mu.is_some(), "mixer presence tag={tag}");
            let (Some(mv), Some(mu)) = (mv, mu) else { continue };
            let base: &[Reference] = refs.get(tag as usize).map_or(&[], |v| v.as_slice());
            for _ in 0..n {
                let (s, d) = if !base.is_empty() && rng.below(4) != 0 {
                    let a = base[rng.below(base.len() as u64) as usize].location;
                    let b = base[rng.below(base.len() as u64) as usize].location;
                    (a, if rng.below(3) == 0 { b.wrapping_add(rng.below(3) as u32) } else { a })
                } else {
                    (rng.val(size), rng.val(size))
                };
                let a = mv.mix(s, d).map(|m| m.as_slice().to_vec()).map_err(|_| ());
                let b = mu.mix(s, d).map(|m| m.as_slice().to_vec()).map_err(|_| ());
                assert_eq!(a, b, "mixer tag={tag} src={s:#x} dst={d:#x}");
            }
        }
    }
}

/// Compares everything on one image/kind; returns whether it parsed.
fn compare(rng: &mut Rng, image: &[u8], a64: bool, wins: usize, wr: usize) -> bool {
    // Detection.
    let (k32, k64) = (ElfKind::AArch32, ElfKind::AArch64);
    assert_eq!(v_quick(image, k32), quick_detect_elf::<ElfAArch32Traits>(image));
    assert_eq!(v_quick(image, k64), quick_detect_elf::<ElfAArch64Traits>(image));
    assert_eq!(detect_elf(image, 16), detect_elf_unverified(image, 16));
    assert_eq!(quick_detect_elf_intel(image, false), quick_detect_elf_intel(image, false));
    let Some(mut p) = make_pair(image, a64) else { return false };
    let size = veach!(&p.v, d => d.size()) as u32;

    // Translator spot checks and exec-section target queries.
    {
        let (vt, ut) = match (&p.v, &p.u) {
            (V::A32(a), U::A32(b)) => (&a.base().translator, b.base().translator()),
            (V::A64(a), U::A64(b)) => (&a.base().translator, b.base().translator()),
            _ => unreachable!(),
        };
        for _ in 0..300 {
            let x = rng.val(size.max(16));
            assert_eq!(vt.offset_to_rva(x), ut.offset_to_rva(x));
            assert_eq!(vt.rva_to_offset(x), ut.rva_to_offset(x));
            assert_eq!(vt.is_rva_valid(x), ut.is_rva_valid(x));
        }
        for _ in 0..200 {
            let x = rng.val(size.max(16));
            let a = veach!(&p.v, d => d.is_target_offset_in_exec_section(x));
            let b = each!(&p.u, d => d.is_target_offset_in_exec_section(x));
            assert_eq!(a, b, "is_target_offset_in_exec_section({x:#x})");
        }
    }

    let ntags = 2 + n_rel32(a64);
    // Writers first (like apply), then readers.
    let mut fresh = make_pair(image, a64).unwrap();
    {
        let empty: Vec<Vec<Reference>> = vec![vec![]; ntags];
        compare_writers(rng, image, &mut fresh, &empty, 20);
    }
    let mut all: Vec<Vec<Reference>> = vec![vec![]; ntags];
    for tag in (0..ntags as u8).rev() {
        if let Ok(v) = read(&mut fresh, tag, 0, size) {
            all[tag as usize] = v;
        }
    }
    for tag in 0..ntags as u8 {
        let full = read(&mut p, tag, 0, size);
        assert_eq!(full.as_ref().ok(), Some(&all[tag as usize]), "tag {tag} independent of call order");
        let refs = all[tag as usize].clone();
        for (lo, hi) in windows(rng, size, &refs, wins) {
            let _ = read(&mut p, tag, lo, hi);
        }
    }
    let _ = read(&mut p, ntags as u8, 0, size);
    let _ = read(&mut p, 0xFF, 5, 3);
    compare_writers(rng, image, &mut p, &all, wr);
    compare_mixers(rng, image, &p, &all, wr.max(2) * 3);
    true
}

#[test]
fn testdata_elf_arm() {
    skip_without_data!();
    let mut rng = Rng(0xC0FFEE);
    for (name, image, a64) in arm_files() {
        assert!(compare(&mut rng, &image, a64, 600, 400), "{name} must parse");
        assert!(!compare(&mut rng, &image, !a64, 5, 5), "{name} wrong kind");
        assert_eq!(detect_elf(&image, 16), detect_elf_unverified(&image, 16));
        assert!(detect_elf(&image, 16).is_some());
        assert_eq!(detect_elf(&image, usize::MAX), None);
        let mut p = make_pair(&image, a64).unwrap();
        let mut tot = 0;
        for t in 0..(2 + n_rel32(a64)) as u8 {
            tot += read(&mut p, t, 0, image.len() as u32).unwrap().len();
        }
        assert!(tot > 1000, "{name}: only {tot} references");
    }
}

/// Section / segment header positions of `image` (ELF header fields; 0s if too short).
struct Layout {
    shoff: usize,
    shnum: usize,
    shentsize: usize,
    phoff: usize,
    phnum: usize,
    phentsize: usize,
}

fn layout(image: &[u8], x64: bool) -> Layout {
    let u16_at = |o: usize| image.get(o..o + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let u_n = |o: usize| {
        if x64 {
            image.get(o..o + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()) as usize)
        } else {
            image.get(o..o + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()) as usize)
        }
    };
    if x64 {
        Layout { shoff: u_n(0x28), shnum: u16_at(0x3C), shentsize: 64, phoff: u_n(0x20), phnum: u16_at(0x38), phentsize: 56 }
    } else {
        Layout { shoff: u_n(0x20), shnum: u16_at(0x30), shentsize: 40, phoff: u_n(0x1C), phnum: u16_at(0x2C), phentsize: 32 }
    }
}

/// Positions (header offset) of the executable PROGBITS section headers.
fn exec_header_positions(image: &[u8], x64: bool) -> Vec<usize> {
    let lay = layout(image, x64);
    let mut v = vec![];
    for i in 0..lay.shnum {
        let o = lay.shoff + i * lay.shentsize;
        if o + lay.shentsize > image.len() {
            break;
        }
        let ty = u32::from_le_bytes(image[o + 4..o + 8].try_into().unwrap());
        let flags = image[o + 8];
        if ty == 1 && flags & 4 != 0 {
            v.push(o);
        }
    }
    v
}

/// Forces Thumb2 classification for the executable section whose header is at `h`: misaligns
/// `sh_size` (by 2) or `sh_addr` (by 2).
fn force_thumb2(image: &mut [u8], h: usize, x64: bool, how: u64) {
    let (addr, size) = if x64 { (h + 16, h + 32) } else { (h + 12, h + 20) };
    let w = if x64 { 8 } else { 4 };
    let (field, delta): (usize, i64) = match how % 3 {
        0 => (size, -2),
        1 => (addr, 2),
        _ => (size, -1),
    };
    let mut buf = [0u8; 8];
    buf[..w].copy_from_slice(&image[field..field + w]);
    let x = u64::from_le_bytes(buf).wrapping_add(delta as u64);
    image[field..field + w].copy_from_slice(&x.to_le_bytes()[..w]);
}

/// Plants a branch instruction of a random ARM flavour at `pos` (aligned to its width).
fn plant(rng: &mut Rng, v: &mut [u8], pos: usize, a64: bool) {
    let imm = rng.next() as u32;
    let put = |v: &mut [u8], at: usize, b: &[u8]| {
        if at + b.len() <= v.len() {
            v[at..at + b.len()].copy_from_slice(b);
        }
    };
    if a64 {
        let pos = pos & !3;
        let w: u32 = match rng.below(6) {
            0 => 0x9400_0000 | (imm & 0x03FF_FFFF), // BL
            1 => 0x1400_0000 | (imm & 0x03FF_FFFF), // B
            2 => 0x5400_0000 | (imm & 0x00FF_FFE0) | (imm & 0xF), // B.cond
            3 => 0xB400_0000 | (imm & 0x00FF_FFFF), // CBZ
            4 => 0x3600_0000 | (imm & 0x0007_FFFF), // TBZ
            _ => 0x3700_0000 | (imm & 0x0007_FFFF), // TBNZ
        };
        put(v, pos, &w.to_le_bytes());
    } else {
        match rng.below(7) {
            0 | 1 => {
                let pos = pos & !3;
                let cond = [0xEBu32, 0xEA, 0xFA, 0xFB, 0x0A][rng.below(5) as usize];
                let w = (cond << 24) | (imm & 0x00FF_FFFF);
                put(v, pos, &w.to_le_bytes());
            }
            2 => {
                // T8: 1101 cond imm8
                let pos = pos & !1;
                put(v, pos, &[imm as u8, 0xD0 | (imm >> 8) as u8 & 0xE]);
            }
            3 => {
                // T11: 11100 imm11
                let pos = pos & !1;
                put(v, pos, &[imm as u8, 0xE0 | (imm >> 8) as u8 & 7]);
            }
            4 => {
                // T20: 11110 S cond imm6 / 10 J1 0 J2 imm11
                let pos = pos & !1;
                put(v, pos, &[imm as u8, 0xF0 | (imm >> 8) as u8 & 7, (imm >> 16) as u8, 0x80 | (imm >> 24) as u8 & 0x2F]);
            }
            _ => {
                // T24: BL / B.W
                let pos = pos & !1;
                let hi = 0xD0 | (imm >> 24) as u8 & 0x2F;
                put(v, pos, &[imm as u8, 0xF0 | (imm >> 8) as u8 & 7, (imm >> 16) as u8, hi]);
            }
        }
    }
}

fn mutate(rng: &mut Rng, image: &[u8], a64: bool, lay: &Layout, hot: &[(usize, usize)], exec: &[usize]) -> Vec<u8> {
    let mut v = image.to_vec();
    let n = 1 + rng.below(6) as usize;
    for _ in 0..n {
        let kind = rng.below(12);
        // Header tweaks that duplicate / swap section headers (sort ties, overlaps).
        if kind == 0 && lay.shnum > 1 && lay.shoff + lay.shnum * lay.shentsize <= v.len() {
            let a = rng.below(lay.shnum as u64) as usize;
            let b = rng.below(lay.shnum as u64) as usize;
            let (sa, sb) = (lay.shoff + a * lay.shentsize, lay.shoff + b * lay.shentsize);
            let tmp: Vec<u8> = v[sa..sa + lay.shentsize].to_vec();
            if rng.below(2) == 0 {
                v[sb..sb + lay.shentsize].copy_from_slice(&tmp);
            } else {
                let (lo, hi) = if a64 { (16, 40) } else { (12, 24) };
                v[sb + lo..sb + hi].copy_from_slice(&tmp[lo..hi]);
            }
            continue;
        }
        // Force THUMB2 on an executable section.
        if kind == 8 && !exec.is_empty() && !a64 {
            let h = exec[rng.below(exec.len() as u64) as usize];
            force_thumb2(&mut v, h, a64, rng.next());
            continue;
        }
        // Plant branch instructions in executable sections.
        if kind >= 9 && !hot.is_empty() {
            let (o, s) = hot[rng.below(hot.len() as u64) as usize];
            for _ in 0..1 + rng.below(8) {
                let pos = o + rng.below(s.max(1) as u64) as usize;
                plant(rng, &mut v, pos, a64);
            }
            continue;
        }
        let pos = match kind {
            1 | 2 => rng.below(if a64 { 64 } else { 52 }.min(v.len() as u64)) as usize,
            3 | 4 if lay.shnum > 0 => {
                let o = lay.shoff + rng.below((lay.shnum * lay.shentsize) as u64) as usize;
                o.min(v.len() - 1)
            }
            5 if lay.phnum > 0 => {
                let o = lay.phoff + rng.below((lay.phnum * lay.phentsize) as u64) as usize;
                o.min(v.len() - 1)
            }
            6 | 7 if !hot.is_empty() => {
                let (o, s) = hot[rng.below(hot.len() as u64) as usize];
                (o + rng.below(s.max(1) as u64) as usize).min(v.len() - 1)
            }
            _ => rng.below(v.len() as u64) as usize,
        };
        match rng.below(5) {
            0 => v[pos] ^= 1 << rng.below(8),
            1 => v[pos] = rng.next() as u8,
            2 => v[pos] = 0xFF,
            3 => v[pos] = 0,
            _ => v[pos] = v[pos].wrapping_add(1),
        }
    }
    if rng.below(5) == 0 {
        let cut = rng.below(v.len() as u64 + 1) as usize;
        v.truncate(cut.max(1));
    }
    v
}

fn hot_ranges(image: &[u8], a64: bool) -> Vec<(usize, usize)> {
    let p = make_pair(image, a64).unwrap();
    veach!(&p.v, d => d.base().exec_headers.iter().map(|h| (h.sh_offset as usize, h.sh_size as usize)).collect())
}

#[test]
fn mutated_elf_arm() {
    skip_without_data!();
    let mut rng = Rng(0xDEAD_BEEF_1234_5678);
    let (mut parsed, mut total) = (0usize, 0usize);
    for (name, image, a64) in arm_files() {
        let lay = layout(&image, a64);
        let hot = hot_ranges(&image, a64);
        let exec = exec_header_positions(&image, a64);
        for i in 0..250 {
            let m = mutate(&mut rng, &image, a64, &lay, &hot, &exec);
            for x in [a64, !a64] {
                total += 1;
                let w = if i % 5 == 0 { 8 } else { 1 };
                if compare(&mut rng, &m, x, w, 4) {
                    parsed += 1;
                }
            }
        }
        eprintln!("{name}: {parsed}/{total} mutants parsed so far");
    }
    assert!(parsed > 400, "only {parsed}/{total} mutants parsed");
}

/// Every executable section of the AArch32 fixtures forced into THUMB2 mode (and back): the
/// verified and unverified finders run on real bytes in Thumb2 mode.
#[test]
fn forced_thumb2_elf_arm() {
    skip_without_data!();
    let mut rng = Rng(0x7_4B2);
    let mut thumb_refs = 0usize;
    for (name, image, a64) in arm_files() {
        if a64 {
            continue;
        }
        let exec = exec_header_positions(&image, false);
        assert!(!exec.is_empty());
        let natural = check_thumb2(&make_pair(&image, false).unwrap());
        eprintln!("{name}: natural thumb2 classification {natural:?}");
        for how in 0..3 {
            for sel in 0..=exec.len() {
                let mut m = image.clone();
                // `sel == exec.len()`: all sections.
                for (i, &h) in exec.iter().enumerate() {
                    if i == sel || sel == exec.len() {
                        force_thumb2(&mut m, h, false, how);
                    }
                }
                let Some(p) = make_pair(&m, false) else { continue };
                let cls = check_thumb2(&p);
                assert!(cls.iter().any(|&t| t), "{name}: forcing must classify a section as Thumb2");
                thumb_refs += (1..5).map(|t| veach!(&p.v, d => d.rel32_locations(t).len())).sum::<usize>();
                compare(&mut rng, &m, false, 20, 40);
            }
        }
    }
    assert!(thumb_refs > 0, "Thumb2 rel32 references never found");
}

#[test]
fn truncated_elf_arm() {
    skip_without_data!();
    let mut rng = Rng(77);
    for (_, image, a64) in arm_files() {
        let mut cuts: Vec<usize> = (0..0x200).collect();
        for _ in 0..150 {
            cuts.push(rng.below(image.len() as u64) as usize);
        }
        let lay = layout(&image, a64);
        for k in 0..(lay.shnum * lay.shentsize + 8).min(0x3000) {
            cuts.push(lay.shoff + k);
        }
        cuts.retain(|&c| c <= image.len());
        for c in cuts {
            for x in [a64, !a64] {
                compare(&mut rng, &image[..c], x, 1, 1);
            }
        }
    }
}

#[test]
fn header_field_sweeps_arm() {
    skip_without_data!();
    let mut rng = Rng(5);
    for (_, image, a64) in arm_files() {
        let lay = layout(&image, a64);
        let mut positions: Vec<usize> = (0..if a64 { 64 } else { 52 }).collect();
        for s in 0..lay.shnum.min(5) {
            for k in 0..lay.shentsize {
                positions.push(lay.shoff + s * lay.shentsize + k);
            }
        }
        for s in 0..lay.phnum.min(3) {
            for k in 0..lay.phentsize {
                positions.push(lay.phoff + s * lay.phentsize + k);
            }
        }
        for pos in positions {
            for val in [0x00u8, 0x01, 0x80, 0xFF] {
                let mut m = image.clone();
                if pos < m.len() {
                    m[pos] = val;
                }
                compare(&mut rng, &m, a64, 0, 0);
            }
        }
    }
}
