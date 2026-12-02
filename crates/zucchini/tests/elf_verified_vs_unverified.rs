//! Differential tests (Phase 7a): the verified ELF Intel disassemblers that
//! back `Disassembler::ElfX86 / ElfX64` and the verified `DisassemblerElf` base
//! against the unverified port (`UnverifiedElfX86/X64`, `DisassemblerElf<T>`),
//! on real ELF binaries (`$ZUCCHINI_ELF_TESTDATA`, skipped with a note if unset)
//! and on thousands of mutated / truncated images. Parse acceptance, size,
//! groups, section lists, abs32 / rel32 locations, every reference type over
//! the full range and many `[lo, hi)` windows (including failures), writers on
//! random reference streams and detection must be identical; nothing may panic.

use zucchini::disasm::elf::{
    detect_elf_unverified, quick_detect_elf, Elf32IntelTraits, Elf64IntelTraits, ElfArch, ElfTraits,
    UnverifiedElfX64, UnverifiedElfX86,
};
use zucchini::disasm::elf::DisassemblerElf as UBase;
use zucchini::disasm::elf_arm::{ElfAArch32Traits, ElfAArch64Traits};
use zucchini::disasm::type_elf::Shdr as UShdr;
use zucchini::disasm::{detect_elf, DisassemblerElfX64, DisassemblerElfX86};
use zucchini::types::{Reference, TypeTag};
use zucchini_verified::elf::disassembler_elf::{is_target_offset_in_elf_section_list, DisassemblerElf as VBase};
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

/// (name, image, is x64) of the Intel fixtures.
fn intel_files() -> Vec<(&'static str, Vec<u8>, bool)> {
    vec![
        ("x64 coreutils", elf_file("x86_64/coreutils/bin/coreutils").unwrap(), true),
        ("x64 coreutils-full", elf_file("x86_64/coreutils-full/bin/coreutils").unwrap(), true),
        ("x64 hello", elf_file("x86_64/hello/bin/hello").unwrap(), true),
        ("i686 coreutils", elf_file("i686/coreutils/bin/coreutils").unwrap(), false),
        ("i686 sed", elf_file("i686/gnused/bin/sed").unwrap(), false),
        ("i686 grep", elf_file("i686/gnugrep/bin/grep").unwrap(), false),
    ]
}

type Refs = Result<Vec<Reference>, ()>;

enum U {
    X86(UnverifiedElfX86),
    X64(UnverifiedElfX64),
}

enum V {
    X86(DisassemblerElfX86),
    X64(DisassemblerElfX64),
}

macro_rules! each {
    ($e:expr, $d:ident => $body:expr) => {
        match $e {
            U::X86($d) => $body,
            U::X64($d) => $body,
        }
    };
}
macro_rules! veach {
    ($e:expr, $d:ident => $body:expr) => {
        match $e {
            V::X86($d) => $body,
            V::X64($d) => $body,
        }
    };
}

struct Pair {
    v: V,
    u: U,
}

fn shdr_tuple(h: &UShdr) -> (u32, u64, u64, u64, u64, u64) {
    (h.sh_type, h.sh_flags, h.sh_addr, h.sh_offset, h.sh_size, h.sh_entsize)
}

fn check_base(v: &VBase, ub: &dyn Fn() -> BaseView) {
    let u = ub();
    assert_eq!(v.image.len(), u.size);
    assert_eq!(v.abs32_locations, u.abs32);
    let vd: Vec<_> = v.reloc_section_dims.iter().map(|d| (d.region.offset, d.region.size, d.entry_size)).collect();
    assert_eq!(vd, u.dims);
    let ve: Vec<_> = v
        .exec_headers
        .iter()
        .map(|h| (h.sh_type, h.sh_flags, h.sh_addr, h.sh_offset, h.sh_size, h.sh_entsize))
        .collect();
    assert_eq!(ve, u.exec);
}

struct BaseView {
    size: usize,
    abs32: Vec<u32>,
    dims: Vec<(usize, usize, u32)>,
    exec: Vec<(u32, u64, u64, u64, u64, u64)>,
}

fn view<T: ElfTraits>(b: &UBase<T>) -> BaseView {
    BaseView {
        size: b.size(),
        abs32: b.abs32_locations().to_vec(),
        dims: b.reloc_section_dims().iter().map(|d| (d.region.offset, d.region.size, d.entry_size)).collect(),
        exec: b.exec_headers().iter().map(shdr_tuple).collect(),
    }
}

fn norm(r: Result<Vec<Reference>, zucchini::status::Error>) -> Refs {
    r.map_err(|_| ())
}

fn make_pair(image: &[u8], x64: bool) -> Option<Pair> {
    let (v, u) = if x64 {
        (DisassemblerElfX64::parse(image).map(V::X64), UnverifiedElfX64::parse(image).map(U::X64))
    } else {
        (DisassemblerElfX86::parse(image).map(V::X86), UnverifiedElfX86::parse(image).map(U::X86))
    };
    assert_eq!(v.is_some(), u.is_some(), "parse acceptance x64={x64}");
    let (v, u) = (v?, u?);
    assert_eq!(veach!(&v, d => d.size()), each!(&u, d => d.size()));
    assert_eq!(veach!(&v, d => d.exe_type()), each!(&u, d => d.exe_type()));
    assert_eq!(veach!(&v, d => d.num_equivalence_iterations()), each!(&u, d => d.num_equivalence_iterations()));
    assert_eq!(veach!(&v, d => d.reference_groups()), each!(&u, d => d.reference_groups()));
    // Base state.
    match (&v, &u) {
        (V::X86(a), U::X86(b)) => check_base(a.base(), &|| view(b.base())),
        (V::X64(a), U::X64(b)) => check_base(a.base(), &|| view(b.base())),
        _ => unreachable!(),
    }
    assert_eq!(veach!(&v, d => d.rel32_locations().to_vec()), each!(&u, d => d.rel32_locations().to_vec()));
    Some(Pair { v, u })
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
                // Near reference locations (abs32 bodies may straddle: Err; reloc structs may be cut).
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

fn compare_writers(rng: &mut Rng, image: &[u8], p: &mut Pair, refs: &[Vec<Reference>; 3], n: usize) {
    let size = veach!(&p.v, d => d.size()) as u32;
    for tag in 0..4u8 {
        let mut stream: Vec<Reference> = Vec::new();
        let base: &[Reference] = if tag < 3 { &refs[tag as usize] } else { &[] };
        for _ in 0..n {
            let r = if !base.is_empty() && rng.below(4) != 0 {
                let mut r = base[rng.below(base.len() as u64) as usize];
                match rng.below(4) {
                    0 => r.target = rng.val(size),
                    1 => r.target = r.target.wrapping_add(rng.below(64) as u32),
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

/// Compares everything on one image/bitness; returns whether it parsed.
fn compare(rng: &mut Rng, image: &[u8], x64: bool, wins: usize, wr: usize) -> bool {
    // Detection.
    assert_eq!(
        zucchini::disasm::elf_verified::quick_detect_elf_intel(image, x64),
        if x64 { quick_detect_elf::<Elf64IntelTraits>(image) } else { quick_detect_elf::<Elf32IntelTraits>(image) }
    );
    assert_eq!(detect_elf(image, 16), detect_elf_unverified(image, 16));
    let Some(mut p) = make_pair(image, x64) else { return false };
    let size = veach!(&p.v, d => d.size()) as u32;

    // Translator spot checks.
    {
        let (vt, ut) = match (&p.v, &p.u) {
            (V::X86(a), U::X86(b)) => (&a.base().translator, b.base().translator()),
            (V::X64(a), U::X64(b)) => (&a.base().translator, b.base().translator()),
            _ => unreachable!(),
        };
        for _ in 0..300 {
            let x = rng.val(size.max(16));
            assert_eq!(vt.offset_to_rva(x), ut.offset_to_rva(x));
            assert_eq!(vt.rva_to_offset(x), ut.rva_to_offset(x));
            assert_eq!(vt.is_rva_valid(x), ut.is_rva_valid(x));
        }
    }

    // Writers first (like apply), then readers.
    let mut fresh = make_pair(image, x64).unwrap();
    {
        let empty: [Vec<Reference>; 3] = [vec![], vec![], vec![]];
        compare_writers(rng, image, &mut fresh, &empty, 20);
    }
    let mut all: [Vec<Reference>; 3] = [vec![], vec![], vec![]];
    for tag in [2u8, 1, 0] {
        if let Ok(v) = read(&mut fresh, tag, 0, size) {
            all[tag as usize] = v;
        }
    }
    for tag in 0..3u8 {
        let full = read(&mut p, tag, 0, size);
        assert_eq!(full.as_ref().ok(), Some(&all[tag as usize]), "tag {tag} independent of call order");
        let refs = all[tag as usize].clone();
        for (lo, hi) in windows(rng, size, &refs, wins) {
            let _ = read(&mut p, tag, lo, hi);
        }
    }
    let _ = read(&mut p, 3, 0, size);
    let _ = read(&mut p, 0xFF, 5, 3);
    compare_writers(rng, image, &mut p, &all, wr);
    true
}

#[test]
fn testdata_elf_intel() {
    skip_without_data!();
    let mut rng = Rng(0xC0FFEE);
    for (name, image, x64) in intel_files() {
        assert!(compare(&mut rng, &image, x64, 600, 400), "{name} must parse");
        assert!(!compare(&mut rng, &image, !x64, 5, 5), "{name} wrong class");
        assert_eq!(detect_elf(&image, 16), detect_elf_unverified(&image, 16));
        assert!(detect_elf(&image, 16).is_some());
        assert_eq!(detect_elf(&image, usize::MAX), None);
        let (nref, mut tot) = (3, 0);
        let mut p = make_pair(&image, x64).unwrap();
        for t in 0..nref {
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

fn mutate(rng: &mut Rng, image: &[u8], x64: bool, lay: &Layout, hot: &[(usize, usize)]) -> Vec<u8> {
    let mut v = image.to_vec();
    let n = 1 + rng.below(6) as usize;
    for _ in 0..n {
        let kind = rng.below(10);
        // Header tweaks that duplicate / swap section headers (sort ties, overlaps).
        if kind == 0 && lay.shnum > 1 && lay.shoff + lay.shnum * lay.shentsize <= v.len() {
            let a = rng.below(lay.shnum as u64) as usize;
            let b = rng.below(lay.shnum as u64) as usize;
            let (sa, sb) = (lay.shoff + a * lay.shentsize, lay.shoff + b * lay.shentsize);
            let tmp: Vec<u8> = v[sa..sa + lay.shentsize].to_vec();
            if rng.below(2) == 0 {
                v[sb..sb + lay.shentsize].copy_from_slice(&tmp);
            } else {
                // Copy only offset/size/addr fields.
                let (lo, hi) = if x64 { (16, 40) } else { (12, 24) };
                v[sb + lo..sb + hi].copy_from_slice(&tmp[lo..hi]);
            }
            continue;
        }
        let pos = match kind {
            1 | 2 => rng.below(if x64 { 64 } else { 52 }.min(v.len() as u64)) as usize,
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
        match rng.below(6) {
            0 => v[pos] ^= 1 << rng.below(8),
            1 => v[pos] = rng.next() as u8,
            2 => v[pos] = 0xFF,
            3 => v[pos] = 0,
            4 => v[pos] = v[pos].wrapping_add(1),
            _ => {
                let ops = [0xE8u8, 0xE9, 0x0F, 0x80 | rng.below(16) as u8, 0xFF, 0x15, 0x8B, 0x8D, 0x05];
                v[pos] = ops[rng.below(ops.len() as u64) as usize];
            }
        }
    }
    if rng.below(5) == 0 {
        let cut = rng.below(v.len() as u64 + 1) as usize;
        v.truncate(cut.max(1));
    }
    v
}

#[test]
fn mutated_elf_intel() {
    skip_without_data!();
    let mut rng = Rng(0xDEAD_BEEF_1234_5678);
    let (mut parsed, mut total) = (0usize, 0usize);
    for (name, image, x64) in intel_files() {
        let lay = layout(&image, x64);
        let hot: Vec<(usize, usize)> = {
            let b = each!(&make_pair_u(&image, x64), d => view(d.base()));
            b.dims.iter().map(|d| (d.0, d.1)).chain(b.exec.iter().map(|e| (e.3 as usize, e.4 as usize))).collect()
        };
        for i in 0..300 {
            let m = mutate(&mut rng, &image, x64, &lay, &hot);
            for x in [x64, !x64] {
                total += 1;
                // Windows only on some mutants (each comparison parses 4+ times).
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

fn make_pair_u(image: &[u8], x64: bool) -> U {
    if x64 { U::X64(UnverifiedElfX64::parse(image).unwrap()) } else { U::X86(UnverifiedElfX86::parse(image).unwrap()) }
}

#[test]
fn truncated_elf_intel() {
    skip_without_data!();
    let mut rng = Rng(77);
    for (_, image, x64) in intel_files() {
        let mut cuts: Vec<usize> = (0..0x200).collect();
        for _ in 0..150 {
            cuts.push(rng.below(image.len() as u64) as usize);
        }
        let lay = layout(&image, x64);
        for k in 0..(lay.shnum * lay.shentsize + 8).min(0x3000) {
            cuts.push(lay.shoff + k);
        }
        cuts.retain(|&c| c <= image.len());
        for c in cuts {
            for x in [x64, !x64] {
                compare(&mut rng, &image[..c], x, 1, 1);
            }
        }
    }
}

#[test]
fn header_field_sweeps() {
    // Every byte of the ELF header and of the first few section headers set to a few interesting
    // values.
    skip_without_data!();
    let mut rng = Rng(5);
    for (_, image, x64) in intel_files() {
        let lay = layout(&image, x64);
        let mut positions: Vec<usize> = (0..if x64 { 64 } else { 52 }).collect();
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
                compare(&mut rng, &m, x64, 0, 0);
            }
        }
    }
}

// ---- Base on all four kinds (including the ARM fixtures, for stage 7c) ----

struct NoArch;
impl<T: ElfTraits> ElfArch<T> for NoArch {
    fn parse_exec_section(&mut self, _: &UBase<T>, _: &UShdr) {}
    fn post_process_rel32(&mut self) {}
}

fn compare_base<T: ElfTraits>(rng: &mut Rng, image: &[u8], kind: ElfKind, wins: usize) -> bool {
    let u = UBase::<T>::parse(image, &mut NoArch);
    let v = VBase::parse(image, kind);
    assert_eq!(u.is_some(), v.is_some(), "base parse acceptance {kind:?}");
    let (Some(u), Some(v)) = (u, v) else { return false };
    check_base(&v, &|| view(&u));
    let size = u.size() as u32;
    for (lo, hi) in windows(rng, size, &[], wins) {
        let a = v.read_relocs(lo, hi).map(|x| x.iter().map(|r| (r.location, r.target)).collect::<Vec<_>>());
        let b = u.read_relocs(lo, hi).map(|x| x.iter().map(|r| (r.location, r.target)).collect::<Vec<_>>());
        assert_eq!(a.map_err(|_| ()), b.map_err(|_| ()), "relocs [{lo:#x},{hi:#x})");
        let a = v.read_abs32(lo, hi).map(|x| x.iter().map(|r| (r.location, r.target)).collect::<Vec<_>>());
        let b = u.read_abs32(lo, hi).map(|x| x.iter().map(|r| (r.location, r.target)).collect::<Vec<_>>());
        assert_eq!(a.map_err(|_| ()), b.map_err(|_| ()), "abs32 [{lo:#x},{hi:#x})");
    }
    // IsTargetOffsetInElfSectionList over the exec headers.
    for _ in 0..200 {
        let off = rng.val(size);
        let a = is_target_offset_in_elf_section_list(&v.exec_headers, off);
        let b = zucchini::disasm::elf::is_target_offset_in_elf_section_list(u.exec_headers(), off);
        assert_eq!(a, b, "is_target_offset_in_elf_section_list({off:#x})");
    }
    true
}

#[test]
fn base_on_all_fixtures() {
    skip_without_data!();
    let mut rng = Rng(99);
    let files: Vec<(&str, u8)> = vec![
        ("x86_64/coreutils/bin/coreutils", 2),
        ("x86_64/hello/bin/hello", 2),
        ("i686/gnused/bin/sed", 0),
        ("aarch64/coreutils/bin/coreutils", 3),
        ("aarch64/hello/bin/hello", 3),
        ("armv7l/gnused/bin/sed", 1),
        ("armv7l/gnugrep/bin/grep", 1),
    ];
    for (f, k) in files {
        let image = elf_file(f).unwrap();
        let mut ok = 0;
        macro_rules! all_kinds {
            ($wins:expr, $img:expr) => {
                ok += compare_base::<Elf32IntelTraits>(&mut rng, $img, ElfKind::X86, $wins) as usize;
                ok += compare_base::<Elf64IntelTraits>(&mut rng, $img, ElfKind::X64, $wins) as usize;
                ok += compare_base::<ElfAArch32Traits>(&mut rng, $img, ElfKind::AArch32, $wins) as usize;
                ok += compare_base::<ElfAArch64Traits>(&mut rng, $img, ElfKind::AArch64, $wins) as usize;
            };
        }
        all_kinds!(300, &image);
        assert_eq!(ok, 1, "{f}: exactly one kind parses (kind {k})");
        // Mutants.
        let x64 = matches!(k, 2 | 3);
        let lay = layout(&image, x64);
        for _ in 0..250 {
            let m = mutate(&mut rng, &image, x64, &lay, &[]);
            let mut o = 0;
            o += compare_base::<Elf32IntelTraits>(&mut rng, &m, ElfKind::X86, 2) as usize;
            o += compare_base::<Elf64IntelTraits>(&mut rng, &m, ElfKind::X64, 2) as usize;
            o += compare_base::<ElfAArch32Traits>(&mut rng, &m, ElfKind::AArch32, 2) as usize;
            o += compare_base::<ElfAArch64Traits>(&mut rng, &m, ElfKind::AArch64, 2) as usize;
            assert!(o <= 1);
        }
    }
}
