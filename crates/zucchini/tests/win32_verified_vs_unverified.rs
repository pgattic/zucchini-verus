//! Differential tests (Phase 6b): the verified Win32 disassembler that backs
//! `Disassembler::Win32X86 / Win32X64` against the unverified port
//! (`UnverifiedWin32`), on the PE testdata and on thousands of mutated /
//! truncated PEs. Parse acceptance, size, groups, abs32 / rel32 locations,
//! every reference type over the full range and many `[lo, hi)` windows
//! (including failures), writers on random reference streams (per-call results
//! and resulting bytes), and detection must be identical, nothing may panic.

use zucchini::disasm::win32::{
    detect_win32_unverified, quick_detect_win32_unverified, ReferenceWriter as RefWriter, UnverifiedWin32,
};
use zucchini::disasm::{detect_win32, quick_detect_win32, DisassemblerWin32};
use zucchini::types::{ExecutableType, Reference, TypeTag};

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

const FILES: [&str; 4] = ["setup1.exe", "setup2.exe", "chrome64_1.exe", "chrome64_2.exe"];

fn load(name: &str) -> Vec<u8> {
    let p = format!("{}/testdata/{}", std::env::var("ZUCCHINI_REFERENCE_DIR").expect("ZUCCHINI_REFERENCE_DIR is unset: run through `nix develop`"), name);
    std::fs::read(p).unwrap()
}

type Refs = Result<Vec<Reference>, ()>;

fn norm(r: Result<Vec<Reference>, zucchini::status::Error>) -> Refs {
    r.map_err(|_| ())
}

struct Pair {
    v: DisassemblerWin32,
    u: UnverifiedWin32,
}

fn make_pair(image: &[u8], t: ExecutableType) -> Option<Pair> {
    let v = DisassemblerWin32::parse(image, t);
    let u = UnverifiedWin32::parse(image, t);
    assert_eq!(v.is_some(), u.is_some(), "parse acceptance {t:?}");
    let (v, u) = (v?, u?);
    assert_eq!(v.size(), u.size());
    assert_eq!(v.exe_type(), u.exe_type());
    assert_eq!(v.num_equivalence_iterations(), u.num_equivalence_iterations());
    assert_eq!(v.reference_groups(), u.reference_groups());
    Some(Pair { v, u })
}

fn read(p: &mut Pair, tag: u8, lo: u32, hi: u32) -> Refs {
    let a = norm(p.v.try_read_references(TypeTag(tag), lo, hi));
    let b = norm(p.u.try_read_references(TypeTag(tag), lo, hi));
    assert_eq!(a, b, "read tag={tag} [{lo:#x},{hi:#x})");
    a
}

fn windows(rng: &mut Rng, size: u32, refs: &[Reference], count: usize) -> Vec<(u32, u32)> {
    let mut w = vec![(0, size), (0, 0), (size, size), (0, u32::MAX), (5, 3), (u32::MAX, u32::MAX)];
    for _ in 0..count {
        let (a, b) = match rng.below(4) {
            0 if !refs.is_empty() => {
                // Near reference locations (abs32 bodies may straddle: Err).
                let r = refs[rng.below(refs.len() as u64) as usize].location;
                let d = |rng: &mut Rng| (rng.below(11) as i64 - 5).max(-(r as i64)) as i32;
                let a = r.wrapping_add(d(rng) as u32);
                let b = a.wrapping_add(rng.below(40) as u32);
                (a, b)
            }
            1 => (rng.val(size), rng.val(size)),
            _ => {
                let a = rng.below(size as u64 + 1) as u32;
                let b = (a as u64 + rng.below(0x4000)).min(size as u64) as u32;
                (a, b)
            }
        };
        w.push((a, b));
    }
    w
}

fn compare_writers(rng: &mut Rng, image: &[u8], p: &mut Pair, refs: &[Vec<Reference>; 3], n: usize) {
    let size = p.v.size() as u32;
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
        let mut wv = p.v.make_writer(TypeTag(tag));
        let mut wu = p.u.make_writer(TypeTag(tag));
        let (mut iv, mut iu) = (image.to_vec(), image.to_vec());
        for r in &stream {
            let a = wv.put_next(&mut iv, *r).is_ok();
            let b = wu.put_next(&mut iu, *r).is_ok();
            assert_eq!(a, b, "writer tag={tag} result for {r:?}");
        }
        assert!(iv == iu, "writer tag={tag}: images differ");
        assert!(matches!(wv, RefWriter::Win32(_)));
    }
}

/// Compares everything on one image/type; returns whether it parsed.
fn compare(rng: &mut Rng, image: &[u8], t: ExecutableType, wins: usize, wr: usize) -> bool {
    assert_eq!(quick_detect_win32(image), quick_detect_win32_unverified(image));
    let Some(mut p) = make_pair(image, t) else { return false };
    let size = p.v.size() as u32;

    // Translator spot checks.
    for _ in 0..300 {
        let x = rng.val(size.max(16));
        assert_eq!(p.v.translator().offset_to_rva(x), p.u.translator().offset_to_rva(x));
        assert_eq!(p.v.translator().rva_to_offset(x), p.u.translator().rva_to_offset(x));
        assert_eq!(p.v.translator().is_rva_valid(x), p.u.translator().is_rva_valid(x));
    }

    // Order 1: writers first (like apply), then readers rel32, abs32, reloc.
    let mut fresh = make_pair(image, t).unwrap();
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
    assert_eq!(fresh.v.abs32_locations(), fresh.u.abs32_locations());
    assert_eq!(fresh.v.rel32_locations(), fresh.u.rel32_locations());

    // Order 2: readers in the other order on `p`, full range then windows.
    for tag in 0..3u8 {
        let full = read(&mut p, tag, 0, size);
        assert_eq!(full.as_ref().ok(), Some(&all[tag as usize]), "tag {tag} independent of call order");
        let refs = all[tag as usize].clone();
        for (lo, hi) in windows(rng, size, &refs, wins) {
            let _ = read(&mut p, tag, lo, hi);
        }
    }
    // Unknown tags.
    let _ = read(&mut p, 3, 0, size);
    let _ = read(&mut p, 0xFF, 5, 3);
    assert_eq!(p.v.abs32_locations(), p.u.abs32_locations());
    assert_eq!(p.v.rel32_locations(), p.u.rel32_locations());

    compare_writers(rng, image, &mut p, &all, wr);
    true
}

fn is_x64(image: &[u8]) -> bool {
    UnverifiedWin32::parse(image, ExecutableType::Win32X64).is_some()
}

fn ty(x64: bool) -> ExecutableType {
    if x64 { ExecutableType::Win32X64 } else { ExecutableType::Win32X86 }
}

#[test]
fn testdata_pe() {
    let mut rng = Rng(0xC0FFEE);
    for f in FILES {
        let image = load(f);
        let x64 = is_x64(&image);
        assert!(compare(&mut rng, &image, ty(x64), 600, 400), "{f} must parse");
        assert!(!compare(&mut rng, &image, ty(!x64), 5, 5), "{f} wrong bitness");
        assert_eq!(detect_win32(&image, 16), detect_win32_unverified(&image, 16));
        assert!(detect_win32(&image, 16).is_some());
        assert_eq!(detect_win32(&image, usize::MAX), None);
    }
}

fn mutate(rng: &mut Rng, image: &[u8], hdr_end: usize, reloc: Option<(usize, usize)>) -> Vec<u8> {
    let mut v = image.to_vec();
    let n = 1 + rng.below(8) as usize;
    for _ in 0..n {
        let pos = match rng.below(6) {
            0 | 1 => rng.below(hdr_end.min(v.len()) as u64) as usize,
            2 | 3 => match reloc {
                Some((o, s)) if s > 0 && o + s <= v.len() => o + rng.below(s as u64) as usize,
                _ => rng.below(v.len() as u64) as usize,
            },
            _ => rng.below(v.len() as u64) as usize,
        };
        match rng.below(5) {
            0 => v[pos] ^= 1 << rng.below(8),
            1 => v[pos] = rng.next() as u8,
            2 => v[pos] = 0xFF,
            3 => v[pos] = 0,
            _ => {
                // Plant a rel32 opcode / rip-relative prefix.
                let ops = [0xE8u8, 0xE9, 0x0F, 0x80 | rng.below(16) as u8, 0xFF, 0x15, 0x8B, 0x8D, 0x05];
                v[pos] = ops[rng.below(ops.len() as u64) as usize];
            }
        }
    }
    if rng.below(4) == 0 {
        let cut = rng.below(v.len() as u64 + 1) as usize;
        v.truncate(cut.max(1));
    }
    v
}

#[test]
fn mutated_pe() {
    let mut rng = Rng(0xDEAD_BEEF_1234_5678);
    let (mut parsed, mut total) = (0usize, 0usize);
    for f in FILES {
        let image = load(f);
        let x64 = is_x64(&image);
        let region: Option<(usize, usize)> = None;
        for _ in 0..1000 {
            let m = mutate(&mut rng, &image, 0x400, region);
            for x in [x64, !x64] {
                total += 1;
                if compare(&mut rng, &m, ty(x), 6, 6) {
                    parsed += 1;
                }
            }
            assert_eq!(detect_win32(&m, 16), detect_win32_unverified(&m, 16));
        }
    }
    assert!(parsed > 500, "only {parsed}/{total} mutants parsed");
}

#[test]
fn mutated_pe_reloc_and_code() {
    // Corrupt the base relocation area and code bytes of the real files.
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    for f in FILES {
        let image = load(f);
        let x64 = is_x64(&image);
        let mut d = UnverifiedWin32::parse(&image, ty(x64)).unwrap();
        let relocs = d.try_read_references(TypeTag(0), 0, d.size() as u32).unwrap();
        let abs = d.try_read_references(TypeTag(1), 0, d.size() as u32).unwrap();
        for _ in 0..400 {
            let mut m = image.clone();
            for _ in 0..1 + rng.below(6) {
                let pick = match rng.below(3) {
                    0 if !relocs.is_empty() => relocs[rng.below(relocs.len() as u64) as usize].location,
                    1 if !abs.is_empty() => abs[rng.below(abs.len() as u64) as usize].location,
                    _ => rng.below(m.len() as u64) as u32,
                } as usize;
                let pos = (pick + rng.below(4) as usize).min(m.len() - 1);
                m[pos] = rng.next() as u8;
            }
            compare(&mut rng, &m, ty(x64), 12, 8);
        }
    }
}

#[test]
fn truncated_pe() {
    let mut rng = Rng(77);
    for f in ["setup1.exe", "chrome64_1.exe"] {
        let image = load(f);
        let x64 = is_x64(&image);
        let mut cuts: Vec<usize> = (0..0x400).collect();
        for _ in 0..300 {
            cuts.push(rng.below(image.len() as u64) as usize);
        }
        for c in cuts {
            for x in [x64, !x64] {
                compare(&mut rng, &image[..c], ty(x), 2, 2);
            }
            assert_eq!(detect_win32(&image[..c], 16), detect_win32_unverified(&image[..c], 16));
        }
    }
}
