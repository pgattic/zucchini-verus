//! Differential test of the verified dispatcher (`VerifiedDisassembler`, Phase 8)
//! against the unverified glue it replaced: `Disassembler::make` +
//! `ExecutableType::from_u32` + the adapters, as the old `impl Disasm for
//! Disassembler` composed them (copied below as `Glue`). Compared: make result
//! and size, groups, reads over windows, writes, for known, bogus and
//! wrong-type exe codes on PE testdata and ELF fixtures
//! (`$ZUCCHINI_ELF_TESTDATA`, skipped if unset).

use zucchini::disasm::Disassembler;
use zucchini::types::{ExecutableType, Reference as UReference, TypeTag};
use zucchini_verified::disasm_model::{RefTraits, Reference};
use zucchini_verified::dispatch::VerifiedDisassembler;

struct Glue(Disassembler);

impl Glue {
    fn make(exe: u32, img: &[u8]) -> Option<(Self, usize)> {
        let d = Disassembler::make(img, ExecutableType::from_u32(exe))?;
        let size = d.size();
        Some((Glue(d), size))
    }
    fn groups(&self) -> Vec<RefTraits> {
        self.0
            .reference_groups()
            .iter()
            .map(|g| RefTraits { type_tag: g.type_tag.value(), pool_tag: g.pool_tag.value() })
            .collect()
    }
    fn read(&mut self, tag: u8, lo: u32, hi: u32) -> Option<Vec<Reference>> {
        self.0
            .try_read_references(TypeTag(tag), lo, hi)
            .ok()
            .map(|v| v.into_iter().map(|r| Reference { location: r.location, target: r.target }).collect())
    }
    fn write(&mut self, tag: u8, cur: &mut [u8], refs: &[Reference]) -> bool {
        let mut w = self.0.make_writer(TypeTag(tag));
        for r in refs {
            if w.put_next(cur, UReference { location: r.location, target: r.target }).is_err() {
                return false;
            }
        }
        true
    }
}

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
}

fn exe_codes() -> Vec<u32> {
    let mut v: Vec<u32> = (0..=12).collect();
    for t in [
        ExecutableType::NoOp,
        ExecutableType::Win32X86,
        ExecutableType::Win32X64,
        ExecutableType::ElfX86,
        ExecutableType::ElfX64,
        ExecutableType::ElfAArch32,
        ExecutableType::ElfAArch64,
        ExecutableType::Dex,
        ExecutableType::Ztf,
        ExecutableType::Unknown,
    ] {
        v.push(t.to_u32());
    }
    v.extend([0x1234_5678, 0xFFFF_FFFE, 0x704F_6F4F]);
    v
}

fn check_image(name: &str, img: &[u8]) {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ img.len() as u64);
    for exe in exe_codes() {
        let g = Glue::make(exe, img);
        let v = VerifiedDisassembler::make(exe, img);
        assert_eq!(g.is_some(), v.is_some(), "{name} exe {exe:#x}: make");
        let (Some((mut g, gs)), Some((mut v, vs))) = (g, v) else { continue };
        assert_eq!(gs, vs, "{name} exe {exe:#x}: size");
        assert_eq!(g.groups(), v.groups(), "{name} exe {exe:#x}: groups");
        let n = img.len() as u32;
        let mut windows = vec![(0, n), (0, 0), (n, n), (5, 3), (0, n.wrapping_add(10))];
        for _ in 0..12 {
            let a = (rng.next() % (n as u64 + 1)) as u32;
            let len = (rng.next() % 4096) as u32;
            windows.push((a, a.saturating_add(len).min(n)));
        }
        for tag in 0..6u8 {
            for &(lo, hi) in &windows {
                assert_eq!(g.read(tag, lo, hi), v.read(tag, lo, hi), "{name} exe {exe:#x} tag {tag} [{lo},{hi})");
            }
            // Writes: references read from the whole image, plus hostile ones.
            let mut refs = g.read(tag, 0, n).unwrap_or_default();
            refs.truncate(300);
            for _ in 0..4 {
                refs.push(Reference { location: rng.next() as u32 % (n + 8), target: rng.next() as u32 });
            }
            refs.push(Reference { location: u32::MAX - 1, target: 7 });
            for cut in [refs.len(), refs.len() / 2, 0] {
                let mut a = img.to_vec();
                let mut b = img.to_vec();
                let ra = g.write(tag, &mut a, &refs[..cut]);
                let rb = v.write(tag, &mut b, &refs[..cut]);
                assert_eq!(ra, rb, "{name} exe {exe:#x} tag {tag}: write result");
                assert!(a == b, "{name} exe {exe:#x} tag {tag}: write bytes");
            }
        }
    }
}

#[test]
fn exe_constants_match() {
    use zucchini_verified::dispatch::*;
    assert_eq!(EXE_NOOP, ExecutableType::NoOp.to_u32());
    assert_eq!(EXE_WIN32_X86, ExecutableType::Win32X86.to_u32());
    assert_eq!(EXE_WIN32_X64, ExecutableType::Win32X64.to_u32());
    assert_eq!(EXE_ELF_X86, ExecutableType::ElfX86.to_u32());
    assert_eq!(EXE_ELF_X64, ExecutableType::ElfX64.to_u32());
    assert_eq!(EXE_ELF_AARCH32, ExecutableType::ElfAArch32.to_u32());
    assert_eq!(EXE_ELF_AARCH64, ExecutableType::ElfAArch64.to_u32());
}

#[test]
fn pe_testdata() {
    let dir = format!("{}/../../reference/chromium-zucchini/testdata", env!("CARGO_MANIFEST_DIR"));
    let mut n = 0;
    for name in ["setup1.exe", "setup2.exe", "chrome64_1.exe", "chrome64_2.exe"] {
        if let Ok(img) = std::fs::read(format!("{dir}/{name}")) {
            check_image(name, &img);
            n += 1;
        }
    }
    assert!(n > 0, "no PE testdata found in {dir}");
}

#[test]
fn small_and_garbage() {
    check_image("empty", &[]);
    check_image("zeros", &[0; 64]);
    let mut rng = Rng(7);
    let junk: Vec<u8> = (0..5000).map(|_| rng.next() as u8).collect();
    check_image("junk", &junk);
}

fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        let mut es: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        es.sort();
        for p in es {
            if p.is_dir() {
                walk(&p, out);
            } else {
                out.push(p);
            }
        }
    }
}

#[test]
fn elf_fixtures() {
    let Ok(root) = std::env::var("ZUCCHINI_ELF_TESTDATA") else {
        eprintln!("ZUCCHINI_ELF_TESTDATA unset: skipping");
        return;
    };
    let mut files = Vec::new();
    walk(std::path::Path::new(&root), &mut files);
    let mut n = 0;
    for p in files {
        let Ok(img) = std::fs::read(&p) else { continue };
        if img.len() > 8 << 20 || img.len() < 16 || &img[..4] != b"\x7fELF" {
            continue;
        }
        check_image(&p.display().to_string(), &img);
        n += 1;
    }
    assert!(n > 0, "no ELF files under {root}");
}
