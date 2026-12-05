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
    let tag_limit = if img.len() < 200_000 { 26u8 } else { 6 };
    check_image_tags(name, img, tag_limit);
}

fn check_image_tags(name: &str, img: &[u8], tag_limit: u8) {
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
        for tag in 0..tag_limit {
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
    assert_eq!(EXE_DEX, ExecutableType::Dex.to_u32());
    assert_eq!(EXE_ZTF, ExecutableType::Ztf.to_u32());
}

#[test]
fn pe_testdata() {
    let dir = format!("{}/testdata", std::env::var("ZUCCHINI_REFERENCE_DIR").expect("ZUCCHINI_REFERENCE_DIR is unset: run through `nix develop`"));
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

#[test]
fn ztf_documents() {
    // `EXE_ZTF` is accepted by `make` on well-formed documents (the glue is the verified
    // adapter, so this also checks the dispatcher's routing, tags and writers), and rejected on
    // other exe codes / garbage.
    let normal: &[u8] = b"ZTxt\nHello World!\nThis is an example of an absolute reference <<1,1>>\nAnd {-01,+05} is an example of a relative ref\ntxTZ\n";
    let oob: &[u8] = b"ZTxt<1,1>\nHello World!\nThis is an example of an OOB absolute reference <890,605>\nAnd {-050,+100} is an example of an OOB relative ref.\nbut [+00,+10] is valid at least. As is (1,5).\n<1, 6> and { ,1} aren't nor is {4,5]\n{7,6}<1,1><2,3>{+00,+00}{004,100}[+00,+60][+000,-100]<-000,-035>(-00,-00)txTZ\n";
    let mut every = String::from("ZTxt\n");
    for pool in 0..4 {
        let (o, c) = [('<', '>'), ('{', '}'), ('[', ']'), ('(', ')')][pool];
        every += &format!("{o}1,1{c}{o}01,02{c}{o}001,003{c}{o}+0,+0{c}{o}+01,-02{c}{o}-001,+003{c} xx\n");
    }
    every += "txTZ\n";
    for (name, doc) in [("normal", normal), ("oob", oob), ("every", every.as_bytes())] {
        let (d, size) = VerifiedDisassembler::make(zucchini_verified::dispatch::EXE_ZTF, doc).expect(name);
        assert_eq!(size, doc.len(), "{name}");
        assert_eq!(d.groups().len(), 24);
        check_image(name, doc);
        let mut trailing = doc.to_vec();
        trailing.extend_from_slice(b"TRAILING");
        check_image(name, &trailing);
        for cut in (0..doc.len()).step_by(7) {
            check_image(name, &doc[..cut]);
        }
    }
}

#[test]
fn dex_fixtures() {
    // `EXE_DEX` through the verified dispatcher (the glue is the verified adapter): all 42
    // reference types, reads over windows and writes, for every fixture (smali + real), and
    // wrong exe codes on them (covered by `check_image`'s code list).
    let Ok(root) = std::env::var("ZUCCHINI_DEX_TESTDATA") else {
        eprintln!("ZUCCHINI_DEX_TESTDATA unset: skipping");
        return;
    };
    let mut files = Vec::new();
    walk(std::path::Path::new(&root), &mut files);
    let mut n = 0;
    for p in files {
        let Ok(img) = std::fs::read(&p) else { continue };
        let Some((d, size)) = VerifiedDisassembler::make(zucchini_verified::dispatch::EXE_DEX, &img) else {
            panic!("{} must parse as DEX", p.display());
        };
        assert_eq!(size, img.len());
        assert_eq!(d.groups().len(), 42);
        // 3 MB images: the reads dominate, keep the tag set smaller there.
        let tags = if img.len() > 1 << 20 { 12 } else { 42 };
        check_image_tags(&p.display().to_string(), &img, tags);
        let mut trailing = img.clone();
        trailing.extend_from_slice(b"TRAILING");
        assert!(VerifiedDisassembler::make(zucchini_verified::dispatch::EXE_DEX, &trailing).map(|(_, s)| s) == Some(size));
        n += 1;
    }
    assert!(n >= 10, "expected the 10 DEX fixtures under {root}, found {n}");
}

#[test]
fn dex_synthetic_and_garbage() {
    // Junk and truncated DEX headers are rejected by both sides.
    let mut hdr = vec![0u8; 112];
    hdr[..8].copy_from_slice(b"dex\n039\0");
    check_image("dex header only", &hdr);
    hdr[32..36].copy_from_slice(&112u32.to_le_bytes());
    hdr[52..56].copy_from_slice(&112u32.to_le_bytes());
    check_image("dex header + map off", &hdr);
}
