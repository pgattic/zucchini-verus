//! Hostile-image self-checks of every verified disassembler through the
//! `Disassembler` adapter: mutated and truncated PE / ELF / DEX / ZTF images.
//! They replace the former comparisons against the unverified ports (the C++
//! oracle tests compare the verified code with C++ on real files and on
//! hostile patches). Checked: nothing panics, `size()` is within the image,
//! every reference read lies inside the image, windowed reads and writers are
//! total, and a writer only changes the body of the reference it writes.

use zucchini::disasm::Disassembler;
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
}

const ALL_TYPES: [ExecutableType; 8] = [
    ExecutableType::Win32X86,
    ExecutableType::Win32X64,
    ExecutableType::ElfX86,
    ExecutableType::ElfX64,
    ExecutableType::ElfAArch32,
    ExecutableType::ElfAArch64,
    ExecutableType::Dex,
    ExecutableType::Ztf,
];

fn mutate(rng: &mut Rng, image: &[u8]) -> Vec<u8> {
    let mut v = image.to_vec();
    for _ in 0..1 + rng.below(6) {
        let pos = if rng.below(2) == 0 { rng.below(v.len().min(0x400) as u64) } else { rng.below(v.len() as u64) } as usize;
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

/// Exercises `image` as `t`; returns whether it parsed.
fn exercise(rng: &mut Rng, image: &[u8], t: ExecutableType, pristine: bool) -> bool {
    let Some(mut d) = Disassembler::make(image, t) else { return false };
    let size = d.size();
    assert!(size <= image.len());
    let img = &image[..size];
    for g in d.reference_groups() {
        let width = g.width as usize;
        let Ok(all) = d.try_read_references(g.type_tag, 0, size as u32) else { continue };
        for r in &all {
            assert!(r.location as usize + width <= size, "reference body out of bounds ({t:?})");
        }
        for _ in 0..6 {
            let lo = rng.below(size as u64 + 1) as u32;
            let hi = lo + rng.below(size as u64 + 1 - lo as u64) as u32;
            let _ = d.try_read_references(g.type_tag, lo, hi);
        }
        let mut copy = img.to_vec();
        let mut w = d.make_writer(g.type_tag);
        for r in &all {
            let _ = w.put_next(&mut copy, Reference { location: r.location, target: r.target });
        }
        for (i, (a, b)) in copy.iter().zip(img).enumerate() {
            if a != b {
                assert!(
                    all.iter().any(|r| (r.location as usize) <= i && i < r.location as usize + width),
                    "{t:?}: byte {i:#x} changed outside any reference"
                );
            }
        }
        if pristine {
            assert!(copy == img, "{t:?}: writing back the read references changed the image");
        }
        let mut w = d.make_writer(g.type_tag);
        let mut junk = img.to_vec();
        let _ = w.put_next(&mut junk, Reference { location: size as u32, target: 0 });
        let _ = w.put_next(&mut junk, Reference { location: u32::MAX, target: u32::MAX });
    }
    // Unknown tags are handled.
    let _ = d.try_read_references(TypeTag(200), 0, size as u32);
    true
}

fn read_env(var: &str, rel: &str) -> Option<Vec<u8>> {
    let root = std::env::var(var).ok()?;
    let p = format!("{root}/{rel}");
    Some(std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}")))
}

fn run(name: &str, image: &[u8], rounds: usize, seed: u64) {
    let mut rng = Rng(seed);
    let mut native = None;
    for t in ALL_TYPES {
        if exercise(&mut rng, image, t, true) {
            native = Some(t);
        }
    }
    let t = native.unwrap_or_else(|| panic!("{name}: parsed as no type"));
    let mut parsed = 0;
    for _ in 0..rounds {
        let m = mutate(&mut rng, image);
        for ty in [t, ALL_TYPES[rng.below(8) as usize]] {
            if exercise(&mut rng, &m, ty, false) {
                parsed += 1;
            }
        }
    }
    assert!(parsed > 0, "{name}: no mutant parsed");
    // Every truncation point inside the headers.
    for c in 0..image.len().min(0x300) {
        exercise(&mut rng, &image[..c], t, false);
    }
}

#[test]
fn pe_images() {
    let root = std::env::var("ZUCCHINI_REFERENCE_DIR").expect("run through `nix develop`");
    for f in ["setup1.exe", "chrome64_1.exe"] {
        let image = std::fs::read(format!("{root}/testdata/{f}")).unwrap();
        run(f, &image, 150, 0xA11CE);
    }
}

#[test]
fn elf_images() {
    for (rel, seed) in [
        ("i686/gnused/bin/sed", 1u64),
        ("x86_64/hello/bin/hello", 2),
        ("armv7l/gnused/bin/sed", 3),
        ("aarch64/hello/bin/hello", 4),
    ] {
        let Some(image) = read_env("ZUCCHINI_ELF_TESTDATA", rel) else {
            eprintln!("ZUCCHINI_ELF_TESTDATA is unset: skipping");
            return;
        };
        run(rel, &image, 120, seed);
    }
}

#[test]
fn ztf_documents() {
    let docs: [&[u8]; 3] = [
        b"ZTxt\nHello World!\nThis is an example of an absolute reference <<1,1>>\nAnd {-01,+05} is an example of a relative ref\ntxTZ\nTRAILING DATA",
        b"ZTxt<1,1>\nHello World!\nbut [+00,+10] is valid at least. As is (1,5).\n{7,6}<1,1><2,3>{+00,+00}{004,100}[+00,+60]<-000,-035>(-00,-00)txTZ\n",
        b"ZTxt\n<1,1>\n{+01,+01}\ntxTZ\n",
    ];
    for (i, d) in docs.iter().enumerate() {
        run(&format!("ztf{i}"), d, 3000, 0x2F + i as u64);
    }
}
