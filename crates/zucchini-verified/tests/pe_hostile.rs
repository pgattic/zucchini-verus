//! Hostile-input self-checks of the verified Win32 disassembler
//! (`zucchini_verified::pe::win32`) and address translator: mutated and
//! truncated PE images, and random translator units. They replace the former
//! comparisons against the unverified port (the C++ oracle tests compare the
//! verified code with C++ on real PE files); here the properties are totality
//! (nothing panics), structural sanity of everything read, and write
//! confinement (a writer only touches the bytes of the reference it writes).

use zucchini_verified::disasm_model::Reference;
use zucchini_verified::pe::address_translator as vt;
use zucchini_verified::pe::win32::DisassemblerWin32;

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
        self.next() % n
    }
    /// A u32 from one of several distributions (small, near bounds, uniform).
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
    let p = format!(
        "{}/testdata/{}",
        std::env::var("ZUCCHINI_REFERENCE_DIR").expect("ZUCCHINI_REFERENCE_DIR is unset: run through `nix develop`"),
        name
    );
    std::fs::read(p).unwrap()
}

fn is_x64(image: &[u8]) -> bool {
    zucchini_verified::pe::type_win_pe::parse_pe_headers(image, true).is_some()
}

/// Parses `image` as `x64` and exercises every reader and writer. Returns
/// whether the image parsed. `pristine` additionally requires that writing back
/// every reference that was read reproduces the image exactly.
fn exercise(rng: &mut Rng, image: &[u8], x64: bool, pristine: bool) -> bool {
    let Some(mut d) = DisassemblerWin32::parse(image, x64) else { return false };
    let size = d.size();
    assert!(size <= image.len(), "disassembler size beyond the image");
    let img = &image[..size];
    for g in d.reference_groups() {
        let width = g.width as usize;
        let all = match d.try_read_references(g.type_tag, 0, size as u32) {
            Ok(v) => v,
            Err(_) => continue, // C++ would abort a CHECK here
        };
        let mut prev: Option<u32> = None;
        for r in &all {
            assert!(r.location as usize + width <= size, "reference body out of bounds");
            if let Some(p) = prev {
                assert!(p <= r.location, "references not sorted by location");
            }
            prev = Some(r.location);
        }
        // Random sub-ranges: no panic; results stay inside the range.
        for _ in 0..8 {
            let lo = rng.below(size as u64 + 1) as u32;
            let hi = lo + rng.below((size as u64 + 1) - lo as u64) as u32;
            if let Ok(part) = d.try_read_references(g.type_tag, lo, hi) {
                for r in part {
                    assert!(r.location >= lo && r.location < hi.max(lo + 1));
                }
            }
        }
        // Write every reference back; only reference bodies may change.
        let mut copy = img.to_vec();
        let mut w = d.make_writer(g.type_tag);
        for r in &all {
            let _ = w.put_next(&mut copy, Reference { location: r.location, target: r.target });
        }
        assert_eq!(copy.len(), img.len());
        for (i, (a, b)) in copy.iter().zip(img).enumerate() {
            if a != b {
                assert!(
                    all.iter().any(|r| (r.location as usize) <= i && i < r.location as usize + width),
                    "byte {i:#x} changed outside any reference"
                );
            }
        }
        if pristine {
            assert_eq!(copy, img, "write-back of type {} changed the image", g.type_tag);
        }
        // Out-of-range writes fail cleanly.
        let mut w = d.make_writer(g.type_tag);
        let mut junk = img.to_vec();
        let _ = w.put_next(&mut junk, Reference { location: size as u32, target: 0 });
        let _ = w.put_next(&mut junk, Reference { location: u32::MAX, target: u32::MAX });
    }
    true
}

#[test]
fn testdata_pe_roundtrip() {
    let mut rng = Rng(0xC0FFEE);
    for f in FILES {
        let image = load(f);
        let x64 = is_x64(&image);
        assert!(exercise(&mut rng, &image, x64, true), "{f} must parse");
        // The wrong bitness is rejected.
        assert!(!exercise(&mut rng, &image, !x64, true), "{f} wrong bitness");
    }
}

fn mutate(rng: &mut Rng, image: &[u8], hdr_end: usize, reloc: Option<(usize, usize)>) -> Vec<u8> {
    let mut v = image.to_vec();
    let n = 1 + rng.below(6) as usize;
    for _ in 0..n {
        let pos = match rng.below(5) {
            0..=2 => rng.below(hdr_end.min(v.len()) as u64) as usize,
            3 => match reloc {
                Some((o, s)) if s > 0 && o + s <= v.len() => o + rng.below(s as u64) as usize,
                _ => rng.below(v.len() as u64) as usize,
            },
            _ => rng.below(v.len() as u64) as usize,
        };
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

#[test]
fn mutated_pe_headers() {
    let mut rng = Rng(0xDEAD_BEEF_1234_5678);
    let mut parsed = 0usize;
    let mut total = 0usize;
    for f in FILES {
        let image = load(f);
        let x64 = is_x64(&image);
        // Region of the base relocation directory, to aim mutations at it.
        let region = DisassemblerWin32::parse(&image, x64).and_then(|d| {
            let h = zucchini_verified::pe::type_win_pe::parse_pe_headers(&image, x64)?;
            Some((d.translator.rva_to_offset(h.reloc_dir_rva) as usize, h.reloc_dir_size as usize))
        });
        for _ in 0..700 {
            let m = mutate(&mut rng, &image, 0x400, region);
            for x in [x64, !x64] {
                total += 1;
                if exercise(&mut rng, &m, x, false) {
                    parsed += 1;
                }
            }
        }
    }
    assert!(parsed > 200, "only {parsed}/{total} mutants parsed");
}

#[test]
fn truncated_pe() {
    let mut rng = Rng(77);
    let image = load("setup1.exe");
    let x64 = is_x64(&image);
    // Every truncation point inside the headers, then a sample of the rest.
    let mut cuts: Vec<usize> = (0..0x400).collect();
    for _ in 0..200 {
        cuts.push(rng.below(image.len() as u64) as usize);
    }
    for c in cuts {
        exercise(&mut rng, &image[..c], x64, false);
    }
}

/// Random translator units: initialization is total, a failed initialization
/// leaves the translator empty, and on success valid RVAs round-trip through
/// their file offsets.
#[test]
fn translator_random_units() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    let mut successes = 0;
    for it in 0..60_000 {
        let n = rng.below(7) as usize;
        let small = [6u32, 20, 60, 400][rng.below(4) as usize];
        let mut units = Vec::new();
        for _ in 0..n {
            let (ob, rb) = (rng.val(small), rng.val(small));
            let rs = rng.val(small / 2 + 2);
            let os = if rng.below(3) == 0 { rs } else { rng.val(small / 2 + 2) };
            units.push(vt::Unit { offset_begin: ob, offset_size: os, rva_begin: rb, rva_size: rs });
        }
        // Frequently derive units that overlap consistently.
        if n >= 2 && rng.below(2) == 0 {
            let u0 = vt::Unit { offset_begin: units[0].offset_begin, offset_size: units[0].offset_size, rva_begin: units[0].rva_begin, rva_size: units[0].rva_size };
            let d = rng.below(small as u64 / 2 + 1) as u32;
            units[1] = vt::Unit {
                offset_begin: u0.offset_begin.wrapping_add(d),
                offset_size: rng.val(small / 2 + 2),
                rva_begin: u0.rva_begin.wrapping_add(d),
                rva_size: rng.val(small / 2 + 2),
            };
        }
        let desc: Vec<(u32, u32, u32, u32)> = units.iter().map(|u| (u.offset_begin, u.offset_size, u.rva_begin, u.rva_size)).collect();
        let mut tr = vt::AddressTranslator::new();
        if tr.initialize(units.clone()) == vt::TranslatorStatus::Success {
            successes += 1;
            for _ in 0..40 {
                let x = rng.val(small * 2);
                let off = tr.rva_to_offset(x);
                assert_eq!(off != vt::INVALID_OFFSET, tr.is_rva_valid(x), "iter {it}: {desc:?}");
                let _ = tr.offset_to_rva(x);
                if off != vt::INVALID_OFFSET && off < tr.fake_offset_begin() {
                    assert_eq!(tr.offset_to_rva(off), x, "iter {it}: {desc:?} x={x}");
                }
            }
        } else {
            // A failed initialize leaves the translator untouched.
            assert!(tr.units_sorted_by_offset.is_empty());
            assert_eq!(tr.fake_offset_begin(), 0);
        }
    }
    assert!(successes > 5_000, "only {successes} successful initializations");
}
