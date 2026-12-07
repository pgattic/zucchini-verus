//! Hostile-input tests of the verified applier (`zucchini::apply`, with the
//! trusted `Disasm` boundary) on executable patches: PE pairs from the C++
//! testdata and ELF pairs from `$ZUCCHINI_ELF_TESTDATA` (skipped when unset),
//! unmodified, mutated, and with hostile old images. The applier must be total
//! (no panic), and whenever it succeeds the output must have the size and CRC
//! stored in the patch header. The comparison of these outcomes with C++ lives
//! in `zucchini-oracle` (`hostile_patches_agree_crc_fixed`, `hostile_pe_patches_agree`).

use zucchini::crc32::calculate_crc32;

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
    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
}

fn testdata(name: &str) -> Vec<u8> {
    let p = format!("{}/testdata/{name}", std::env::var("ZUCCHINI_REFERENCE_DIR").expect("ZUCCHINI_REFERENCE_DIR is unset: run through `nix develop`"));
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn elf_file(rel: &str) -> Option<Vec<u8>> {
    let root = std::env::var("ZUCCHINI_ELF_TESTDATA").ok()?;
    let p = format!("{root}/{rel}");
    Some(std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}")))
}

fn code(r: &Result<Vec<u8>, zucchini::Error>) -> Option<u8> {
    r.as_ref().err().map(|e| e.status.code())
}

/// Outcome tally: Ok, Fatal, InvalidNewImage, InvalidOldImage, PatchReadError.
#[derive(Default, Debug)]
struct Tally([usize; 5]);

fn agree(old: &[u8], patch: &[u8], t: &mut Tally) {
    let v = zucchini::apply(old, patch);
    if let Ok(out) = &v {
        // T2: a successful apply has the size and CRC of the patch header.
        assert_eq!(out.len(), u32::from_le_bytes(patch[16..20].try_into().unwrap()) as usize, "new_size");
        assert_eq!(calculate_crc32(out), u32::from_le_bytes(patch[20..24].try_into().unwrap()), "new_crc");
    }
    // Deterministic.
    assert_eq!(code(&v), code(&zucchini::apply(old, patch)), "status differs between runs");
    let i = match code(&v) {
        None => 0,
        Some(10) => 1,
        Some(7) => 2,
        Some(6) => 3,
        _ => 4,
    };
    t.0[i] += 1;
}

/// Fixes `new_crc` so a mutation can reach the success path.
fn fix_crc(old: &[u8], patch: &mut [u8]) {
    if let Ok(out) = zucchini::apply::apply_without_new_check(old, patch) {
        let crc = calculate_crc32(&out);
        patch[20..24].copy_from_slice(&crc.to_le_bytes());
    }
}

fn mutate(rng: &mut Rng, patch: &mut Vec<u8>) {
    for _ in 0..1 + rng.below(3) {
        let len = patch.len();
        if len < 64 {
            return;
        }
        // Reference deltas, extra targets and the raw delta live near the end of an element;
        // the equivalence streams near its start.
        let idx = match rng.below(4) {
            0 => rng.below(len),
            1 | 2 => len - 1 - rng.below((len / 8).max(1)),
            _ => 50 + rng.below(len / 8),
        };
        match rng.below(7) {
            0 => patch[idx] ^= 1 << rng.below(8),
            1 => patch[idx] = rng.next() as u8,
            2 => patch[idx] = patch[idx].wrapping_add(1),
            3 => patch[idx] = patch[idx].wrapping_sub(1),
            4 => patch[idx] ^= 0x80,
            5 => patch.truncate(idx.max(1)),
            _ => patch[idx] = rng.below(4) as u8,
        }
    }
}

fn run_pair(name: &str, old: &[u8], new: &[u8], mutations: usize, seed: u64) {
    let patch = zucchini::generate_patch_unchecked(old, new).unwrap();
    let mut t = Tally::default();
    // The intact patch reproduces `new`.
    assert_eq!(zucchini::apply(old, &patch).unwrap(), new, "{name}");
    agree(old, &patch, &mut t);
    let mut rng = Rng(seed);
    for k in 0..mutations {
        let mut p = patch.clone();
        mutate(&mut rng, &mut p);
        if k % 4 != 0 {
            fix_crc(old, &mut p);
        }
        agree(old, &p, &mut t);
    }
    // Hostile old images: flips anywhere (headers, relocs, code) with the intact patch,
    // CRC check disabled by patching the stored old_crc where possible.
    for _ in 0..mutations / 4 {
        let mut o2 = old.to_vec();
        for _ in 0..1 + rng.below(3) {
            let i = rng.below(o2.len());
            o2[i] ^= 1 << rng.below(8);
        }
        let mut p = patch.clone();
        p[12..16].copy_from_slice(&calculate_crc32(&o2).to_le_bytes());
        fix_crc(&o2, &mut p);
        agree(&o2, &p, &mut t);
    }
    eprintln!("{name}: [Ok, Fatal, InvalidNew, InvalidOld, Read] = {:?}", t.0);
    assert!(t.0[0] > 1, "{name}: no mutated patch applied successfully");
}

#[test]
fn pe_setup() {
    let (a, b) = (testdata("setup1.exe"), testdata("setup2.exe"));
    run_pair("setup1 -> setup2", &a, &b, 400, 0x5EED_0001);
    run_pair("setup2 -> setup1", &b, &a, 200, 0x5EED_0002);
}

#[test]
fn elf_pairs() {
    let Some(sed) = elf_file("i686/gnused/bin/sed") else {
        eprintln!("ZUCCHINI_ELF_TESTDATA is unset: skipping");
        return;
    };
    let grep = elf_file("i686/gnugrep/bin/grep").unwrap();
    let hello = elf_file("x86_64/hello/bin/hello").unwrap();
    let cu = elf_file("x86_64/coreutils/bin/coreutils").unwrap();
    run_pair("i686 sed -> grep", &sed, &grep, 300, 0x5EED_0003);
    run_pair("x86_64 hello -> coreutils", &hello, &cu, 300, 0x5EED_0004);
}

#[test]
fn certified_generation_keeps_exe_patches() {
    // generate_patch certifies with the verified apply; for a well-formed pair the
    // generator's candidate must be kept (byte-identical to the unchecked patch).
    let (a, b) = (testdata("setup1.exe"), testdata("setup2.exe"));
    let unchecked = zucchini::generate_patch_unchecked(&a, &b).unwrap();
    let certified = zucchini::generate_patch(&a, &b).unwrap();
    assert!(certified == unchecked, "certify replaced the candidate");
    assert_eq!(zucchini::apply(&a, &certified).unwrap(), b);
}
