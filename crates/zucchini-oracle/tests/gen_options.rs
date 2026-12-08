//! Phase 9a differential tests: generation options (`-impose`, `-start-scan-at`) of the Rust port
//! vs. stock Chromium Zucchini (C++). Rust output must be byte identical to C++, C++ must apply
//! the Rust patch, and certification must never replace the candidate.
//!
//! ELF cases come from `$ZUCCHINI_ELF_TESTDATA` and are skipped when it is unset.

use zucchini::{GenerateOptions, generate_patch_with, generate_patch_with_uncertified};
use zucchini_oracle::{cpp_apply, cpp_generate_with};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() % 256) as u8).collect()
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

/// One case: Rust vs C++ with `opts`. Returns whether the outputs are byte identical (both
/// failing with a status counts as identical when the statuses agree).
fn check(name: &str, old: &[u8], new: &[u8], opts: &GenerateOptions) -> bool {
    let rust = generate_patch_with_uncertified(old, new, opts);
    let cpp = cpp_generate_with(
        old,
        new,
        opts.raw,
        opts.imposed_matches.as_deref(),
        opts.start_scan_at.unwrap_or(0),
    );
    match (&rust, &cpp) {
        (Ok(r), Ok(c)) => {
            if let Err(rc) = cpp_apply(old, c) {
                // C++ cannot apply its own patch (an imposed element that the disassembler
                // parses differently from generation time). Nothing to compare for apply;
                // certification must repair it with a patch that applies.
                eprintln!("{name}: C++ cannot apply its own patch (status {rc}); checking certified fallback");
                // Upstream bug we deliberately do not reproduce (docs/PORTING.md): our generator
                // fails such elements, so our patch must apply under both appliers.
                let out = cpp_apply(old, r).unwrap_or_else(|rc| panic!("{name}: C++ apply of Rust patch failed {rc}"));
                assert!(out == new, "{name}: C++ apply of Rust patch differs from new");
                assert!(zucchini::apply(old, r).unwrap() == new, "{name}: Rust apply of Rust patch wrong");
                let certified = generate_patch_with(old, new, opts).unwrap();
                assert!(zucchini::apply(old, &certified).unwrap() == new, "{name}: certified patch wrong");
                assert!(cpp_apply(old, &certified).unwrap() == new, "{name}: C++ apply of certified patch wrong");
                return true;
            }
            let out = cpp_apply(old, r).unwrap_or_else(|rc| panic!("{name}: C++ apply of Rust patch failed {rc}"));
            assert!(out == new, "{name}: C++ apply of Rust patch differs from new");
            let out = zucchini::apply(old, r).unwrap_or_else(|e| panic!("{name}: Rust apply failed: {e}"));
            assert!(out == new, "{name}: Rust apply of Rust patch differs from new");
            let certified = generate_patch_with(old, new, opts).unwrap();
            assert!(&certified == r, "{name}: certification replaced the candidate");
            if r != c {
                eprintln!("{name}: NOT identical (rust {} bytes, cpp {} bytes)", r.len(), c.len());
            }
            r == c
        }
        (Err(e), Err(rc)) => {
            eprintln!("{name}: both fail (rust {:?}, cpp {rc})", e.status);
            i32::from(e.status.code()) == *rc
        }
        _ => {
            eprintln!("{name}: success mismatch: rust ok={} cpp ok={}", rust.is_ok(), cpp.is_ok());
            false
        }
    }
}

fn imposed(spec: &str) -> GenerateOptions {
    GenerateOptions { imposed_matches: Some(spec.to_string()), ..Default::default() }
}

fn scan(at: u32) -> GenerateOptions {
    GenerateOptions { start_scan_at: Some(at), ..Default::default() }
}

fn report(what: &str, results: Vec<(String, bool)>) {
    let n_ok = results.iter().filter(|(_, ok)| *ok).count();
    eprintln!("{what}: byte-identical {n_ok}/{}", results.len());
    let bad: Vec<_> = results.iter().filter(|(_, ok)| !*ok).map(|(n, _)| n.clone()).collect();
    assert!(bad.is_empty(), "{what}: not identical: {bad:?}");
}

type NamedPair = (&'static str, Vec<u8>, Vec<u8>);
type Composite = (String, Vec<u8>, Vec<u8>, Vec<(usize, usize, usize, usize)>);

fn pe_pairs() -> Vec<NamedPair> {
    vec![
        ("setup1->setup2", testdata("setup1.exe"), testdata("setup2.exe")),
        ("chrome64_1->chrome64_2", testdata("chrome64_1.exe"), testdata("chrome64_2.exe")),
    ]
}

/// Specs valid or invalid for any pair of images at least 4096 bytes long.
fn generic_specs(old_len: usize, new_len: usize) -> Vec<String> {
    let (o, n) = (old_len, new_len);
    vec![
        format!("0+{o}=0+{n}"),
        format!("0+{}=0+{}", o / 2, n / 2),
        format!("{}+{}={}+{}", o / 4, o / 2, n / 4, n / 2),
        format!("0+{}=0+{},{}+{}={}+{}", o / 2, n / 2, o / 2, o - o / 2, n / 2, n - n / 2),
        // Imposed pair partially covering; same old region used twice (allowed).
        format!("0+{o}=0+{},0+{o}={}+{}", n / 3, n / 2, n / 3),
        // Raw / unknown-type regions are forgiven and ignored.
        format!("{}+4000=100+4000", o - 4100),
        // Errors (C++ falls back to a raw patch).
        String::new(),
        format!("0+{}=0+{n}", o + 1),
        format!("0+{o}=0+{}", n + 1),
        "0+0=0+10".to_string(),
        "0+10=0+0".to_string(),
        format!("0+{o}=0+{n},0+{o}=1+10"),
        format!("0+{o}=0+{n} "),
        format!("0+{o}=0+{n},"),
        ",".to_string(),
        "x".to_string(),
        "4294967296+1=0+1".to_string(),
        "1+2".to_string(),
    ]
}

#[test]
fn imposed_pe() {
    let mut res = Vec::new();
    for (name, old, new) in pe_pairs() {
        for spec in generic_specs(old.len(), new.len()) {
            res.push((format!("{name} [{spec}]"), check(&format!("{name} [{spec}]"), &old, &new, &imposed(&spec))));
        }
    }
    report("imposed PE", res);
}

fn composites() -> Vec<Composite> {
    // (name, old, new, [(old_off, old_len, new_off, new_len) of embedded PEs])
    let mut rng = Rng::new(0x0149_05ED);
    let (s1, s2) = (testdata("setup1.exe"), testdata("setup2.exe"));
    let (c1, c2) = (testdata("chrome64_1.exe"), testdata("chrome64_2.exe"));
    let mut v = Vec::new();
    let (p1, q1, p2, q2) = (rng.bytes(1500), rng.bytes(3000), rng.bytes(2500), rng.bytes(777));
    let old = [p1.as_slice(), &s1, &q1].concat();
    let new = [p2.as_slice(), &s2, &q2].concat();
    v.push(("rand+setup+rand".to_string(), old, new, vec![(p1.len(), s1.len(), p2.len(), s2.len())]));
    let pad = rng.bytes(5000);
    let old = [s1.as_slice(), &pad, &c1].concat();
    let new = [s2.as_slice(), &pad, &c2].concat();
    v.push((
        "setup+pad+chrome".to_string(),
        old,
        new,
        vec![(0, s1.len(), 0, s2.len()), (s1.len() + pad.len(), c1.len(), s2.len() + pad.len(), c2.len())],
    ));
    v
}

#[test]
fn imposed_composites() {
    let mut res = Vec::new();
    for (name, old, new, exes) in composites() {
        let mut specs = generic_specs(old.len(), new.len());
        let exe_specs: Vec<String> =
            exes.iter().map(|&(oo, ol, no, nl)| format!("{oo}+{ol}={no}+{nl}")).collect();
        specs.extend(exe_specs.iter().cloned());
        specs.push(exe_specs.join(","));
        // Reversed order and a junk region next to the executables.
        let rev: Vec<_> = exe_specs.iter().rev().cloned().collect();
        specs.push(rev.join(","));
        specs.push(format!("{},0+1000=0+1000", exe_specs[0]));
        specs.push(format!("{},100+1000=100+1000", exe_specs[0]));
        // Raw-imposed region only (random data both sides).
        specs.push(format!("{}+1000={}+1000", exes[0].0.saturating_sub(1000), exes[0].2.saturating_sub(1000)));
        // First exe's old region against the second exe's new region (type match, mismatched content).
        if exes.len() > 1 {
            specs.push(format!("{}+{}={}+{}", exes[0].0, exes[0].1, exes[1].2, exes[1].3));
        }
        // Executable region inside a longer region (detector sees only the prefix).
        specs.push(format!("{}+{}={}+{}", exes[0].0, exes[0].1 / 2, exes[0].2, exes[0].3 / 2));
        // A PE type mismatching an unknown-type region.
        specs.push(format!("{}+{}=0+3000", exes[0].0, exes[0].1));
        for spec in specs {
            let n = format!("{name} [{spec}]");
            res.push((n.clone(), check(&n, &old, &new, &imposed(&spec))));
        }
    }
    report("imposed composites", res);
}

#[test]
fn imposed_overrides_raw_and_scan() {
    let (name, old, new) = {
        let p = &pe_pairs()[0];
        (p.0, p.1.clone(), p.2.clone())
    };
    let spec = format!("0+{}=0+{}", old.len(), new.len());
    let mut res = Vec::new();
    let mut o = imposed(&spec);
    o.raw = true;
    res.push(("imposed+raw".to_string(), check(&format!("{name} imposed+raw"), &old, &new, &o)));
    o.start_scan_at = Some(12345);
    res.push(("imposed+raw+scan".to_string(), check(&format!("{name} imposed+raw+scan"), &old, &new, &o)));
    // Empty imposed string means default detection.
    let mut o = imposed("");
    o.start_scan_at = Some(5);
    res.push(("empty imposed+scan".to_string(), check("empty imposed+scan", &old, &new, &o)));
    report("imposed option precedence", res);
}

#[test]
fn start_scan_at_composites() {
    let mut res = Vec::new();
    for (name, old, new, exes) in composites() {
        let mut offsets: Vec<u32> = vec![0, 1, 100, 4000, u32::MAX, u32::MAX - 1];
        for &(oo, ol, no, nl) in &exes {
            for base in [oo, no] {
                for d in [-1i64, 0, 1, 2, 64, 1000] {
                    offsets.push((base as i64 + d).max(0) as u32);
                }
            }
            for end in [oo + ol, no + nl] {
                for d in [-1i64, 0, 1, 5000] {
                    offsets.push((end as i64 + d).max(0) as u32);
                }
            }
        }
        for len in [old.len(), new.len()] {
            for d in [-1i64, 0, 1, 1 << 20] {
                offsets.push((len as i64 + d).clamp(0, u32::MAX as i64) as u32);
            }
        }
        offsets.sort_unstable();
        offsets.dedup();
        for at in offsets {
            let n = format!("{name} scan@{at}");
            res.push((n.clone(), check(&n, &old, &new, &scan(at))));
        }
    }
    report("start_scan_at composites", res);
}

#[test]
fn start_scan_at_pe_pairs_and_raw() {
    let mut res = Vec::new();
    for (name, old, new) in pe_pairs() {
        for at in [0u32, 1, 2, 0x40, 0x1000, 100_000, old.len() as u32, new.len() as u32 + 7, u32::MAX] {
            let n = format!("{name} scan@{at}");
            res.push((n.clone(), check(&n, &old, &new, &scan(at))));
        }
        // Meaningless under -raw, but accepted.
        let mut o = scan(77);
        o.raw = true;
        res.push((format!("{name} raw+scan"), check(&format!("{name} raw+scan"), &old, &new, &o)));
    }
    report("start_scan_at PE", res);
}

fn elf_pairs() -> Option<Vec<NamedPair>> {
    let pairs = [
        ("x64 hello->coreutils", "x86_64/hello/bin/hello", "x86_64/coreutils/bin/coreutils"),
        ("i686 sed->grep", "i686/gnused/bin/sed", "i686/gnugrep/bin/grep"),
        ("armv7l sed->grep", "armv7l/gnused/bin/sed", "armv7l/gnugrep/bin/grep"),
        ("aarch64 hello->coreutils", "aarch64/hello/bin/hello", "aarch64/coreutils/bin/coreutils"),
        ("aarch64 cu->cuf", "aarch64/coreutils/bin/coreutils", "aarch64/coreutils-full/bin/coreutils"),
    ];
    let mut v = Vec::new();
    for (n, a, b) in pairs {
        v.push((n, elf_file(a)?, elf_file(b)?));
    }
    Some(v)
}

#[test]
fn imposed_elf() {
    let Some(pairs) = elf_pairs() else {
        eprintln!("ZUCCHINI_ELF_TESTDATA is unset: skipping");
        return;
    };
    let mut res = Vec::new();
    for (name, old, new) in pairs {
        let (o, n) = (old.len(), new.len());
        let specs = [
            format!("0+{o}=0+{n}"),
            format!("0+{}=0+{}", o / 2, n / 2),
            format!("{}+{}={}+{}", o / 4, o / 2, n / 4, n / 2),
            // ELF header is at 0 in both: matching only the first pages still detects ELF.
            format!("0+{}=0+{}", o.min(n) / 3, o.min(n) / 3),
            format!("0+{o}=0+{n},0+{o}=1+2"),
            format!("0+{o}=0+{},0+{o}={}+{}", n / 2, n / 2, n - n / 2),
        ];
        for spec in specs {
            let nm = format!("{name} [{spec}]");
            res.push((nm.clone(), check(&nm, &old, &new, &imposed(&spec))));
        }
    }
    report("imposed ELF", res);
}

#[test]
fn start_scan_at_elf() {
    let Some(pairs) = elf_pairs() else {
        eprintln!("ZUCCHINI_ELF_TESTDATA is unset: skipping");
        return;
    };
    let mut res = Vec::new();
    for (name, old, new) in pairs {
        for at in [0u32, 1, 64, 0x1000, (old.len() / 2) as u32, old.len() as u32, u32::MAX] {
            let nm = format!("{name} scan@{at}");
            res.push((nm.clone(), check(&nm, &old, &new, &scan(at))));
        }
    }
    // Embedded ELF after a prefix: scan at 0 finds the outer (raw) data; scanning past the
    // prefix or inside it differs.
    let mut rng = Rng::new(0xE1F);
    if let (Some(a), Some(b)) = (elf_file("x86_64/hello/bin/hello"), elf_file("i686/gnused/bin/sed")) {
        let (pa, pb) = (rng.bytes(2000), rng.bytes(3333));
        let old = [pa.as_slice(), &a, &b].concat();
        let new = [pb.as_slice(), &a, &b].concat();
        for at in [0u32, 1, 2000, 2001, 3333, 3334, (2000 + a.len()) as u32, (3333 + a.len()) as u32] {
            let nm = format!("elf composite scan@{at}");
            res.push((nm.clone(), check(&nm, &old, &new, &scan(at))));
        }
        let spec = format!("2000+{}=3333+{},{}+{}={}+{}", a.len(), a.len(), 2000 + a.len(), b.len(), 3333 + a.len(), b.len());
        res.push(("elf composite imposed".into(), check("elf composite imposed", &old, &new, &imposed(&spec))));
    }
    report("start_scan_at ELF", res);
}

/// PE + padding + PE imposed as one element: the detector parses only the first PE, so the
/// disassembler size differs from the imposed size. C++ generates a patch that its own apply
/// rejects (upstream bug); the Rust generator fails the element instead and emits a raw gap.
#[test]
fn imposed_size_mismatch_composite() {
    let (s1, s2) = (testdata("setup1.exe"), testdata("setup2.exe"));
    let (c1, c2) = (testdata("chrome64_1.exe"), testdata("chrome64_2.exe"));
    let pad = Rng::new(0x5EED).bytes(5000);
    let old = [s1.as_slice(), &pad, &c1].concat();
    let new = [s2.as_slice(), &pad, &c2].concat();
    let opts = imposed(&format!("0+{}=0+{}", old.len(), new.len()));

    let ours = generate_patch_with_uncertified(&old, &new, &opts).unwrap();
    let certified = generate_patch_with(&old, &new, &opts).unwrap();
    assert!(certified == ours, "certification replaced the candidate");
    assert!(zucchini::apply(&old, &ours).unwrap() == new);
    assert!(cpp_apply(&old, &ours).unwrap() == new, "C++ apply rejects our patch");

    let cpp = cpp_generate_with(&old, &new, false, opts.imposed_matches.as_deref(), 0).unwrap();
    let rc = cpp_apply(&old, &cpp).expect_err("C++ apply of C++ patch should fail (upstream bug)");
    let literal = zucchini::generate_total(&old, &new, || Err(zucchini::Error::new(zucchini::Status::Fatal, "x")), None::<fn() -> Result<Vec<u8>, zucchini::Error>>).unwrap();
    eprintln!(
        "size mismatch: new {} bytes, ours {}, cpp {} (apply status {rc}), literal {}",
        new.len(), ours.len(), cpp.len(), literal.len()
    );
    assert!(ours.len() * 2 < new.len());
}
