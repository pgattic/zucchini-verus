#![allow(clippy::vec_init_then_push)]
//! Phase 4 differential tests for ELF (x86, x64, AArch32, AArch64): Rust port vs. stock Chromium
//! Zucchini (C++).
//!
//! Inputs come from `$ZUCCHINI_ELF_TESTDATA` (see docs/PHASE4.md); every test skips with a note
//! when it is unset.

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use zucchini::disasm::{
    DisassemblerElfAArch32, DisassemblerElfAArch64, DisassemblerElfX64, DisassemblerElfX86,
};
use zucchini_oracle::{cpp_apply, cpp_generate};

// ---------- PRNG ----------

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
    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
    fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi - lo + 1)
    }
}

// ---------- inputs ----------

fn elf_file(rel: &str) -> Option<Vec<u8>> {
    let root = std::env::var("ZUCCHINI_ELF_TESTDATA").ok()?;
    let p = format!("{root}/{rel}");
    Some(std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}")))
}

fn testdata(name: &str) -> Vec<u8> {
    let p = format!("{}/testdata/{name}", std::env::var("ZUCCHINI_REFERENCE_DIR").expect("ZUCCHINI_REFERENCE_DIR is unset: run through `nix develop`"));
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

macro_rules! skip_without_data {
    () => {
        if std::env::var("ZUCCHINI_ELF_TESTDATA").is_err() {
            eprintln!("ZUCCHINI_ELF_TESTDATA is unset: skipping");
            return;
        }
    };
}

struct Corpus {
    x64_cu: Vec<u8>,
    x64_cuf: Vec<u8>,
    x64_hello: Vec<u8>,
    i686_cu: Vec<u8>,
    i686_sed: Vec<u8>,
    i686_grep: Vec<u8>,
}

fn corpus() -> Corpus {
    Corpus {
        x64_cu: elf_file("x86_64/coreutils/bin/coreutils").unwrap(),
        x64_cuf: elf_file("x86_64/coreutils-full/bin/coreutils").unwrap(),
        x64_hello: elf_file("x86_64/hello/bin/hello").unwrap(),
        i686_cu: elf_file("i686/coreutils/bin/coreutils").unwrap(),
        i686_sed: elf_file("i686/gnused/bin/sed").unwrap(),
        i686_grep: elf_file("i686/gnugrep/bin/grep").unwrap(),
    }
}

type Case = (String, Vec<u8>, Vec<u8>);

/// Natural pairs (both directions); all differ byte-wise.
fn natural_pairs(c: &Corpus) -> Vec<Case> {
    let mut v = Vec::new();
    let mut add = |a_name: &str, a: &Vec<u8>, b_name: &str, b: &Vec<u8>| {
        assert!(a != b, "{a_name}/{b_name}: identical inputs");
        v.push((format!("{a_name} -> {b_name}"), a.clone(), b.clone()));
        v.push((format!("{b_name} -> {a_name}"), b.clone(), a.clone()));
    };
    add("x64 coreutils", &c.x64_cu, "x64 coreutils-full", &c.x64_cuf);
    add("x64 hello", &c.x64_hello, "x64 coreutils", &c.x64_cu);
    add("i686 sed", &c.i686_sed, "i686 grep", &c.i686_grep);
    add("i686 coreutils", &c.i686_cu, "i686 sed", &c.i686_sed);
    add("i686 coreutils", &c.i686_cu, "i686 grep", &c.i686_grep);
    v
}

// ---------- mutants ----------

/// Executable section headers (offset, size) and relocation section ranges of an ELF image of
/// any ported architecture.
type Layout = (Vec<(u64, u64)>, Vec<(usize, usize)>);

fn elf_layout(img: &[u8]) -> Option<Layout> {
    macro_rules! layout {
        ($d:expr) => {{
            let b = $d.base();
            let ex = b.exec_headers.iter().map(|h| (h.sh_offset, h.sh_size)).collect();
            let rl = b.reloc_section_dims.iter().map(|d| (d.region.lo(), d.region.hi())).collect();
            return Some((ex, rl));
        }};
    }
    if let Some(d) = DisassemblerElfX64::parse(img) {
        layout!(d)
    }
    if let Some(d) = DisassemblerElfX86::parse(img) {
        layout!(d)
    }
    if let Some(d) = DisassemblerElfAArch64::parse(img) {
        layout!(d)
    }
    if let Some(d) = DisassemblerElfAArch32::parse(img) {
        layout!(d)
    }
    None
}

/// Largest executable section of `img` as a byte range.
fn exec_range(img: &[u8]) -> (usize, usize) {
    let (hdrs, _) = elf_layout(img).expect("not a supported ELF image");
    let (o, s) = hdrs.into_iter().max_by_key(|h| h.1).expect("no exec section");
    (o as usize, (o + s) as usize)
}

/// Relocation section byte ranges.
fn reloc_ranges(img: &[u8]) -> Vec<(usize, usize)> {
    elf_layout(img).map(|l| l.1).unwrap_or_default()
}

/// Same-size mutations exercising rel32 / abs32 / reloc paths.
fn mutate_elf_variants(rng: &mut Rng, new: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let (lo, hi) = exec_range(new);
    let mut out = Vec::new();
    let mut a = new.to_vec();
    for _ in 0..300 {
        let at = rng.range(lo, hi - 1);
        a[at] ^= 1 << rng.below(8);
    }
    out.push(("flips", a));
    let mut b = new.to_vec();
    for _ in 0..200 {
        let at = rng.range(lo, hi - 8);
        let disp = (rng.below(0x40000) as u32).wrapping_sub(0x20000).to_le_bytes();
        let (op, n): ([u8; 2], usize) = match rng.below(5) {
            0 => ([0xE8, 0], 1),
            1 => ([0xE9, 0], 1),
            2 => ([0x0F, 0x80 + rng.below(16) as u8], 2),
            3 => ([0xFF, 0x15], 2),
            _ => ([0x8B, 0x05], 2),
        };
        b[at..at + n].copy_from_slice(&op[..n]);
        b[at + n..at + n + 4].copy_from_slice(&disp);
    }
    out.push(("inject-rel32", b));
    let mut c = new.to_vec();
    for _ in 0..6 {
        let n = rng.range(16, 2048.min((hi - lo) / 2));
        let (s, d) = (rng.range(lo, hi - n), rng.range(lo, hi - n));
        let blk = c[s..s + n].to_vec();
        c[d..d + n].copy_from_slice(&blk);
    }
    out.push(("block-moves", c));
    // Relocation entries (r_offset / r_info bytes) and abs pointers.
    let mut d = new.to_vec();
    let rr = reloc_ranges(new);
    if !rr.is_empty() {
        for _ in 0..80 {
            let (rlo, rhi) = rr[rng.below(rr.len())];
            let at = rng.range(rlo, rhi - 1);
            d[at] = rng.below(256) as u8;
        }
    }
    out.push(("reloc-flips", d));
    out
}

// ---------- default gen comparison ----------

struct DefaultGenResult {
    identical: bool,
    rust_ms: u128,
    cpp_ms: u128,
}

/// Rust default gen vs C++ default gen: byte identity (reported), C++ applies the Rust patch to
/// exactly `new`, Rust applies both patches, and the safety net never fires.
fn check_default_gen(name: &str, old: &[u8], new: &[u8]) -> DefaultGenResult {
    let t = std::time::Instant::now();
    let rust = zucchini::generate_patch_unchecked(old, new).unwrap_or_else(|e| panic!("{name}: rust gen failed: {e}"));
    let rust_ms = t.elapsed().as_millis();
    let t = std::time::Instant::now();
    let cpp = cpp_generate(old, new, false).unwrap_or_else(|rc| panic!("{name}: C++ gen failed {rc}"));
    let cpp_ms = t.elapsed().as_millis();

    let out = cpp_apply(old, &rust).unwrap_or_else(|rc| panic!("{name}: C++ apply of Rust patch failed {rc}"));
    assert!(out == new, "{name}: C++ apply of Rust patch differs from new");
    let out = zucchini::apply(old, &rust).unwrap_or_else(|e| panic!("{name}: Rust apply of Rust patch failed: {e}"));
    assert!(out == new, "{name}: Rust apply of Rust patch differs from new");
    let out = zucchini::apply(old, &cpp).unwrap_or_else(|e| panic!("{name}: Rust apply of C++ patch failed: {e}"));
    assert!(out == new, "{name}: Rust apply of C++ patch differs from new");
    let checked = zucchini::generate_patch(old, new).unwrap();
    assert!(checked == rust, "{name}: safety net fired (generate_patch != generate_patch_unchecked)");
    DefaultGenResult { identical: rust == cpp, rust_ms, cpp_ms }
}

fn run_default_gen_cases(cases: Vec<Case>) {
    let (mut n_ident, mut bad) = (0, Vec::new());
    for (name, old, new) in &cases {
        let r = check_default_gen(name, old, new);
        eprintln!("{name}: identical={} rust={}ms cpp={}ms", r.identical, r.rust_ms, r.cpp_ms);
        if r.identical {
            n_ident += 1;
        } else {
            bad.push(name.clone());
        }
    }
    eprintln!("ELF default gen byte-identical: {n_ident}/{}", cases.len());
    assert!(bad.is_empty(), "not byte-identical: {bad:?}");
}

#[test]
fn elf_default_gen_pairs_byte_identical() {
    skip_without_data!();
    run_default_gen_cases(natural_pairs(&corpus()));
}

#[test]
fn elf_default_gen_mutants_byte_identical() {
    skip_without_data!();
    let c = corpus();
    let mut rng = Rng::new(0xE1F0_0001);
    let mut cases = Vec::new();
    // Small pairs get every variant in both directions; the big coreutils pair gets one variant.
    for (name, old, new) in [
        ("x64 hello->coreutils", &c.x64_hello, &c.x64_cu),
        ("i686 sed->grep", &c.i686_sed, &c.i686_grep),
    ] {
        for (kind, m) in mutate_elf_variants(&mut rng, new) {
            cases.push((format!("{name}/{kind}/old->mut"), old.clone(), m.clone()));
            cases.push((format!("{name}/{kind}/mut->new"), m, new.clone()));
        }
    }
    for (kind, m) in mutate_elf_variants(&mut rng, &c.x64_cuf).into_iter().take(2) {
        cases.push((format!("x64 coreutils/{kind}/old->mut"), c.x64_cu.clone(), m));
    }
    for (kind, m) in mutate_elf_variants(&mut rng, &c.i686_sed).into_iter().skip(1).take(2) {
        cases.push((format!("i686 grep->sed/{kind}"), c.i686_grep.clone(), m));
    }
    run_default_gen_cases(cases);
}

fn composites(c: &Corpus) -> Vec<Case> {
    let mut rng = Rng::new(0xE1F0_C0DE);
    let s1 = testdata("setup1.exe");
    let s2 = testdata("setup2.exe");
    let rand = |rng: &mut Rng, n: usize| (0..n).map(|_| rng.below(256) as u8).collect::<Vec<u8>>();
    let cat = |parts: &[&[u8]]| parts.concat();
    let mut v: Vec<Case> = Vec::new();
    // ELF + PE.
    v.push(("sed+setup1 -> grep+setup2".into(), cat(&[&c.i686_sed, &s1]), cat(&[&c.i686_grep, &s2])));
    v.push(("setup1+sed -> setup2+grep".into(), cat(&[&s1, &c.i686_sed]), cat(&[&s2, &c.i686_grep])));
    v.push(("hello+setup1 -> hello+setup2".into(), cat(&[&c.x64_hello, &s1]), cat(&[&c.x64_hello, &s2])));
    v.push(("setup1+hello -> setup2".into(), cat(&[&s1, &c.x64_hello]), s2.clone()));
    // x86 ELF + x64 ELF.
    v.push(("sed+hello -> grep+hello".into(), cat(&[&c.i686_sed, &c.x64_hello]), cat(&[&c.i686_grep, &c.x64_hello])));
    v.push(("hello+sed -> sed+hello".into(), cat(&[&c.x64_hello, &c.i686_sed]), cat(&[&c.i686_sed, &c.x64_hello])));
    // ELF embedded in random data.
    for k in 0..3 {
        let (p1, q1) = (rand(&mut rng, 1000 + k * 4000), rand(&mut rng, 3000));
        let (p2, q2) = (rand(&mut rng, 2000 + k * 777), rand(&mut rng, 100 + k * 5000));
        v.push((
            format!("rand+sed+rand#{k} -> rand+grep+rand"),
            cat(&[&p1, &c.i686_sed, &q1]),
            cat(&[&p2, &c.i686_grep, &q2]),
        ));
        v.push((
            format!("rand+hello+rand#{k} -> rand+hello'+rand"),
            cat(&[&p1, &c.x64_hello, &q1]),
            cat(&[&p2, &c.x64_hello, &q2]),
        ));
    }
    // ELF vs random / trailing data / truncation.
    v.push(("elf -> random".into(), c.i686_sed.clone(), rand(&mut rng, 50_000)));
    v.push(("random -> elf".into(), rand(&mut rng, 50_000), c.x64_hello.clone()));
    v.push(("elf -> elf+trailing".into(), c.i686_sed.clone(), cat(&[&c.i686_sed, &rand(&mut rng, 777)])));
    v.push(("truncated elf -> elf".into(), c.i686_grep[..c.i686_grep.len() / 2].to_vec(), c.i686_sed.clone()));
    v
}

#[test]
fn elf_default_gen_composites_byte_identical() {
    skip_without_data!();
    run_default_gen_cases(composites(&corpus()));
}

/// Mutants (byte flips, injected opcodes) of the C++ patch's *inputs* are covered above; this
/// checks C++ default patches (not Rust-generated ones) apply under Rust for mutants too.
#[test]
fn cpp_default_gen_rust_apply_elf_mutants() {
    skip_without_data!();
    let c = corpus();
    let mut rng = Rng::new(0xE1F0_0002);
    let mut checked = 0;
    for (name, old, new) in [("x64 hello->coreutils", &c.x64_hello, &c.x64_cu), ("i686 sed->grep", &c.i686_sed, &c.i686_grep)] {
        for (kind, m) in mutate_elf_variants(&mut rng, new) {
            let patch = cpp_generate(old, &m, false).unwrap();
            let out = zucchini::apply(old, &patch).unwrap_or_else(|e| panic!("{name}/{kind}: Rust apply failed: {e}"));
            assert!(out == m, "{name}/{kind}: output differs");
            assert_eq!(out, cpp_apply(old, &patch).unwrap());
            checked += 1;
        }
    }
    eprintln!("ELF mutants: {checked} C++ patches applied identically");
}

// ---------- hostile patches ----------

struct Worker {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

impl Worker {
    fn spawn() -> Worker {
        let mut child = Command::new(env!("CARGO_BIN_EXE_cpp-apply-worker"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        Worker { child, stdin, stdout }
    }

    /// Ok(result) or Err(description) if the worker process died.
    fn apply(&mut self, old: &[u8], patch: &[u8]) -> Result<Result<Vec<u8>, i32>, String> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&(old.len() as u32).to_le_bytes());
        msg.extend_from_slice(old);
        msg.extend_from_slice(&(patch.len() as u32).to_le_bytes());
        msg.extend_from_slice(patch);
        let died = |w: &mut Worker| format!("worker died: {:?}", w.child.wait().ok());
        if self.stdin.write_all(&msg).and_then(|_| self.stdin.flush()).is_err() {
            return Err(died(self));
        }
        let mut head = [0u8; 8];
        if self.stdout.read_exact(&mut head).is_err() {
            return Err(died(self));
        }
        let rc = i32::from_le_bytes(head[..4].try_into().unwrap());
        let len = u32::from_le_bytes(head[4..].try_into().unwrap()) as usize;
        let mut data = vec![0u8; len];
        if self.stdout.read_exact(&mut data).is_err() {
            return Err(died(self));
        }
        Ok(if rc == 0 { Ok(data) } else { Err(rc) })
    }
}

type Base<'a> = (&'a str, &'a [u8], &'a [u8]);

/// Random corruptions of C++ default ELF patches (new_crc repaired so reference code paths run):
/// Rust must never panic and must agree with C++ on success/failure and output bytes.
fn run_hostile_patches(tag: &str, bases_in: &[Base<'_>], seed: u64, per_base: usize) {
    let mut rng = Rng::new(seed);
    let mut worker = Worker::spawn();
    let mut bases = Vec::new();
    for (name, old, new) in bases_in {
        let patch = cpp_generate(old, new, false).unwrap();
        bases.push((*name, old.to_vec(), patch));
    }
    let (mut cases, mut both_ok, mut both_err, mut cpp_crash_rust_err) = (0, 0, 0, 0);
    let mut bad = Vec::new();
    for (name, old, patch) in &bases {
        for k in 0..per_base {
            let mut m = patch.clone();
            for _ in 0..rng.range(1, 3) {
                let at = if rng.below(2) == 0 { m.len() - 1 - rng.below(m.len().min(4000)) } else { rng.below(m.len()) };
                match rng.below(3) {
                    0 => m[at] ^= 1 << rng.below(8),
                    1 => m[at] = rng.below(256) as u8,
                    _ => m[at] = m[at].wrapping_add(1),
                }
            }
            cases += 1;
            let unchecked = zucchini::apply::apply_without_new_check(old, &m);
            if matches!(&unchecked, Err(e) if e.status.code() == 4) {
                continue; // PatchReadError: the parser rejects
            }
            let rust = match unchecked {
                Ok(out) => {
                    m[20..24].copy_from_slice(&zucchini::crc32::calculate_crc32(&out).to_le_bytes());
                    zucchini::apply(old, &m)
                }
                Err(e) => Err(e),
            };
            let cpp = worker.apply(old, &m);
            let label = format!("{name} case {k}");
            match (&rust, cpp) {
                (Ok(a), Ok(Ok(b))) => {
                    both_ok += 1;
                    if *a != b {
                        bad.push(format!("{label}: outputs differ"));
                    }
                }
                (Err(_), Ok(Err(_))) => both_err += 1,
                (Err(_), Err(_)) => {
                    cpp_crash_rust_err += 1;
                    worker = Worker::spawn();
                }
                (r, c) => {
                    bad.push(format!("{label}: rust ok={} vs C++ {:?}", r.is_ok(), c.map(|x| x.map(|v| v.len()))));
                    worker = Worker::spawn();
                }
            }
        }
    }
    eprintln!("hostile {tag}: {cases} cases; both ok {both_ok}; both err {both_err}; C++ crashed/Rust err {cpp_crash_rust_err}");
    assert!(bad.is_empty(), "disagreements:\n{}", bad.join("\n"));
}

/// Corrupted *old images* (ELF headers / tables damaged) applied with a valid C++ patch: the
/// CRC check normally rejects them, so also feed a patch whose old CRC is repaired. Rust must
/// never panic and must agree with C++.
fn run_hostile_old_images(tag: &str, bases: &[Base<'_>], seed: u64, per_base: usize) {
    let mut rng = Rng::new(seed);
    let mut worker = Worker::spawn();
    let (mut cases, mut agree_ok, mut agree_err, mut crashes) = (0, 0, 0, 0);
    let mut bad = Vec::new();
    for (name, old, new) in bases {
        let patch = cpp_generate(old, new, false).unwrap();
        for k in 0..per_base {
            let mut o = old.to_vec();
            // Damage ELF header / section header table / dynamic reloc area.
            for _ in 0..rng.range(1, 3) {
                let at = if rng.below(2) == 0 { rng.below(0x80) } else { rng.below(o.len()) };
                o[at] = rng.below(256) as u8;
            }
            let mut p = patch.clone();
            p[12..16].copy_from_slice(&zucchini::crc32::calculate_crc32(&o).to_le_bytes());
            cases += 1;
            let rust = zucchini::apply(&o, &p);
            let cpp = worker.apply(&o, &p);
            let label = format!("{name} case {k}");
            match (&rust, cpp) {
                (Ok(a), Ok(Ok(b))) => {
                    agree_ok += 1;
                    if *a != b {
                        bad.push(format!("{label}: outputs differ"));
                    }
                }
                (Err(_), Ok(Err(_))) => agree_err += 1,
                (Err(_), Err(_)) => {
                    crashes += 1;
                    worker = Worker::spawn();
                }
                (r, c) => {
                    bad.push(format!("{label}: rust ok={} vs C++ {:?}", r.is_ok(), c.map(|x| x.map(|v| v.len()))));
                    worker = Worker::spawn();
                }
            }
        }
    }
    eprintln!("hostile {tag} old images: {cases} cases; both ok {agree_ok}; both err {agree_err}; C++ crashed/Rust err {crashes}");
    assert!(bad.is_empty(), "disagreements:\n{}", bad.join("\n"));
}

#[test]
fn hostile_elf_patches_agree() {
    skip_without_data!();
    let c = corpus();
    run_hostile_patches(
        "ELF x86/x64",
        &[
            ("x64 hello->coreutils", &c.x64_hello, &c.x64_cu),
            ("i686 sed->grep", &c.i686_sed, &c.i686_grep),
            ("i686 grep->sed", &c.i686_grep, &c.i686_sed),
        ],
        0xE1F0_BAD1,
        150,
    );
}

#[test]
fn hostile_elf_old_images_agree() {
    skip_without_data!();
    let c = corpus();
    run_hostile_old_images(
        "ELF x86/x64",
        &[("i686 sed->grep", &c.i686_sed, &c.i686_grep), ("x64 hello->coreutils", &c.x64_hello, &c.x64_cu)],
        0xE1F0_BAD2,
        120,
    );
}

// ---------- ARM ----------

struct ArmCorpus {
    a64_cu: Vec<u8>,
    a64_cuf: Vec<u8>,
    a64_hello: Vec<u8>,
    a32_cu: Vec<u8>,
    a32_sed: Vec<u8>,
    a32_grep: Vec<u8>,
}

fn arm_corpus() -> ArmCorpus {
    ArmCorpus {
        a64_cu: elf_file("aarch64/coreutils/bin/coreutils").unwrap(),
        a64_cuf: elf_file("aarch64/coreutils-full/bin/coreutils").unwrap(),
        a64_hello: elf_file("aarch64/hello/bin/hello").unwrap(),
        // armv7l coreutils is multicall (all 108 binaries are identical).
        a32_cu: elf_file("armv7l/coreutils/bin/coreutils").unwrap(),
        a32_sed: elf_file("armv7l/gnused/bin/sed").unwrap(),
        a32_grep: elf_file("armv7l/gnugrep/bin/grep").unwrap(),
    }
}

fn arm_natural_pairs(c: &ArmCorpus) -> Vec<Case> {
    let mut v = Vec::new();
    let mut add = |a_name: &str, a: &Vec<u8>, b_name: &str, b: &Vec<u8>| {
        assert!(a != b, "{a_name}/{b_name}: identical inputs");
        v.push((format!("{a_name} -> {b_name}"), a.clone(), b.clone()));
        v.push((format!("{b_name} -> {a_name}"), b.clone(), a.clone()));
    };
    add("a64 coreutils", &c.a64_cu, "a64 coreutils-full", &c.a64_cuf);
    add("a64 hello", &c.a64_hello, "a64 coreutils", &c.a64_cu);
    add("a32 sed", &c.a32_sed, "a32 grep", &c.a32_grep);
    add("a32 coreutils", &c.a32_cu, "a32 sed", &c.a32_sed);
    add("a32 coreutils", &c.a32_cu, "a32 grep", &c.a32_grep);
    v
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

/// Injects `n` AArch64 branch-like instructions (BL, B, B.cond, CBZ/CBNZ, TBZ/TBNZ, ADRP).
fn inject_a64(rng: &mut Rng, b: &mut [u8], lo: usize, hi: usize, n: usize) {
    for _ in 0..n {
        let at = rng.range(lo / 4, (hi - 4) / 4) * 4;
        let r = rng.next() as u32;
        let imm26 = r & 0x03FF_FFFF;
        let imm19 = (r >> 3) & 0x7FFFF;
        let imm14 = (r >> 5) & 0x3FFF;
        let insn = match rng.below(8) {
            0 => 0x9400_0000 | imm26,                      // BL
            1 => 0x1400_0000 | imm26,                      // B
            2 => 0x5400_0000 | (imm19 << 5) | (r & 0xF),   // B.cond
            3 => 0xB400_0000 | (imm19 << 5) | (r & 0x1F),  // CBZ x
            4 => 0x3500_0000 | (imm19 << 5) | (r & 0x1F),  // CBNZ w
            5 => 0x3600_0000 | (imm14 << 5) | (r & 0x1F),  // TBZ
            6 => 0xB700_0000 | (imm14 << 5) | (r & 0x1F),  // TBNZ
            _ => 0x9000_0000 | ((r & 3) << 29) | (imm19 << 5) | (r & 0x1F), // ADRP
        };
        put32(b, at, insn);
    }
}

/// Injects `n` AArch32 branch instructions: ARM (B/BL/Bcc/BLX imm) and Thumb2 (T8/T11/T20/T24).
fn inject_a32(rng: &mut Rng, b: &mut [u8], lo: usize, hi: usize, n: usize) {
    for _ in 0..n {
        let r = rng.next() as u32;
        match rng.below(8) {
            0..=3 => {
                // ARM mode: cond 4-aligned. cond F (BLX imm) occasionally.
                let at = rng.range(lo / 4, (hi - 4) / 4) * 4;
                let cond = match rng.below(4) {
                    0 => 0xF,
                    1 => r >> 28,
                    _ => 0xE,
                };
                let op = if rng.below(2) == 0 { 0xA } else { 0xB };
                put32(b, at, (cond << 28) | (op << 24) | (r & 0x00FF_FFFF));
            }
            4 => {
                // T8: B<cond> imm8.
                let at = rng.range(lo / 2, (hi - 2) / 2) * 2;
                put16(b, at, 0xD000 | (((r >> 8) % 0xE) as u16) << 8 | (r & 0xFF) as u16);
            }
            5 => {
                // T11: B imm11.
                let at = rng.range(lo / 2, (hi - 2) / 2) * 2;
                put16(b, at, 0xE000 | (r & 0x7FF) as u16);
            }
            6 => {
                // T20: B<cond>.W with a displacement that mostly stays inside the section.
                let at = rng.range(lo / 2, (hi - 4) / 2) * 2;
                let cond = ((r >> 16) % 0xE) as u16;
                let imm6 = if rng.below(2) == 0 { (r & 0x3F) as u16 } else { (r & 0x7) as u16 };
                put16(b, at, 0xF000 | (cond << 6) | imm6);
                put16(b, at + 2, 0x8000 | ((r >> 8) & 0x7FF) as u16 | (((r >> 20) & 1) as u16) << 11 | (((r >> 21) & 1) as u16) << 13);
            }
            _ => {
                // T24: B.W / BL / BLX; small displacements so targets land in the section.
                let at = rng.range(lo / 2, (hi - 4) / 2) * 2;
                let s = rng.below(2) as u16;
                let imm10 = if s == 0 { (r & 0x3FF) % 0x28 } else { 0x3FF - ((r & 0x3FF) % 0x28) } as u16;
                put16(b, at, 0xF000 | (s << 10) | imm10);
                let kind = [0x9000u16, 0xD000, 0xC000][rng.below(3)];
                let mut imm11 = ((r >> 12) & 0x7FF) as u16;
                if kind == 0xC000 {
                    imm11 &= !1;
                }
                put16(b, at + 2, kind | 0x2800 | imm11);
            }
        }
    }
}

/// Makes at least half of the words in `[lo, hi)` look like AL-conditioned ARM instructions
/// (`force_arm`), or none (so the section is classified as ARM / THUMB2 respectively).
fn force_mode(b: &mut [u8], lo: usize, hi: usize, arm: bool) {
    let mut at = lo.next_multiple_of(4);
    while at + 4 <= hi {
        if arm {
            b[at + 3] = 0xE0 | (b[at + 3] & 0x0F);
        } else if b[at + 3] & 0xF0 == 0xE0 {
            b[at + 3] = 0x50 | (b[at + 3] & 0x0F);
        }
        at += 4;
    }
}

/// Same-size mutations exercising ARM rel32 / abs32 / reloc paths and mixers.
fn mutate_arm_variants(rng: &mut Rng, new: &[u8], a64: bool) -> Vec<(&'static str, Vec<u8>)> {
    let (lo, hi) = exec_range(new);
    let mut out = Vec::new();
    let mut a = new.to_vec();
    for _ in 0..300 {
        let at = rng.range(lo, hi - 1);
        a[at] ^= 1 << rng.below(8);
    }
    out.push(("flips", a));
    let mut b = new.to_vec();
    if a64 {
        inject_a64(rng, &mut b, lo, hi, 400);
    } else {
        inject_a32(rng, &mut b, lo, hi, 400);
    }
    out.push(("inject-branches", b));
    let mut c = new.to_vec();
    for _ in 0..6 {
        let n = rng.range(16, 2048.min((hi - lo) / 2));
        let (s, d) = (rng.range(lo, hi - n), rng.range(lo, hi - n));
        let blk = c[s..s + n].to_vec();
        c[d..d + n].copy_from_slice(&blk);
    }
    out.push(("block-moves", c));
    let mut d = new.to_vec();
    let rr = reloc_ranges(new);
    if !rr.is_empty() {
        for _ in 0..80 {
            let (rlo, rhi) = rr[rng.below(rr.len())];
            let at = rng.range(rlo, rhi - 1);
            d[at] = rng.below(256) as u8;
        }
    }
    out.push(("reloc-flips", d));
    if !a64 {
        // Both AArch32 modes regardless of what the toolchain emitted.
        let mut e = new.to_vec();
        force_mode(&mut e, lo, hi, true);
        inject_a32(rng, &mut e, lo, hi, 300);
        out.push(("force-arm", e));
        let mut f = new.to_vec();
        force_mode(&mut f, lo, hi, false);
        inject_a32(rng, &mut f, lo, hi, 300);
        out.push(("force-thumb2", f));
    }
    out
}

#[test]
fn arm_default_gen_pairs_byte_identical() {
    skip_without_data!();
    run_default_gen_cases(arm_natural_pairs(&arm_corpus()));
}

#[test]
fn arm_default_gen_mutants_byte_identical() {
    skip_without_data!();
    let c = arm_corpus();
    let mut rng = Rng::new(0xA2F0_0001);
    let mut cases = Vec::new();
    for (name, old, new, a64) in [
        ("a64 hello->coreutils", &c.a64_hello, &c.a64_cu, true),
        ("a32 sed->grep", &c.a32_sed, &c.a32_grep, false),
    ] {
        for (kind, m) in mutate_arm_variants(&mut rng, new, a64) {
            cases.push((format!("{name}/{kind}/old->mut"), old.clone(), m.clone()));
            cases.push((format!("{name}/{kind}/mut->new"), m, new.clone()));
        }
    }
    // Mixed modes: unmodified old (Thumb2 or ARM per toolchain) against forced-mode new.
    for (kind, m) in mutate_arm_variants(&mut rng, &c.a32_sed, false).into_iter().skip(4) {
        cases.push((format!("a32 grep->sed/{kind}"), c.a32_grep.clone(), m.clone()));
        cases.push((format!("a32 {kind}->grep"), m, c.a32_grep.clone()));
    }
    // Large pairs: one or two variants each, one direction.
    for (kind, m) in mutate_arm_variants(&mut rng, &c.a64_cuf, true).into_iter().skip(1).take(2) {
        cases.push((format!("a64 coreutils/{kind}/old->mut"), c.a64_cu.clone(), m));
    }
    for (kind, m) in mutate_arm_variants(&mut rng, &c.a32_sed, false).into_iter().skip(1).take(1) {
        cases.push((format!("a32 coreutils->sed/{kind}"), c.a32_cu.clone(), m));
    }
    run_default_gen_cases(cases);
}

fn arm_composites(c: &ArmCorpus, x: &Corpus) -> Vec<Case> {
    let mut rng = Rng::new(0xA2F0_C0DE);
    let s1 = testdata("setup1.exe");
    let s2 = testdata("setup2.exe");
    let rand = |rng: &mut Rng, n: usize| (0..n).map(|_| rng.below(256) as u8).collect::<Vec<u8>>();
    let cat = |parts: &[&[u8]]| parts.concat();
    let mut v: Vec<Case> = Vec::new();
    // ARM ELF + x86 ELF + PE.
    v.push((
        "a32 sed+i686 sed+setup1 -> a32 grep+i686 grep+setup2".into(),
        cat(&[&c.a32_sed, &x.i686_sed, &s1]),
        cat(&[&c.a32_grep, &x.i686_grep, &s2]),
    ));
    v.push((
        "setup1+a64 hello+x64 hello -> setup2+a64 hello+x64 hello".into(),
        cat(&[&s1, &c.a64_hello, &x.x64_hello]),
        cat(&[&s2, &c.a64_hello, &x.x64_hello]),
    ));
    v.push((
        "a32 grep+a64 hello -> a64 hello+a32 sed".into(),
        cat(&[&c.a32_grep, &c.a64_hello]),
        cat(&[&c.a64_hello, &c.a32_sed]),
    ));
    v.push((
        "a32 sed+a64 hello -> a32 grep+a64 hello".into(),
        cat(&[&c.a32_sed, &c.a64_hello]),
        cat(&[&c.a32_grep, &c.a64_hello]),
    ));
    v.push((
        "x64 hello+a32 sed -> a32 grep+x64 hello".into(),
        cat(&[&x.x64_hello, &c.a32_sed]),
        cat(&[&c.a32_grep, &x.x64_hello]),
    ));
    // ARM ELF embedded in random data.
    for k in 0..3 {
        let (p1, q1) = (rand(&mut rng, 1000 + k * 4000), rand(&mut rng, 3000));
        let (p2, q2) = (rand(&mut rng, 2000 + k * 777), rand(&mut rng, 100 + k * 5000));
        v.push((
            format!("rand+a32 sed+rand#{k} -> rand+a32 grep+rand"),
            cat(&[&p1, &c.a32_sed, &q1]),
            cat(&[&p2, &c.a32_grep, &q2]),
        ));
        v.push((
            format!("rand+a64 hello+rand#{k} -> rand+a64 hello+rand"),
            cat(&[&p1, &c.a64_hello, &q1]),
            cat(&[&p2, &c.a64_hello, &q2]),
        ));
    }
    v.push(("a32 elf -> random".into(), c.a32_sed.clone(), rand(&mut rng, 50_000)));
    v.push(("random -> a64 elf".into(), rand(&mut rng, 50_000), c.a64_hello.clone()));
    v.push(("a32 elf -> elf+trailing".into(), c.a32_sed.clone(), cat(&[&c.a32_sed, &rand(&mut rng, 777)])));
    v.push(("truncated a32 elf -> elf".into(), c.a32_grep[..c.a32_grep.len() / 2].to_vec(), c.a32_sed.clone()));
    v.push(("a32 -> a64 elf".into(), c.a32_sed.clone(), c.a64_hello.clone()));
    v.push(("a64 -> x64 elf".into(), c.a64_hello.clone(), x.x64_hello.clone()));
    v
}

#[test]
fn arm_default_gen_composites_byte_identical() {
    skip_without_data!();
    run_default_gen_cases(arm_composites(&arm_corpus(), &corpus()));
}

/// C++ default patches of ARM mutants (mixed reference bits in raw delta) apply under Rust.
#[test]
fn cpp_default_gen_rust_apply_arm_mutants() {
    skip_without_data!();
    let c = arm_corpus();
    let mut rng = Rng::new(0xA2F0_0002);
    let mut checked = 0;
    for (name, old, new, a64) in [
        ("a64 hello->coreutils", &c.a64_hello, &c.a64_cu, true),
        ("a32 sed->grep", &c.a32_sed, &c.a32_grep, false),
    ] {
        for (kind, m) in mutate_arm_variants(&mut rng, new, a64) {
            let patch = cpp_generate(old, &m, false).unwrap();
            let out = zucchini::apply(old, &patch).unwrap_or_else(|e| panic!("{name}/{kind}: Rust apply failed: {e}"));
            assert!(out == m, "{name}/{kind}: output differs");
            assert_eq!(out, cpp_apply(old, &patch).unwrap());
            checked += 1;
        }
    }
    eprintln!("ARM mutants: {checked} C++ patches applied identically");
}

/// Reports which AArch32 executable sections are Thumb2 / ARM, and checks both modes occur in
/// the corpus or are produced by `force_mode`.
#[test]
fn arm_exec_section_modes() {
    skip_without_data!();
    let c = arm_corpus();
    for (name, img) in [("a32 coreutils", &c.a32_cu), ("a32 sed", &c.a32_sed), ("a32 grep", &c.a32_grep)] {
        let d = DisassemblerElfAArch32::parse(img).unwrap_or_else(|| panic!("{name}: not parsed"));
        let mut modes = Vec::new();
        for h in d.base().exec_headers.iter() {
            modes.push((h.sh_size, zucchini::disasm::elf_verified::is_exec_section_thumb2(&d.base().image, h)));
        }
        eprintln!("{name}: exec sections (size, thumb2): {modes:?}");
    }
    // Synthetic: force each mode on a real image and check the classification.
    let d = DisassemblerElfAArch32::parse(&c.a32_sed).unwrap();
    let (lo, hi) = exec_range(&c.a32_sed);
    let hdr = d.base().exec_headers.iter().find(|h| h.sh_offset as usize == lo).copied().unwrap();
    let mut img = c.a32_sed.clone();
    force_mode(&mut img, lo, hi, true);
    assert!(!zucchini::disasm::elf_verified::is_exec_section_thumb2(&img, &hdr) || hdr.sh_addr % 4 != 0 || hdr.sh_size % 4 != 0);
    force_mode(&mut img, lo, hi, false);
    assert!(zucchini::disasm::elf_verified::is_exec_section_thumb2(&img, &hdr));
}

#[test]
fn hostile_arm_elf_patches_agree() {
    skip_without_data!();
    let c = arm_corpus();
    run_hostile_patches(
        "ELF ARM",
        &[
            ("a64 hello->coreutils", &c.a64_hello, &c.a64_cu),
            ("a32 sed->grep", &c.a32_sed, &c.a32_grep),
            ("a32 grep->sed", &c.a32_grep, &c.a32_sed),
        ],
        0xA2F0_BAD1,
        150,
    );
}

#[test]
fn hostile_arm_elf_old_images_agree() {
    skip_without_data!();
    let c = arm_corpus();
    run_hostile_old_images(
        "ELF ARM",
        &[("a32 sed->grep", &c.a32_sed, &c.a32_grep), ("a64 hello->coreutils", &c.a64_hello, &c.a64_cu)],
        0xA2F0_BAD2,
        120,
    );
}

/// The ARM element types are actually detected (not silently raw), and every rel32 address type
/// is exercised by the corpus plus mutants.
#[test]
fn arm_elements_detected_and_rel32_types_covered() {
    skip_without_data!();
    let c = arm_corpus();
    let has = |patch: &[u8], tag: &[u8; 4]| patch.windows(4).any(|w| w == tag);
    let p = zucchini::generate_patch_unchecked(&c.a32_sed, &c.a32_grep).unwrap();
    assert!(has(&p, b"EA32"), "a32 pair has no EA32 element");
    let p = zucchini::generate_patch_unchecked(&c.a64_hello, &c.a64_cu).unwrap();
    assert!(has(&p, b"EA64"), "a64 pair has no EA64 element");

    let mut rng = Rng::new(0xA2F0_0003);
    let (lo, hi) = exec_range(&c.a32_sed);
    let counts = |img: &[u8]| -> Vec<usize> {
        let d = DisassemblerElfAArch32::parse(img).unwrap();
        (0..5).map(|t| d.rel32_locations(t).len()).collect()
    };
    let arm_mode = counts(&c.a32_sed);
    let mut thumb = c.a32_sed.clone();
    force_mode(&mut thumb, lo, hi, false);
    inject_a32(&mut rng, &mut thumb, lo, hi, 2000);
    let thumb_mode = counts(&thumb);
    eprintln!("a32 rel32 counts [A24,T8,T11,T20,T24]: natural (ARM mode) {arm_mode:?}, forced Thumb2 {thumb_mode:?}");
    assert!(arm_mode[0] > 0, "no A24 references in a32 sed");
    assert!(thumb_mode[1..].iter().all(|&n| n > 0), "Thumb2 types not all covered: {thumb_mode:?}");

    let d = DisassemblerElfAArch64::parse(&c.a64_cu).unwrap();
    let a64: Vec<usize> = (0..3).map(|t| d.rel32_locations(t).len()).collect();
    eprintln!("a64 rel32 counts [Immd14,Immd19,Immd26]: {a64:?}");
    assert!(a64.iter().all(|&n| n > 0));
}
