#![allow(clippy::vec_init_then_push)]
//! Stage 10c oracle tests for DEX: Rust port (formats.dex on) vs all-formats C++ (`zucchini-sys-all`).
//!
//! DEX fixtures come from `$ZUCCHINI_DEX_TESTDATA` (skipped with a note when unset); ELF composites
//! additionally need `$ZUCCHINI_ELF_TESTDATA`. Since 10d the verified dispatcher knows DEX: `zucchini::apply`
//! (verified) applies C++- and Rust-generated DEX patches and certified generation no longer falls back; the
//! uncertified generator and `apply_unverified` stay as the differential reference.

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use zucchini::{Formats, GenerateOptions, apply_unverified, generate_patch_with_uncertified};
use zucchini_oracle_all::{cpp_apply, cpp_generate};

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

macro_rules! skip_without_data {
    () => {
        if std::env::var("ZUCCHINI_DEX_TESTDATA").is_err() {
            eprintln!("ZUCCHINI_DEX_TESTDATA is unset: skipping");
            return;
        }
    };
}

fn dex_file(rel: &str) -> Vec<u8> {
    let root = std::env::var("ZUCCHINI_DEX_TESTDATA").unwrap();
    let p = format!("{root}/{rel}");
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn elf_file(rel: &str) -> Option<Vec<u8>> {
    let root = std::env::var("ZUCCHINI_ELF_TESTDATA").ok()?;
    let p = format!("{root}/{rel}");
    Some(std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}")))
}

fn testdata(name: &str) -> Vec<u8> {
    let p = format!("{}/testdata/{name}", std::env::var("ZUCCHINI_REFERENCE_DIR").expect("ZUCCHINI_REFERENCE_DIR is unset: run through `nix develop`"));
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

const DIARY: [&str; 3] = [
    "real/org.billthefarmer.diary_1103.dex",
    "real/org.billthefarmer.diary_1104.dex",
    "real/org.billthefarmer.diary_1105.dex",
];
const BE: [&str; 2] = ["real/de.markusfisch.android.binaryeye_181.dex", "real/de.markusfisch.android.binaryeye_182.dex"];
const SMALI: [&str; 5] = [
    "smali/all.dex",
    "smali/const-method-handle-min.dex",
    "smali/const-method-type-min.dex",
    "smali/invoke-custom-min.dex",
    "smali/invoke-polymorphic.dex",
];

type Case = (String, Vec<u8>, Vec<u8>);

fn dex_opts() -> GenerateOptions {
    GenerateOptions { formats: Formats { dex: true, ztf: false }, ..Default::default() }
}

struct R {
    identical: bool,
    rust_ms: u128,
    cpp_ms: u128,
}

/// Rust (dex on) vs all-on C++: byte identity (reported), cross apply both ways.
fn check_gen(name: &str, old: &[u8], new: &[u8]) -> R {
    let t = std::time::Instant::now();
    let rust = generate_patch_with_uncertified(old, new, &dex_opts()).unwrap_or_else(|e| panic!("{name}: rust gen failed: {e}"));
    let rust_ms = t.elapsed().as_millis();
    let t = std::time::Instant::now();
    let cpp = cpp_generate(old, new, false).unwrap_or_else(|rc| panic!("{name}: C++ gen failed {rc}"));
    let cpp_ms = t.elapsed().as_millis();
    let out = cpp_apply(old, &rust).unwrap_or_else(|rc| panic!("{name}: C++ apply of Rust patch failed {rc}"));
    assert!(out == new, "{name}: C++ apply of Rust patch differs from new");
    let out = apply_unverified(old, &rust).unwrap_or_else(|e| panic!("{name}: unverified apply of Rust patch failed: {e}"));
    assert!(out == new, "{name}: unverified apply of Rust patch differs");
    let out = apply_unverified(old, &cpp).unwrap_or_else(|e| panic!("{name}: unverified apply of C++ patch failed: {e}"));
    assert!(out == new, "{name}: unverified apply of C++ patch differs");
    // Verified apply (DEX supported since 10d) of both patches.
    let out = zucchini::apply(old, &rust).unwrap_or_else(|e| panic!("{name}: verified apply of Rust patch failed: {e:?}"));
    assert!(out == new, "{name}: verified apply of Rust patch differs");
    let out = zucchini::apply(old, &cpp).unwrap_or_else(|e| panic!("{name}: verified apply of C++ patch failed: {e:?}"));
    assert!(out == new, "{name}: verified apply of C++ patch differs");
    // Certified generation does not fall back (skipped for the 3 MB pairs: it generates again).
    if old.len() < 600_000 {
        let cert = zucchini::generate_patch_with(old, new, &dex_opts()).unwrap_or_else(|e| panic!("{name}: certified gen failed: {e:?}"));
        assert!(cert == rust, "{name}: certified patch differs from the uncertified candidate");
    }
    R { identical: rust == cpp, rust_ms, cpp_ms }
}

fn run_cases(tag: &str, cases: Vec<Case>) {
    let (mut n_ident, mut bad) = (0, Vec::new());
    for (name, old, new) in &cases {
        let r = check_gen(name, old, new);
        eprintln!("{name}: identical={} rust={}ms cpp={}ms", r.identical, r.rust_ms, r.cpp_ms);
        if r.identical {
            n_ident += 1;
        } else {
            bad.push(name.clone());
        }
    }
    eprintln!("DEX {tag} byte-identical: {n_ident}/{}", cases.len());
    assert!(bad.is_empty(), "not byte-identical: {bad:?}");
}

fn pairs(names: &[&str]) -> Vec<Case> {
    let mut v = Vec::new();
    for a in names {
        for b in names {
            if a != b {
                v.push((format!("{a} -> {b}"), dex_file(a), dex_file(b)));
            }
        }
    }
    v
}

#[test]
fn dex_real_pairs_byte_identical() {
    skip_without_data!();
    let mut cases = Vec::new();
    for (a, b) in [(0, 1), (1, 2), (2, 0)] {
        cases.push((format!("diary {a}->{b}"), dex_file(DIARY[a]), dex_file(DIARY[b])));
    }
    cases.push(("binaryeye 181->182".into(), dex_file(BE[0]), dex_file(BE[1])));
    cases.push(("binaryeye 182->181".into(), dex_file(BE[1]), dex_file(BE[0])));
    run_cases("real pairs", cases);
}

#[test]
fn dex_diary_all_pairs_byte_identical() {
    skip_without_data!();
    run_cases("diary all pairs", pairs(&DIARY));
}

#[test]
fn dex_smali_pairs_byte_identical() {
    skip_without_data!();
    let mut cases = pairs(&SMALI);
    // smali vs real, a few.
    for s in SMALI {
        cases.push((format!("{s} -> diary1104"), dex_file(s), dex_file(DIARY[1])));
        cases.push((format!("diary1104 -> {s}"), dex_file(DIARY[1]), dex_file(s)));
    }
    run_cases("smali pairs", cases);
}

// ---------- mutants ----------

fn u32_at(b: &[u8], at: usize) -> usize {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize
}

/// DEX-structure aware same-size mutations.
fn mutate_dex_variants(rng: &mut Rng, new: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let d = zucchini::disasm::dex::DisassemblerDex::parse(new).expect("fixture parses");
    let file_size = d.size();
    let mut out = Vec::new();
    // Byte flips inside code items (instruction stream).
    let mut a = new.to_vec();
    let codes = d.code_item_offsets().to_vec();
    for _ in 0..400 {
        let c = codes[rng.below(codes.len())] as usize;
        let insns = u32_at(&a, c + 12) * 2;
        if insns > 0 && c + 16 + insns <= file_size {
            let at = c + 16 + rng.below(insns);
            a[at] ^= 1 << rng.below(8);
        }
    }
    out.push(("code-flips", a));
    // String data edits.
    let mut b = new.to_vec();
    let (sz, off) = (u32_at(new, 0x38), u32_at(new, 0x3C));
    for _ in 0..200 {
        if sz == 0 {
            break;
        }
        let id = rng.below(sz);
        let so = u32_at(&b, off + id * 4);
        if so + 3 < file_size {
            let at = so + 1 + rng.below(3);
            b[at] = rng.range(0x20, 0x7E) as u8;
        }
    }
    out.push(("string-edits", b));
    // Index changes: method_ids / field_ids / proto_ids / type_ids fields.
    let mut c = new.to_vec();
    for (szo, offo, entry) in [(0x58usize, 0x5Cusize, 8usize), (0x50, 0x54, 8), (0x48, 0x4C, 12), (0x40, 0x44, 4)] {
        let (n, o) = (u32_at(new, szo), u32_at(new, offo));
        if n == 0 {
            continue;
        }
        for _ in 0..120 {
            let e = rng.below(n);
            let at = o + e * entry + rng.below(entry);
            if at < file_size {
                c[at] = rng.below(256) as u8;
            }
        }
    }
    out.push(("index-changes", c));
    // Block moves in the data section.
    let mut e = new.to_vec();
    let (dsz, doff) = (u32_at(new, 0x68), u32_at(new, 0x6C));
    if dsz > 4096 {
        for _ in 0..6 {
            let n = rng.range(16, 2048);
            let (s, dd) = (rng.range(doff, doff + dsz - n), rng.range(doff, doff + dsz - n));
            let blk = e[s..s + n].to_vec();
            e[dd..dd + n].copy_from_slice(&blk);
        }
    }
    out.push(("block-moves", e));
    // Random flips anywhere in the file.
    let mut f = new.to_vec();
    for _ in 0..150 {
        let at = rng.below(file_size);
        f[at] = rng.below(256) as u8;
    }
    out.push(("anywhere", f));
    // Appended data (trailing bytes after file_size) and appended random block.
    let mut g = new.to_vec();
    g.extend((0..3000).map(|_| rng.below(256) as u8));
    out.push(("appended", g));
    out
}

#[test]
fn dex_mutants_byte_identical() {
    skip_without_data!();
    let mut rng = Rng::new(0xDE50_0001);
    let mut cases = Vec::new();
    for (name, old, new) in [
        ("diary 1103->1104", dex_file(DIARY[0]), dex_file(DIARY[1])),
        ("smali all->diary", dex_file(SMALI[0]), dex_file(DIARY[2])),
    ] {
        for (kind, m) in mutate_dex_variants(&mut rng, &new) {
            cases.push((format!("{name}/{kind}/old->mut"), old.clone(), m.clone()));
            cases.push((format!("{name}/{kind}/mut->new"), m, new.clone()));
        }
    }
    let be1 = dex_file(BE[0]);
    let be2 = dex_file(BE[1]);
    for (kind, m) in mutate_dex_variants(&mut rng, &be2).into_iter().take(3) {
        cases.push((format!("binaryeye/{kind}/old->mut"), be1.clone(), m));
    }
    run_cases("mutants", cases);
}

fn composites() -> Vec<Case> {
    let mut rng = Rng::new(0xDE50_C0DE);
    let (d1, d2, d3) = (dex_file(DIARY[0]), dex_file(DIARY[1]), dex_file(DIARY[2]));
    let (s1, s2) = (testdata("setup1.exe"), testdata("setup2.exe"));
    let sed = elf_file("i686/gnused/bin/sed");
    let grep = elf_file("i686/gnugrep/bin/grep");
    let hello = elf_file("x86_64/hello/bin/hello");
    let rand = |rng: &mut Rng, n: usize| (0..n).map(|_| rng.below(256) as u8).collect::<Vec<u8>>();
    let cat = |parts: &[&[u8]]| parts.concat();
    let mut v: Vec<Case> = Vec::new();
    v.push(("dex+pe -> dex'+pe'".into(), cat(&[&d1, &s1]), cat(&[&d2, &s2])));
    v.push(("pe+dex -> pe'+dex'".into(), cat(&[&s1, &d1]), cat(&[&s2, &d2])));
    v.push(("dex+pe -> pe+dex".into(), cat(&[&d1, &s1]), cat(&[&s2, &d3])));
    v.push(("dex+dex -> dex'+dex'".into(), cat(&[&d1, &d2]), cat(&[&d2, &d3])));
    v.push(("dex+dex -> dex".into(), cat(&[&d1, &d2]), d3.clone()));
    if let (Some(sed), Some(grep), Some(hello)) = (&sed, &grep, &hello) {
        v.push(("dex+pe+elf -> dex'+pe'+elf'".into(), cat(&[&d1, &s1, sed]), cat(&[&d2, &s2, grep])));
        v.push(("elf+dex+pe -> elf'+dex'+pe'".into(), cat(&[sed, &d1, &s1]), cat(&[grep, &d2, &s2])));
        v.push(("pe+elf+dex -> dex+elf+pe".into(), cat(&[&s1, hello, &d1]), cat(&[&d2, hello, &s2])));
        v.push(("dex+elf -> elf+dex".into(), cat(&[&d1, sed]), cat(&[grep, &d2])));
    }
    for k in 0..4 {
        let (p1, q1) = (rand(&mut rng, 1000 + k * 4000), rand(&mut rng, 3000));
        let (p2, q2) = (rand(&mut rng, 2000 + k * 777), rand(&mut rng, 100 + k * 5000));
        v.push((format!("rand+dex+rand#{k}"), cat(&[&p1, &d1, &q1]), cat(&[&p2, &d2, &q2])));
        v.push((format!("rand+dex+rand#{k} same"), cat(&[&p1, &d1, &q1]), cat(&[&p2, &d1, &q2])));
    }
    v.push(("dex -> random".into(), d1.clone(), rand(&mut rng, 50_000)));
    v.push(("random -> dex".into(), rand(&mut rng, 50_000), d2.clone()));
    v.push(("dex -> dex+trailing".into(), d1.clone(), cat(&[&d1, &rand(&mut rng, 777)])));
    v.push(("truncated dex -> dex".into(), d1[..d1.len() / 2].to_vec(), d2.clone()));
    v.push(("dex -> truncated dex".into(), d1.clone(), d2[..d2.len() - 100].to_vec()));
    v
}

#[test]
fn dex_composites_byte_identical() {
    skip_without_data!();
    run_cases("composites", composites());
}

/// C++ all-on patches of mutants apply under the unverified Rust applier.
#[test]
fn cpp_gen_rust_apply_dex_mutants() {
    skip_without_data!();
    let mut rng = Rng::new(0xDE50_0002);
    let old = dex_file(DIARY[0]);
    let new = dex_file(DIARY[1]);
    let mut n = 0;
    for (kind, m) in mutate_dex_variants(&mut rng, &new) {
        let patch = cpp_generate(&old, &m, false).unwrap();
        let out = apply_unverified(&old, &patch).unwrap_or_else(|e| panic!("{kind}: apply failed: {e}"));
        assert!(out == m, "{kind}: output differs");
        n += 1;
    }
    eprintln!("DEX mutants: {n} C++ patches applied identically");
}

/// The verified `apply` handles DEX (10d): it reproduces `new` from the C++ and the Rust patch, and
/// the certified generator no longer falls back (its patch is the uncertified candidate, with DEX
/// elements, which C++ applies too).
#[test]
fn verified_path_dex_status() {
    skip_without_data!();
    let (old, new) = (dex_file(DIARY[0]), dex_file(DIARY[1]));
    let cpp = cpp_generate(&old, &new, false).unwrap();
    assert_eq!(zucchini::apply(&old, &cpp).unwrap(), new);
    let uncertified = generate_patch_with_uncertified(&old, &new, &dex_opts()).unwrap();
    let cert = zucchini::generate_patch_with(&old, &new, &dex_opts()).unwrap();
    assert!(cert == uncertified, "certified DEX patch must equal the uncertified candidate (no fallback)");
    assert!(cert == cpp, "certified DEX patch must be byte-identical to C++");
    assert_eq!(cpp_apply(&old, &cert).unwrap(), new);
    assert_eq!(zucchini::apply(&old, &cert).unwrap(), new);
    // Default formats: certified == uncertified == C++ raw.
    let d = zucchini::generate_patch_with(&old, &new, &GenerateOptions::default()).unwrap();
    assert!(d == cpp_generate(&old, &new, true).unwrap());
}

// ---------- default formats on DEX inputs ----------

/// Default formats (dex off) must not detect DEX: the Rust patch equals the C++ *raw* patch
/// (all-on C++ -raw never scans for elements), which is what stock C++ produces for an input
/// without detectable elements.
#[test]
fn default_formats_on_dex_are_raw() {
    skip_without_data!();
    for (a, b) in [(DIARY[0], DIARY[1]), (SMALI[0], SMALI[3])] {
        let (old, new) = (dex_file(a), dex_file(b));
        let rust = generate_patch_with_uncertified(&old, &new, &GenerateOptions::default()).unwrap();
        let raw = cpp_generate(&old, &new, true).unwrap();
        eprintln!("{a}->{b}: default {} bytes, C++ raw {} bytes, equal={}", rust.len(), raw.len(), rust == raw);
        assert!(rust == raw, "{a}->{b}: default-format Rust patch differs from C++ raw patch");
        assert_eq!(zucchini::apply(&old, &rust).unwrap(), new);
    }
}

// ---------- hostile patches ----------

struct Worker {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

impl Worker {
    fn spawn() -> Worker {
        let mut child = Command::new(env!("CARGO_BIN_EXE_cpp-apply-worker-all"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        Worker { child, stdin, stdout }
    }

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

fn run_hostile_patches(tag: &str, bases_in: &[Base<'_>], seed: u64, per_base: usize) {
    let mut rng = Rng::new(seed);
    let mut worker = Worker::spawn();
    let mut bases = Vec::new();
    for (name, old, new) in bases_in {
        bases.push((*name, old.to_vec(), cpp_generate(old, new, false).unwrap()));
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
            let Ok(reader) = zucchini::patch::reader::EnsemblePatchReader::new(&m) else { continue };
            let rust = match zucchini::apply::apply_buffer_unchecked(old, &reader) {
                Ok(out) => {
                    m[20..24].copy_from_slice(&zucchini::crc32::calculate_crc32(&out).to_le_bytes());
                    apply_unverified(old, &m)
                }
                Err(e) => Err(e),
            };
            // The verified apply must agree with the unverified one.
            match (&rust, zucchini::apply(old, &m)) {
                (Ok(a), Ok(b)) if *a == b => {}
                (Err(_), Err(_)) => {}
                (r, v) => bad.push(format!("{name} case {k}: verified apply disagrees (unverified ok={}, verified ok={})", r.is_ok(), v.is_ok())),
            }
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

fn run_hostile_old_images(tag: &str, bases: &[Base<'_>], seed: u64, per_base: usize) {
    let mut rng = Rng::new(seed);
    let mut worker = Worker::spawn();
    let (mut cases, mut agree_ok, mut agree_err, mut crashes) = (0, 0, 0, 0);
    let mut bad = Vec::new();
    for (name, old, new) in bases {
        let patch = cpp_generate(old, new, false).unwrap();
        for k in 0..per_base {
            let mut o = old.to_vec();
            for _ in 0..rng.range(1, 3) {
                let at = if rng.below(2) == 0 { rng.below(0x70) } else { rng.below(o.len()) };
                o[at] = rng.below(256) as u8;
            }
            let mut p = patch.clone();
            p[12..16].copy_from_slice(&zucchini::crc32::calculate_crc32(&o).to_le_bytes());
            cases += 1;
            let rust = apply_unverified(&o, &p);
            match (&rust, zucchini::apply(&o, &p)) {
                (Ok(a), Ok(b)) if *a == b => {}
                (Err(_), Err(_)) => {}
                (r, v) => bad.push(format!("{name} case {k}: verified apply disagrees (unverified ok={}, verified ok={})", r.is_ok(), v.is_ok())),
            }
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
fn hostile_dex_patches_agree() {
    skip_without_data!();
    let (d1, d2, d3) = (dex_file(DIARY[0]), dex_file(DIARY[1]), dex_file(DIARY[2]));
    let (s0, s3) = (dex_file(SMALI[0]), dex_file(SMALI[3]));
    run_hostile_patches(
        "DEX",
        &[("diary 1103->1104", &d1, &d2), ("diary 1105->1103", &d3, &d1), ("smali all->invoke-custom", &s0, &s3)],
        0xDE50_BAD1,
        300,
    );
}

#[test]
fn hostile_dex_old_images_agree() {
    skip_without_data!();
    let (d1, d2) = (dex_file(DIARY[0]), dex_file(DIARY[1]));
    let (s0, s3) = (dex_file(SMALI[0]), dex_file(SMALI[3]));
    run_hostile_old_images(
        "DEX",
        &[("diary 1103->1104", &d1, &d2), ("smali all->invoke-custom", &s0, &s3), ("smali invoke-custom->all", &s3, &s0)],
        0xDE50_BAD2,
        300,
    );
}

// ---------- perf ----------

#[test]
fn dex_perf_binaryeye() {
    skip_without_data!();
    let (old, new) = (dex_file(BE[0]), dex_file(BE[1]));
    let r = check_gen("binaryeye 181->182", &old, &new);
    eprintln!("PERF binaryeye 181->182 ({} bytes): rust {} ms, C++ {} ms, identical={}", new.len(), r.rust_ms, r.cpp_ms, r.identical);
}

/// Apply time of the verified applier (DEX through `zucchini_verified::dex`) vs the unverified
/// reference on the 3 MB binaryeye pair (`cargo test --release ... -- --nocapture` for real numbers).
#[test]
fn dex_apply_perf_binaryeye() {
    skip_without_data!();
    let (old, new) = (dex_file(BE[0]), dex_file(BE[1]));
    let patch = cpp_generate(&old, &new, false).unwrap();
    let best = |f: &dyn Fn() -> Vec<u8>| {
        let mut best = u128::MAX;
        for _ in 0..5 {
            let t = std::time::Instant::now();
            let out = f();
            best = best.min(t.elapsed().as_micros());
            assert!(out == new);
        }
        best
    };
    let verified = best(&|| zucchini::apply(&old, &patch).unwrap());
    let unverified = best(&|| apply_unverified(&old, &patch).unwrap());
    eprintln!(
        "PERF apply binaryeye 181->182 (best of 5): verified {} us, unverified {} us, ratio {:.2}",
        verified,
        unverified,
        verified as f64 / unverified as f64
    );
}
