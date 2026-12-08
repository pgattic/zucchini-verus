// Shared by `bench_vs_cpp` (zucchini-oracle) and `bench_vs_cpp_all` (zucchini-oracle-all) via
// `include!`. The including file defines `use <oracle crate> as oracle;` and `const SET: &[&str]`.
//
// Usage (release, from the repo root):
//   nix develop -c cargo run --release -p zucchini-oracle --example bench_vs_cpp -- [--runs N] [name-substring...]
// Each measurement runs in a child process (this binary re-executed with `child ...`) so that peak
// RSS (VmHWM) is per operation. Rust patches are asserted to be byte-identical to C++ patches
// (mismatches are reported loudly and make the exit code non-zero).

use std::process::Command;
use std::time::Instant;
use zucchini::{Formats, GenerateOptions};

type Images = (Vec<u8>, Vec<u8>);

struct Pair {
    name: &'static str,
    formats: Formats,
    load: fn() -> Option<Images>,
}

fn read(p: &str) -> Vec<u8> {
    std::fs::read(p).unwrap_or_else(|e| panic!("{p}: {e}"))
}
fn env(k: &str) -> Option<String> {
    std::env::var(k).ok()
}
fn refdata(n: &str) -> Vec<u8> {
    read(&format!("{}/testdata/{n}", env("ZUCCHINI_REFERENCE_DIR").expect("run through `nix develop`")))
}
fn elf(rel: &str) -> Option<Vec<u8>> {
    Some(read(&format!("{}/{rel}", env("ZUCCHINI_ELF_TESTDATA")?)))
}
fn dex(rel: &str) -> Option<Vec<u8>> {
    Some(read(&format!("{}/{rel}", env("ZUCCHINI_DEX_TESTDATA")?)))
}
fn pad(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// Synthetic ZTF document: `lines` lines of words, with absolute references; `variant` changes ~12% of the lines.
fn ztf_doc(lines: u32, variant: u64) -> Vec<u8> {
    let mut x = 0x1234_5678_9ABC_DEF1u64;
    let mut next = |m: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % m
    };
    let mut out = b"ZTxt".to_vec();
    for _ in 0..lines {
        let changed = variant != 0 && next(100) < 12;
        let words = 2 + next(6);
        let mut line = Vec::new();
        for _ in 0..words {
            let w = next(4000);
            line.extend_from_slice(format!("w{} ", if changed { w ^ variant } else { w }).as_bytes());
        }
        if next(3) == 0 {
            let t = 1 + next(lines as u64) as u32;
            let t = if changed { 1 + (t + 7) % lines } else { t };
            line.extend_from_slice(format!("<{t:04},0001>").as_bytes());
        }
        out.extend_from_slice(&line);
        out.push(b'\n');
    }
    out.extend_from_slice(b"txTZ\n");
    out
}

fn all_pairs() -> Vec<Pair> {
    let none = Formats::default();
    vec![
        Pair { name: "setup1->2 (PE)", formats: none, load: || Some((refdata("setup1.exe"), refdata("setup2.exe"))) },
        Pair { name: "chrome64_1->2 (PE)", formats: none, load: || Some((refdata("chrome64_1.exe"), refdata("chrome64_2.exe"))) },
        Pair {
            name: "x86_64 coreutils->full (ELF)",
            formats: none,
            load: || Some((elf("x86_64/coreutils/bin/coreutils")?, elf("x86_64/coreutils-full/bin/coreutils")?)),
        },
        Pair {
            name: "aarch64 coreutils->full (ELF)",
            formats: none,
            load: || Some((elf("aarch64/coreutils/bin/coreutils")?, elf("aarch64/coreutils-full/bin/coreutils")?)),
        },
        Pair {
            name: "armv7l sed->grep (ELF)",
            formats: none,
            load: || Some((elf("armv7l/gnused/bin/sed")?, elf("armv7l/gnugrep/bin/grep")?)),
        },
        Pair {
            name: "composite PE+ELF64+ELFa64",
            formats: none,
            load: || {
                let p = pad(7, 70_000);
                let q = pad(9, 33_333);
                let old = [refdata("setup1.exe"), p.clone(), elf("x86_64/coreutils/bin/coreutils")?, q.clone(), elf("aarch64/coreutils/bin/coreutils")?].concat();
                let new = [refdata("setup2.exe"), p, elf("x86_64/coreutils-full/bin/coreutils")?, q, elf("aarch64/coreutils-full/bin/coreutils")?].concat();
                Some((old, new))
            },
        },
        Pair {
            name: "Binary Eye 181->182 (DEX)",
            formats: Formats { dex: true, ztf: false },
            load: || Some((dex("real/de.markusfisch.android.binaryeye_181.dex")?, dex("real/de.markusfisch.android.binaryeye_182.dex")?)),
        },
        Pair {
            name: "Diary 1103->1104 (DEX)",
            formats: Formats { dex: true, ztf: false },
            load: || Some((dex("real/org.billthefarmer.diary_1103.dex")?, dex("real/org.billthefarmer.diary_1104.dex")?)),
        },
        Pair { name: "synthetic text (ZTF)", formats: Formats { dex: false, ztf: true }, load: || Some((ztf_doc(6000, 0), ztf_doc(6000, 5))) },
    ]
}

fn opts(f: Formats) -> GenerateOptions {
    // `BENCH_THREADS=1` measures the sequential path (default: available_parallelism).
    let threads = env("BENCH_THREADS").and_then(|v| v.parse().ok()).and_then(std::num::NonZeroUsize::new);
    GenerateOptions { formats: f, threads, ..Default::default() }
}

fn vm_hwm_kb() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines()
        .find(|l| l.starts_with("VmHWM:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// Child: `child <op> <pair name> <runs> <patch file>`. Prints `RESULT <best ms> <VmHWM kB> <patch bytes>`.
fn child(args: &[String]) {
    let (op, name, runs, file) = (args[0].as_str(), args[1].as_str(), args[2].parse::<usize>().unwrap(), &args[3]);
    let pair = all_pairs().into_iter().find(|p| p.name == name).unwrap();
    let (old, new) = (pair.load)().expect("fixtures unavailable");
    let o = opts(pair.formats);
    let mut patch = if op.starts_with("apply") { read(file) } else { Vec::new() };
    let mut best = f64::MAX;
    for _ in 0..runs {
        let t = Instant::now();
        match op {
            "gen_raw" => patch = zucchini::generate_patch_with_uncertified(&old, &new, &o).unwrap(),
            "gen_cert" => patch = zucchini::generate_patch_with(&old, &new, &o).unwrap(),
            "gen_cpp" => patch = oracle::cpp_generate(&old, &new, false).unwrap(),
            "apply_rust" => {
                let out = zucchini::apply(&old, &patch).unwrap();
                best = best.min(t.elapsed().as_secs_f64() * 1e3);
                assert!(out == new, "rust apply mismatch");
                continue;
            }
            "apply_cpp" => {
                let out = oracle::cpp_apply(&old, &patch).unwrap();
                best = best.min(t.elapsed().as_secs_f64() * 1e3);
                assert!(out == new, "cpp apply mismatch");
                continue;
            }
            _ => panic!("bad op"),
        }
        best = best.min(t.elapsed().as_secs_f64() * 1e3);
    }
    if !op.starts_with("apply") {
        std::fs::write(file, &patch).unwrap();
    }
    println!("RESULT {best:.3} {} {}", vm_hwm_kb(), patch.len());
}

fn measure(op: &str, name: &str, runs: usize, file: &std::path::Path) -> (f64, u64, usize) {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["child", op, name, &runs.to_string(), file.to_str().unwrap()])
        .output()
        .unwrap();
    let s = String::from_utf8_lossy(&out.stdout);
    let line = s.lines().find(|l| l.starts_with("RESULT")).unwrap_or_else(|| panic!("{op} {name} failed: {}", String::from_utf8_lossy(&out.stderr)));
    let f: Vec<&str> = line.split_whitespace().collect();
    (f[1].parse().unwrap(), f[2].parse().unwrap(), f[3].parse().unwrap())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("child") {
        return child(&args[1..]);
    }
    let mut runs = 5usize;
    let mut filters = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--runs" {
            runs = it.next().unwrap().parse().unwrap();
        } else {
            filters.push(a.clone());
        }
    }
    let dir = std::env::temp_dir().join(format!("zbench-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut times = Vec::new();
    let mut mems = Vec::new();
    let mut bad = false;
    for p in all_pairs() {
        if !SET.iter().any(|s| p.name.contains(s)) || !(filters.is_empty() || filters.iter().any(|f| p.name.contains(f.as_str()))) {
            continue;
        }
        let Some((_, new)) = (p.load)() else {
            eprintln!("skipping {}: fixtures unavailable", p.name);
            continue;
        };
        let (fr, fc, fp) = (dir.join("rust.patch"), dir.join("cert.patch"), dir.join("cpp.patch"));
        let r = measure("gen_raw", p.name, runs, &fr);
        let c = measure("gen_cert", p.name, runs, &fc);
        let x = measure("gen_cpp", p.name, runs, &fp);
        let ar = measure("apply_rust", p.name, runs, &fr);
        let ac = measure("apply_cpp", p.name, runs, &fp);
        let (rb, cb, xb) = (read(fr.to_str().unwrap()), read(fc.to_str().unwrap()), read(fp.to_str().unwrap()));
        let ident = if rb == xb { "yes".to_string() } else { bad = true; "**MISMATCH**".to_string() };
        let cident = if cb == xb { "yes".to_string() } else { bad = true; "**MISMATCH**".to_string() };
        if rb != xb {
            eprintln!("!!! {}: Rust patch ({} B) != C++ patch ({} B)", p.name, rb.len(), xb.len());
        }
        times.push(format!(
            "| {} | {} KB | {} B | {:.1} | {:.1} | {:.1} | {:.2} | {:.2} | {} / {} |",
            p.name, new.len() / 1024, r.2, r.0, c.0, x.0, ar.0, ac.0, ident, cident
        ));
        let mb = |k: u64| format!("{:.0}", k as f64 / 1024.0);
        mems.push(format!("| {} | {} | {} | {} | {} | {} |", p.name, mb(r.1), mb(c.1), mb(x.1), mb(ar.1), mb(ac.1)));
    }
    let _ = std::fs::remove_dir_all(&dir);
    println!("Best of {runs} runs, {} cores.\n", std::thread::available_parallelism().map_or(0, |n| n.get()));
    println!("| Pair | New size | Patch | Rust gen (ms) | + certify (ms) | C++ gen (ms) | Rust apply (ms) | C++ apply (ms) | Rust = C++ (raw / cert) |");
    println!("| --- | --- | --- | --- | --- | --- | --- | --- | --- |");
    for l in &times {
        println!("{l}");
    }
    println!("\nPeak RSS (MB, VmHWM of the measuring process, includes old+new images):\n");
    println!("| Pair | Rust gen | + certify | C++ gen | Rust apply | C++ apply |");
    println!("| --- | --- | --- | --- | --- | --- |");
    for l in &mems {
        println!("{l}");
    }
    if bad {
        eprintln!("!!! Rust/C++ patch MISMATCH detected");
        std::process::exit(1);
    }
}
