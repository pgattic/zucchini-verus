use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let p =
            std::env::temp_dir().join(format!("zucchini-cli-test-{}-{}", std::process::id(), n));
        fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zucchini"))
        .args(args)
        .output()
        .unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn sample() -> (Vec<u8>, Vec<u8>) {
    let old: Vec<u8> = (0..20_000u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    let mut new = old.clone();
    new.splice(5000..5000, [1, 2, 3, 4, 5, 6, 7, 8, 9]);
    new.drain(12000..12100);
    new[300] ^= 0x55;
    (old, new)
}

#[test]
fn gen_apply_round_trip() {
    let d = TempDir::new();
    let (old, new) = sample();
    let (o, n, p, r) = (d.path("old"), d.path("new"), d.path("patch"), d.path("out"));
    fs::write(&o, &old).unwrap();
    fs::write(&n, &new).unwrap();
    for raw in [true, false] {
        let mut args = vec!["-gen", s(&o), s(&n), s(&p)];
        if raw {
            args.push("-raw");
        }
        let out = run(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = run(&["-apply", s(&o), s(&p), s(&r)]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(fs::read(&r).unwrap(), new);
        fs::remove_file(&r).unwrap();
    }
}

#[test]
fn apply_failure_leaves_no_output() {
    let d = TempDir::new();
    let (old, new) = sample();
    let (o, n, p, r) = (d.path("old"), d.path("new"), d.path("patch"), d.path("out"));
    fs::write(&o, &old).unwrap();
    fs::write(&n, &new).unwrap();
    assert!(run(&["-gen", s(&o), s(&n), s(&p)]).status.success());
    let mut wrong = old.clone();
    wrong[0] ^= 1;
    fs::write(&o, &wrong).unwrap();
    let out = run(&["-apply", s(&o), s(&p), s(&r)]);
    assert_eq!(out.status.code(), Some(6)); // InvalidOldImage
    assert!(!r.exists());
}

#[test]
fn crc32_known_value() {
    let d = TempDir::new();
    let f = d.path("f");
    fs::write(&f, b"123456789").unwrap();
    let out = run(&["-crc32", s(&f)]);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "CRC32: CBF43926"
    );
}

#[test]
fn verify_good_and_corrupt() {
    let d = TempDir::new();
    let (old, new) = sample();
    let (o, n, p) = (d.path("old"), d.path("new"), d.path("patch"));
    fs::write(&o, &old).unwrap();
    fs::write(&n, &new).unwrap();
    assert!(run(&["-gen", s(&o), s(&n), s(&p)]).status.success());
    let out = run(&["-verify", s(&p)]);
    assert!(out.status.success());
    assert!(out.stdout.is_empty(), "C++ -verify prints nothing on success");

    let bad = d.path("bad");
    let mut data = fs::read(&p).unwrap();
    data[0] ^= 0xFF; // break magic
    fs::write(&bad, &data).unwrap();
    let out = run(&["-verify", s(&bad)]);
    assert_eq!(out.status.code(), Some(4)); // PatchReadError
    assert!(String::from_utf8_lossy(&out.stderr).contains("PatchReadError"));
}

#[test]
fn usage_without_args() {
    let out = run(&[]);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("Version: 2.0"));
    assert!(err.contains("Usage:"));
}

fn pe(name: &str) -> Vec<u8> {
    let p = format!("{}/testdata/{name}", std::env::var("ZUCCHINI_REFERENCE_DIR").expect("ZUCCHINI_REFERENCE_DIR is unset: run through `nix develop`"));
    fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

/// Runs `-gen` with `extra` switches on setup1.exe -> setup2.exe; returns (exit code, patch).
fn gen_pe(d: &TempDir, tag: &str, extra: &[&str]) -> (Option<i32>, Option<Vec<u8>>) {
    let (o, n, p) = (d.path("old.exe"), d.path("new.exe"), d.path(&format!("patch-{tag}")));
    fs::write(&o, pe("setup1.exe")).unwrap();
    fs::write(&n, pe("setup2.exe")).unwrap();
    let mut args = vec!["-gen", s(&o), s(&n), s(&p)];
    args.extend_from_slice(extra);
    let out = run(&args);
    (out.status.code(), fs::read(&p).ok())
}

#[test]
fn gen_impose_and_start_scan_at() {
    let d = TempDir::new();
    let (old_len, new_len) = (pe("setup1.exe").len(), pe("setup2.exe").len());
    let (code, default) = gen_pe(&d, "default", &[]);
    assert_eq!(code, Some(0));
    let default = default.unwrap();
    let (code, raw) = gen_pe(&d, "raw", &["-raw"]);
    assert_eq!(code, Some(0));
    let raw = raw.unwrap();
    assert_ne!(default, raw);

    // Imposing the whole file is what default detection finds.
    let whole = format!("-impose=0+{old_len}=0+{new_len}");
    let (code, p) = gen_pe(&d, "whole", &[&whole]);
    assert_eq!(code, Some(0));
    assert_eq!(p.unwrap(), default);

    // Invalid specs fall back to a raw patch (C++ GenerateBufferCommon), as does an unknown-type region.
    for spec in ["-impose=1", "-impose=0+0=0+1", "-impose=x", "-impose=0+1=0+1,", "-impose=0+4000=0+4000"] {
        let (code, p) = gen_pe(&d, "bad", &[spec]);
        assert_eq!(code, Some(0), "{spec}");
        assert_eq!(p.unwrap(), raw, "{spec}");
    }
    // An empty -impose value (and a bare -impose) is default detection.
    for spec in ["-impose=", "-impose"] {
        let (_, p) = gen_pe(&d, "empty", &[spec]);
        assert_eq!(p.unwrap(), default, "{spec}");
    }

    // -start-scan-at: past the executable's header nothing is detected; junk parses as 0.
    let (_, p) = gen_pe(&d, "scan1", &["-start-scan-at=1"]);
    assert_eq!(p.unwrap(), raw);
    for v in ["-start-scan-at=0", "-start-scan-at=abc", "-start-scan-at=", "-start-scan-at"] {
        let (code, p) = gen_pe(&d, "scan0", &[v]);
        assert_eq!(code, Some(0), "{v}");
        assert_eq!(p.unwrap(), default, "{v}");
    }
    // Meaningless (ignored) together with -raw or -impose.
    let (_, p) = gen_pe(&d, "rawscan", &["-raw", "-start-scan-at=5"]);
    assert_eq!(p.unwrap(), raw);
    let (_, p) = gen_pe(&d, "imposescan", &[&whole, "-start-scan-at=5"]);
    assert_eq!(p.unwrap(), default);

    // Every patch applies.
    let (o, r) = (d.path("old.exe"), d.path("out.exe"));
    for tag in ["whole", "scan1", "rawscan", "imposescan"] {
        let out = run(&["-apply", s(&o), s(&d.path(&format!("patch-{tag}"))), s(&r)]);
        assert!(out.status.success(), "{tag}");
        assert_eq!(fs::read(&r).unwrap(), pe("setup2.exe"), "{tag}");
    }
}

// ---- Phase 9b: tools commands, -keep, usage and exit codes ----

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn usage_lists_all_commands_with_cpp_text() {
    let out = run(&[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        "Must have exactly one of:\n\
         \x20 [-gen, -apply, -verify, -read, -detect, -match, -crc32, -suffix-array]\n\
         Version: 2.0\n\
         Usage:\n\
         \x20 zucchini -gen <old_file> <new_file> <patch_file> [-raw] [-keep] [-start-scan-at=#] [-impose=#+#=#+#,#+#=#+#,...]\n\
         \x20 zucchini -apply <old_file> <patch_file> <new_file> [-keep]\n\
         \x20 zucchini -verify <patch_file>\n\
         \x20 zucchini -read <exe> [-dump]\n\
         \x20 zucchini -detect <archive_file> [-start-scan-at=#]\n\
         \x20 zucchini -match <old_file> <new_file> [-start-scan-at=#] [-impose=#+#=#+#,#+#=#+#,...]\n\
         \x20 zucchini -crc32 <file>\n\
         \x20 zucchini -suffix-array <file>\n"
    );
    assert_eq!(stdout(&out), "");
}

#[test]
fn two_commands_or_wrong_arg_count_prints_usage() {
    let out = run(&["-crc32", "-read", "x"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).starts_with("Must have exactly one of:\n"));
    for (args, usage) in [
        (vec!["-read"], "-read <exe> [-dump]"),
        (vec!["-read", "a", "b"], "-read <exe> [-dump]"),
        (vec!["-match", "a"], "-match <old_file> <new_file>"),
        (vec!["-suffix-array"], "-suffix-array <file>"),
        (vec!["-detect", "a", "b"], "-detect <archive_file> [-start-scan-at=#]"),
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let err = stderr(&out);
        assert!(err.starts_with(usage), "{args:?}: {err}");
        assert!(err.contains("Version: 2.0\nUsage:\n"));
        // Invalid-parameter exits do not print "Failed with code".
        assert!(!err.contains("Failed with code"));
    }
}

#[test]
fn double_dash_ends_switches() {
    let d = TempDir::new();
    let f = d.path("-weird");
    fs::write(&f, b"123456789").unwrap();
    let out = run(&["-crc32", "--", s(&f)]);
    assert!(out.status.success());
    assert_eq!(stdout(&out), "CRC32: CBF43926\n");
}

#[test]
fn read_command() {
    let d = TempDir::new();
    let exe = d.path("setup1.exe");
    fs::write(&exe, pe("setup1.exe")).unwrap();
    let out = run(&["-read", s(&exe)]);
    assert!(out.status.success());
    assert_eq!(
        stdout(&out),
        "Type 0: Pool=0, width=2, #locations=9303, #targets=9303 (ratio=1.0000)\n\
         Type 1: Pool=1, width=4, #locations=9291, #targets=5540 (ratio=1.6771)\n\
         Type 2: Pool=2, width=4, #locations=12795, #targets=3748 (ratio=3.4138)\n"
    );
    let out = run(&["-read", s(&exe), "-dump"]);
    assert!(out.status.success());
    let text = stdout(&out);
    assert!(text.starts_with("Type 0: Pool=0, width=2, #locations=9303, #targets=9303 (ratio=1.0000)\n  000E3C08 00000411\n"));
    assert_eq!(text.lines().count(), 3 + 9303 + 9291 + 12795);

    // Not an executable: message on stdout, extra messages on stderr, status 6.
    let junk = d.path("junk");
    fs::write(&junk, vec![0u8; 64]).unwrap();
    let out = run(&["-read", s(&junk)]);
    assert_eq!(out.status.code(), Some(6));
    assert_eq!(stdout(&out), "Input file not recognized as executable.\n");
    let err = stderr(&out);
    assert!(err.contains("Fatal error found when dumping references.\n"));
    assert!(err.ends_with("Failed with code 6\n"));

    // Missing and empty files are read errors.
    let out = run(&["-read", s(&d.path("nope"))]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    let empty = d.path("empty");
    fs::write(&empty, b"").unwrap();
    assert_eq!(run(&["-read", s(&empty)]).status.code(), Some(2));
}

#[test]
fn detect_command() {
    let d = TempDir::new();
    let (a, b) = (pe("setup1.exe"), pe("chrome64_1.exe"));
    let mut img = vec![0u8; 16];
    img.extend(&a);
    img.extend(&b);
    let f = d.path("archive");
    fs::write(&f, &img).unwrap();
    let out = run(&["-detect", s(&f)]);
    assert!(out.status.success());
    let total = a.len() + b.len();
    assert_eq!(
        stdout(&out),
        format!(
            "-- 00000000 +00000010: ?\n-- 00000010 +{:08X}: Windows PE x86\n-- {:08X} +{:08X}: Windows PE x64\n\n\
             Detected {total}/{} bytes => {:.2}%.\n",
            a.len(),
            16 + a.len(),
            b.len(),
            img.len(),
            total as f64 * 100.0 / img.len() as f64
        )
    );
    // -start-scan-at skips the first executable.
    let start = format!("-start-scan-at={}", 16 + a.len());
    let out = run(&["-detect", s(&f), &start]);
    assert!(out.status.success());
    assert!(stdout(&out).contains("Windows PE x64"));
    assert!(!stdout(&out).contains("Windows PE x86"));
}

#[test]
fn match_command() {
    let d = TempDir::new();
    let (o, n) = (d.path("old"), d.path("new"));
    let (a, b) = (pe("setup1.exe"), pe("setup2.exe"));
    fs::write(&o, &a).unwrap();
    fs::write(&n, &b).unwrap();
    let out = run(&["-match", s(&o), s(&n)]);
    assert!(out.status.success());
    let text = stdout(&out);
    assert!(text.starts_with("Comparing old (1 elements) and new (1 elements)\n"));
    assert!(text.ends_with(&format!(
        "Found 1 nontrivial matches and 0 identical matches.\n\
         To impose the same matches by command line, use: \n\x20 -impose=0+{}=0+{}\n",
        a.len(),
        b.len()
    )));
    // Imposed: quiet output; the printed -impose string can be fed back to -gen.
    let spec = format!("-impose=0+{}=0+{}", a.len(), b.len());
    let out = run(&["-match", s(&o), s(&n), &spec]);
    assert_eq!(
        stdout(&out),
        format!(
            "Found 1 nontrivial matches and 0 identical matches.\n\
             To impose the same matches by command line, use: \n\x20 {spec}\n"
        )
    );
    // Failure: no trailing newline, status 10.
    let out = run(&["-match", s(&o), s(&n), "-impose=0+1=0"]);
    assert_eq!(out.status.code(), Some(10));
    assert_eq!(stdout(&out), "RunMatch() failed.");
    let err = stderr(&out);
    assert!(err.contains("Fatal error found when matching executables.\n"));
    assert!(err.ends_with("Failed with code 10\n"));
    // Missing second file.
    assert_eq!(run(&["-match", s(&o), s(&d.path("nope"))]).status.code(), Some(2));
}

#[test]
fn suffix_array_command() {
    let d = TempDir::new();
    let f = d.path("f");
    fs::write(&f, pe("setup2.exe")).unwrap();
    let out = run(&["-suffix-array", s(&f)]);
    assert!(out.status.success());
    assert_eq!(stdout(&out), "");
    assert_eq!(run(&["-suffix-array", s(&d.path("nope"))]).status.code(), Some(2));
}

#[test]
fn elf_tools_commands() {
    let Ok(root) = std::env::var("ZUCCHINI_ELF_TESTDATA") else {
        eprintln!("ZUCCHINI_ELF_TESTDATA unset; skipping");
        return;
    };
    let f = format!("{root}/x86_64/hello/bin/hello");
    let out = run(&["-detect", &f]);
    assert!(out.status.success());
    assert!(stdout(&out).starts_with("-- 00000000 +0000FBB8: ELF x64\n"));
    let out = run(&["-read", &f]);
    assert_eq!(
        stdout(&out),
        "Type 0: Pool=0, width=8, #locations=19, #targets=19 (ratio=1.0000)\n\
         Type 1: Pool=1, width=8, #locations=19, #targets=19 (ratio=1.0000)\n\
         Type 2: Pool=2, width=4, #locations=1232, #targets=728 (ratio=1.6923)\n"
    );
    let out = run(&["-match", &f, &f]);
    assert!(stdout(&out).contains("Found 0 nontrivial matches and 1 identical matches."));
}

#[test]
fn keep_on_gen() {
    let d = TempDir::new();
    let (o, n, p) = (d.path("old"), d.path("new"), d.path("patch"));
    let (old, new) = sample();
    fs::write(&o, &old).unwrap();
    fs::write(&n, &new).unwrap();
    // Success: patch kept with or without -keep.
    assert!(run(&["-gen", s(&o), s(&n), s(&p), "-keep"]).status.success());
    assert!(p.exists());
    fs::remove_file(&p).unwrap();
    // Unreadable input: the (empty) output created up front stays, as in C++.
    let out = run(&["-gen", s(&d.path("nope")), s(&n), s(&p)]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).ends_with("Failed with code 2\n"));
    assert_eq!(fs::read(&p).unwrap().len(), 0);
    // Unwritable output.
    let out = run(&["-gen", s(&o), s(&n), s(&d.path("no/dir/patch")), "-keep"]);
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn keep_on_apply() {
    let d = TempDir::new();
    let (o, n, p, r) = (d.path("old"), d.path("new"), d.path("patch"), d.path("out"));
    let (old, new) = sample();
    fs::write(&o, &old).unwrap();
    fs::write(&n, &new).unwrap();
    assert!(run(&["-gen", s(&o), s(&n), s(&p)]).status.success());
    let mut wrong = old.clone();
    wrong[7] ^= 1;
    fs::write(&o, &wrong).unwrap();

    // Without -keep a failed apply leaves nothing; with -keep the output stays (new_size zero bytes).
    let out = run(&["-apply", s(&o), s(&p), s(&r)]);
    assert_eq!(out.status.code(), Some(6));
    assert!(!r.exists());
    let out = run(&["-apply", s(&o), s(&p), s(&r), "-keep"]);
    assert_eq!(out.status.code(), Some(6));
    assert_eq!(fs::read(&r).unwrap(), vec![0u8; new.len()]);

    // Success with -keep.
    fs::write(&o, &old).unwrap();
    assert!(run(&["-apply", s(&o), s(&p), s(&r), "-keep"]).status.success());
    assert_eq!(fs::read(&r).unwrap(), new);

    // Bad patch: status 4, the pre-created output remains (C++), nothing mapped.
    fs::remove_file(&r).unwrap();
    let bad = d.path("bad");
    fs::write(&bad, b"not a patch").unwrap();
    let out = run(&["-apply", s(&o), s(&bad), s(&r)]);
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(fs::read(&r).unwrap().len(), 0);
    // Unwritable output.
    let out = run(&["-apply", s(&o), s(&p), s(&d.path("no/dir/out"))]);
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn empty_input_is_read_error() {
    let d = TempDir::new();
    let e = d.path("empty");
    fs::write(&e, b"").unwrap();
    assert_eq!(run(&["-crc32", s(&e)]).status.code(), Some(2));
    assert_eq!(run(&["-verify", s(&e)]).status.code(), Some(2));
}
