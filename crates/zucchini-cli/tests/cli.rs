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
        "CRC32: cbf43926"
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
    assert!(String::from_utf8_lossy(&out.stdout).contains("OK"));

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

#[test]
fn unsupported_switches() {
    let d = TempDir::new();
    let f = d.path("f");
    fs::write(&f, b"x").unwrap();
    let out = run(&["-gen", s(&f), s(&f), s(&d.path("p")), "-impose=0+1=0+1"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not supported yet"));
}
