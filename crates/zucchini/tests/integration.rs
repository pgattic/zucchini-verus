//! Tests of the file API (`zucchini::integration`, `zucchini_integration.cc`):
//! output-file handling, `keep`, status codes.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use zucchini::integration;
use zucchini::{GenerateOptions, Status};

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!("zucchini-integ-test-{}-{}", std::process::id(), n));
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

fn sample() -> (Vec<u8>, Vec<u8>) {
    let old: Vec<u8> = (0..20_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
    let mut new = old.clone();
    new.splice(5000..5000, [1, 2, 3, 4, 5, 6, 7, 8, 9]);
    new[300] ^= 0x55;
    (old, new)
}

struct Fixture {
    d: TempDir,
    old: PathBuf,
    new: PathBuf,
    patch: PathBuf,
    out: PathBuf,
    old_data: Vec<u8>,
    new_data: Vec<u8>,
}

fn fixture() -> Fixture {
    let d = TempDir::new();
    let (old_data, new_data) = sample();
    let (old, new, patch, out) = (d.path("old"), d.path("new"), d.path("patch"), d.path("out"));
    fs::write(&old, &old_data).unwrap();
    fs::write(&new, &new_data).unwrap();
    Fixture { d, old, new, patch, out, old_data, new_data }
}

fn opts() -> GenerateOptions {
    GenerateOptions::default()
}

fn gen_ok(f: &Fixture) {
    integration::generate(&f.old, &f.new, &f.patch, &opts(), false).unwrap();
}

#[test]
fn generate_and_apply_round_trip() {
    let f = fixture();
    gen_ok(&f);
    assert!(f.patch.exists());
    integration::verify_patch(&f.patch).unwrap();
    integration::apply(&f.old, &f.patch, &f.out, false).unwrap();
    assert_eq!(fs::read(&f.out).unwrap(), f.new_data);
    // The patch equals the library's patch.
    assert_eq!(fs::read(&f.patch).unwrap(), zucchini::generate_patch(&f.old_data, &f.new_data).unwrap());
    // Raw option and keep on success.
    let raw = GenerateOptions { raw: true, ..opts() };
    integration::generate(&f.old, &f.new, &f.patch, &raw, true).unwrap();
    assert_eq!(fs::read(&f.patch).unwrap(), zucchini::generate_raw_patch(&f.old_data, &f.new_data).unwrap());
}

#[test]
fn output_is_truncated_not_appended() {
    let f = fixture();
    fs::write(&f.out, vec![0xAAu8; 100_000]).unwrap();
    gen_ok(&f);
    gen_ok(&f);
    integration::apply(&f.old, &f.patch, &f.out, false).unwrap();
    assert_eq!(fs::read(&f.out).unwrap(), f.new_data);
}

#[test]
fn generate_missing_or_empty_input_is_read_error() {
    let f = fixture();
    let missing = f.d.path("nope");
    let e = integration::generate(&missing, &f.new, &f.patch, &opts(), false).unwrap_err();
    assert_eq!(e.status, Status::FileReadError);
    // C++ creates the output before reading inputs and does not clean up on read errors.
    assert_eq!(fs::read(&f.patch).unwrap().len(), 0);
    fs::remove_file(&f.patch).unwrap();
    let e = integration::generate(&f.old, &missing, &f.patch, &opts(), false).unwrap_err();
    assert_eq!(e.status, Status::FileReadError);
    fs::remove_file(&f.patch).unwrap();
    // Empty files cannot be memory mapped by C++.
    let empty = f.d.path("empty");
    fs::write(&empty, b"").unwrap();
    let e = integration::generate(&empty, &f.new, &f.patch, &opts(), false).unwrap_err();
    assert_eq!(e.status, Status::FileReadError);
}

#[test]
fn generate_unwritable_output() {
    let f = fixture();
    let bad = f.d.path("no/such/dir/patch");
    let e = integration::generate(&f.old, &f.new, &bad, &opts(), false).unwrap_err();
    assert_eq!(e.status, Status::FileWriteError);
    assert!(!bad.exists());
    // Read errors take precedence (output problems surface when the output is mapped).
    let e = integration::generate(&f.d.path("nope"), &f.new, &bad, &opts(), false).unwrap_err();
    assert_eq!(e.status, Status::FileReadError);
    // Output path is a directory.
    let e = integration::generate(&f.old, &f.new, &f.d.0, &opts(), true).unwrap_err();
    assert_eq!(e.status, Status::FileWriteError);
    assert!(f.d.0.is_dir());
}

#[test]
fn apply_wrong_old_image_deletes_output_unless_keep() {
    let f = fixture();
    gen_ok(&f);
    let mut wrong = f.old_data.clone();
    wrong[0] ^= 1;
    fs::write(&f.old, &wrong).unwrap();

    let e = integration::apply(&f.old, &f.patch, &f.out, false).unwrap_err();
    assert_eq!(e.status, Status::InvalidOldImage);
    assert!(!f.out.exists());

    let e = integration::apply(&f.old, &f.patch, &f.out, true).unwrap_err();
    assert_eq!(e.status, Status::InvalidOldImage);
    // Kept: a file of the patch's new_size bytes (zeros, never written to).
    let kept = fs::read(&f.out).unwrap();
    assert_eq!(kept.len(), f.new_data.len());
    assert!(kept.iter().all(|&b| b == 0));
}

#[test]
fn apply_wrong_new_checksum_status() {
    // Corrupt the stored new-file CRC (header bytes 20..24): apply fails with InvalidNewImage.
    let f = fixture();
    gen_ok(&f);
    let mut patch = fs::read(&f.patch).unwrap();
    patch[20] ^= 0xFF;
    fs::write(&f.patch, &patch).unwrap();
    let e = integration::apply(&f.old, &f.patch, &f.out, false).unwrap_err();
    assert_eq!(e.status, Status::InvalidNewImage);
    assert!(!f.out.exists());
    let e = integration::apply(&f.old, &f.patch, &f.out, true).unwrap_err();
    assert_eq!(e.status, Status::InvalidNewImage);
    assert!(f.out.exists());
}

#[test]
fn apply_bad_patch_and_missing_files() {
    let f = fixture();
    gen_ok(&f);
    let mut patch = fs::read(&f.patch).unwrap();
    patch[0] ^= 0xFF;
    fs::write(&f.patch, &patch).unwrap();
    let e = integration::apply(&f.old, &f.patch, &f.out, false).unwrap_err();
    assert_eq!(e.status, Status::PatchReadError);
    // Output was created before the patch was read, and is not removed (C++).
    assert_eq!(fs::read(&f.out).unwrap().len(), 0);
    assert_eq!(integration::verify_patch(&f.patch).unwrap_err().status, Status::PatchReadError);

    fs::remove_file(&f.out).unwrap();
    let e = integration::apply(&f.old, &f.d.path("nope"), &f.out, false).unwrap_err();
    assert_eq!(e.status, Status::FileReadError);
    assert_eq!(integration::verify_patch(&f.d.path("nope")).unwrap_err().status, Status::FileReadError);

    gen_ok(&f);
    fs::remove_file(&f.out).unwrap();
    let e = integration::apply(&f.d.path("nope"), &f.patch, &f.out, false).unwrap_err();
    assert_eq!(e.status, Status::FileReadError);
}

#[test]
fn apply_unwritable_output() {
    let f = fixture();
    gen_ok(&f);
    let bad = f.d.path("no/such/dir/out");
    let e = integration::apply(&f.old, &f.patch, &bad, false).unwrap_err();
    assert_eq!(e.status, Status::FileWriteError);
    let e = integration::apply(&f.old, &f.patch, &f.d.0, true).unwrap_err();
    assert_eq!(e.status, Status::FileWriteError);
}

#[test]
fn apply_success_with_keep() {
    let f = fixture();
    gen_ok(&f);
    integration::apply(&f.old, &f.patch, &f.out, true).unwrap();
    assert_eq!(fs::read(&f.out).unwrap(), f.new_data);
}

#[test]
fn read_input_rules() {
    let f = fixture();
    assert_eq!(integration::read_input(&f.old).unwrap(), f.old_data);
    assert_eq!(integration::read_input(Path::new("/nonexistent/x")).unwrap_err().status, Status::FileReadError);
    assert_eq!(integration::read_input(&f.d.0).unwrap_err().status, Status::FileReadError);
}

#[test]
fn imposed_and_scan_options_reach_generation() {
    let f = fixture();
    let o = GenerateOptions { imposed_matches: Some("0+100=0+100".into()), start_scan_at: Some(5), ..opts() };
    integration::generate(&f.old, &f.new, &f.patch, &o, false).unwrap();
    assert_eq!(fs::read(&f.patch).unwrap(), zucchini::generate_patch_with(&f.old_data, &f.new_data, &o).unwrap());
}
