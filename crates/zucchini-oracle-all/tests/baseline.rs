//! Stage 10a baseline: Rust port vs the ALL-formats C++ oracle (`zucchini-sys-all`, DEX and ZTF
//! compiled in) on inputs that contain no DEX / ZTF. There the all-on C++ must behave exactly
//! like the stock oracle, and the Rust port must produce byte-identical patches whatever
//! `Formats` it detects with (DEX / ZTF detection is still a stub; 10b/10c fill it in).
//!
//! Stock-vs-Rust equality is covered by `crates/zucchini-oracle` (default formats), so the chain
//! stock C++ == Rust(default) == Rust(all) == all-on C++ pins the two C++ builds together. They
//! cannot be linked into one test binary (identical C symbols).
//!
//! Inputs: PE pairs from `reference/chromium-zucchini/testdata`; ELF pairs from
//! `$ZUCCHINI_ELF_TESTDATA` (skipped with a note when unset). The DEX fixture test needs
//! `$ZUCCHINI_DEX_TESTDATA`.

use zucchini::{Formats, GenerateOptions, apply, generate_patch_with_uncertified};
use zucchini_oracle_all::{cpp_apply, cpp_generate, cpp_generate_with};

fn testdata(name: &str) -> Vec<u8> {
    let p = format!("{}/testdata/{name}", std::env::var("ZUCCHINI_REFERENCE_DIR").expect("ZUCCHINI_REFERENCE_DIR is unset: run through `nix develop`"));
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn elf_file(rel: &str) -> Option<Vec<u8>> {
    let root = std::env::var("ZUCCHINI_ELF_TESTDATA").ok()?;
    let p = format!("{root}/{rel}");
    Some(std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}")))
}

fn formats_variants() -> [Formats; 4] {
    [
        Formats::default(),
        Formats { dex: true, ztf: false },
        Formats { dex: false, ztf: true },
        Formats { dex: true, ztf: true },
    ]
}

/// Rust gen under every `Formats` equals all-on C++ gen; cross apply both ways.
fn check_pair(name: &str, old: &[u8], new: &[u8]) {
    let cpp = cpp_generate(old, new, false).unwrap_or_else(|e| panic!("{name}: C++ gen failed: {e}"));
    for formats in formats_variants() {
        let opts = GenerateOptions { formats, ..Default::default() };
        let rust = generate_patch_with_uncertified(old, new, &opts).unwrap();
        assert!(rust == cpp, "{name}: Rust patch ({formats:?}) differs from all-on C++ ({} vs {} bytes)", rust.len(), cpp.len());
    }
    assert_eq!(cpp_apply(old, &cpp).unwrap(), new, "{name}: C++ apply of C++ patch");
    assert_eq!(apply(old, &cpp).unwrap(), new, "{name}: Rust apply of C++ patch");
    let rust = generate_patch_with_uncertified(old, new, &GenerateOptions::default()).unwrap();
    assert_eq!(cpp_apply(old, &rust).unwrap(), new, "{name}: C++ apply of Rust patch");
    eprintln!("{name}: patch {} bytes identical", cpp.len());
}

#[test]
fn pe_pairs() {
    check_pair("setup", &testdata("setup1.exe"), &testdata("setup2.exe"));
    check_pair("chrome64", &testdata("chrome64_1.exe"), &testdata("chrome64_2.exe"));
}

#[test]
fn pe_raw_and_options() {
    let (old, new) = (testdata("setup1.exe"), testdata("setup2.exe"));
    let cpp = cpp_generate(&old, &new, true).unwrap();
    let opts = GenerateOptions { raw: true, formats: Formats::ALL, ..Default::default() };
    assert!(generate_patch_with_uncertified(&old, &new, &opts).unwrap() == cpp);
    let cpp = cpp_generate_with(&old, &new, false, None, 1000).unwrap();
    let opts = GenerateOptions { start_scan_at: Some(1000), formats: Formats::ALL, ..Default::default() };
    assert!(generate_patch_with_uncertified(&old, &new, &opts).unwrap() == cpp);
}

#[test]
fn elf_pairs() {
    let Some(a) = elf_file("x86_64/coreutils/bin/coreutils") else {
        eprintln!("ZUCCHINI_ELF_TESTDATA is unset: skipping");
        return;
    };
    let b = elf_file("x86_64/coreutils-full/bin/coreutils").unwrap();
    check_pair("x86_64 coreutils", &a, &b);
    let a = elf_file("aarch64/coreutils/bin/coreutils").unwrap();
    let b = elf_file("aarch64/coreutils-full/bin/coreutils").unwrap();
    check_pair("aarch64 coreutils", &a, &b);
    let a = elf_file("i686/gnused/bin/sed").unwrap();
    let b = elf_file("i686/gnugrep/bin/grep").unwrap();
    check_pair("i686 sed/grep", &a, &b);
    let a = elf_file("armv7l/gnused/bin/sed").unwrap();
    let b = elf_file("armv7l/gnugrep/bin/grep").unwrap();
    check_pair("armv7l sed/grep", &a, &b);
}

/// The DEX fixtures exist and the all-on C++ oracle round-trips them (it detects DEX; the Rust
/// port's DEX support arrives in 10c, so no Rust comparison here).
#[test]
fn dex_fixtures_oracle_roundtrip() {
    let Ok(root) = std::env::var("ZUCCHINI_DEX_TESTDATA") else {
        eprintln!("ZUCCHINI_DEX_TESTDATA is unset: skipping");
        return;
    };
    let rd = |p: &str| std::fs::read(format!("{root}/{p}")).unwrap_or_else(|e| panic!("{root}/{p}: {e}"));
    for (a, b) in [
        ("real/org.billthefarmer.diary_1103.dex", "real/org.billthefarmer.diary_1104.dex"),
        ("real/org.billthefarmer.diary_1104.dex", "real/org.billthefarmer.diary_1105.dex"),
        ("real/de.markusfisch.android.binaryeye_181.dex", "real/de.markusfisch.android.binaryeye_182.dex"),
        ("smali/all.dex", "smali/invoke-custom-min.dex"),
    ] {
        let (old, new) = (rd(a), rd(b));
        assert_eq!(&old[..4], b"dex\n");
        let patch = cpp_generate(&old, &new, false).unwrap();
        assert_eq!(cpp_apply(&old, &patch).unwrap(), new, "{a} -> {b}");
        eprintln!("{a} -> {b}: all-on C++ patch {} bytes", patch.len());
    }
}

/// Proves the all-on build really detects DEX: its patch for a real DEX pair differs from what
/// the PE+ELF-only Rust port generates (until 10c makes Rust detect DEX too; then flip this to
/// equality with `Formats { dex: true, .. }`, and keep this inequality for the default formats).
#[test]
fn all_on_oracle_detects_dex() {
    let Ok(root) = std::env::var("ZUCCHINI_DEX_TESTDATA") else {
        eprintln!("ZUCCHINI_DEX_TESTDATA is unset: skipping");
        return;
    };
    let rd = |p: &str| std::fs::read(format!("{root}/{p}")).unwrap();
    let old = rd("real/org.billthefarmer.diary_1103.dex");
    let new = rd("real/org.billthefarmer.diary_1104.dex");
    let cpp = cpp_generate(&old, &new, false).unwrap();
    let rust = generate_patch_with_uncertified(&old, &new, &GenerateOptions::default()).unwrap();
    eprintln!("all-on C++: {} bytes, Rust default (no DEX): {} bytes", cpp.len(), rust.len());
    assert!(cpp != rust, "all-on C++ did not treat the DEX file specially (flags not effective?)");
}
