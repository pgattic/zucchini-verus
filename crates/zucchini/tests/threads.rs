//! Phase 13c: parallel element generation does not change the patch.

use std::num::NonZeroUsize;
use zucchini::{apply, generate_patch_with, generate_patch_with_uncertified, GenerateOptions};

fn refdata(name: &str) -> Vec<u8> {
    let dir = std::env::var("ZUCCHINI_REFERENCE_DIR").expect("ZUCCHINI_REFERENCE_DIR unset: run through `nix develop`");
    std::fs::read(format!("{dir}/testdata/{name}")).unwrap()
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

fn with_threads(t: usize) -> GenerateOptions {
    GenerateOptions { threads: NonZeroUsize::new(t), ..Default::default() }
}

fn check(old: &[u8], new: &[u8]) {
    let seq = generate_patch_with_uncertified(old, new, &with_threads(1)).unwrap();
    for t in [0, 2, 4] {
        // 0 = None: available_parallelism.
        let par = generate_patch_with_uncertified(old, new, &with_threads(t)).unwrap();
        assert!(par == seq, "threads={t}: patch differs from the sequential one");
    }
    let certified = generate_patch_with(old, new, &with_threads(4)).unwrap();
    assert_eq!(certified, seq);
    assert_eq!(apply(old, &seq).unwrap(), new);
}

/// Three PE elements separated by gaps (and gaps at both ends).
#[test]
fn threads_do_not_change_multi_element_patch() {
    let (p, q) = (pad(7, 30_000), pad(9, 12_345));
    let old = [pad(1, 5000), refdata("setup1.exe"), p.clone(), refdata("chrome64_1.exe"), q.clone()].concat();
    let new = [pad(1, 5000), refdata("setup2.exe"), p, refdata("chrome64_2.exe"), q, pad(3, 777)].concat();
    check(&old, &new);
}

/// The Phase 13 composite (PE + x86_64 ELF + aarch64 ELF) when the ELF corpus is available.
#[test]
fn threads_do_not_change_composite_patch() {
    let Ok(root) = std::env::var("ZUCCHINI_ELF_TESTDATA") else {
        eprintln!("ZUCCHINI_ELF_TESTDATA unset: skipping");
        return;
    };
    let elf = |p: &str| std::fs::read(format!("{root}/{p}")).unwrap();
    let (p, q) = (pad(7, 70_000), pad(9, 33_333));
    let old = [refdata("setup1.exe"), p.clone(), elf("x86_64/coreutils/bin/coreutils"), q.clone(), elf("aarch64/coreutils/bin/coreutils")].concat();
    let new = [refdata("setup2.exe"), p, elf("x86_64/coreutils-full/bin/coreutils"), q, elf("aarch64/coreutils-full/bin/coreutils")].concat();
    check(&old, &new);
}

/// Single element, no gaps, and the fully raw case.
#[test]
fn threads_single_element_and_raw() {
    check(&refdata("setup1.exe"), &refdata("setup2.exe"));
    let (a, b) = (pad(5, 20_000), pad(6, 20_000));
    check(&a, &b);
}
