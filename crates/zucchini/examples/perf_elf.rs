//! Timing of in-process ELF gens (`generate_patch_unchecked`) and apply on the
//! ELF pairs of `$ZUCCHINI_ELF_TESTDATA` (x86_64 coreutils, aarch64 coreutils,
//! armv7l sed -> grep). Run: `cargo run --release -p zucchini --example perf_elf`.
use std::time::Instant;

fn med(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn main() {
    let Ok(root) = std::env::var("ZUCCHINI_ELF_TESTDATA") else {
        eprintln!("ZUCCHINI_ELF_TESTDATA is unset: skipping");
        return;
    };
    let pairs = [
        ("x86_64 coreutils -> coreutils-full", "x86_64/coreutils/bin/coreutils", "x86_64/coreutils-full/bin/coreutils"),
        ("aarch64 coreutils -> coreutils-full", "aarch64/coreutils/bin/coreutils", "aarch64/coreutils-full/bin/coreutils"),
        ("armv7l sed -> grep", "armv7l/gnused/bin/sed", "armv7l/gnugrep/bin/grep"),
        ("armv7l coreutils -> sed", "armv7l/coreutils/bin/coreutils", "armv7l/gnused/bin/sed"),
    ];
    for (name, o, n) in pairs {
        let old = std::fs::read(format!("{root}/{o}")).unwrap();
        let new = std::fs::read(format!("{root}/{n}")).unwrap();
        let mut gens = vec![];
        let mut patch = vec![];
        for _ in 0..7 {
            let t = Instant::now();
            patch = zucchini::generate_patch_unchecked(&old, &new).unwrap();
            gens.push(t.elapsed().as_secs_f64() * 1e3);
        }
        let mut app = vec![];
        for _ in 0..15 {
            let t = Instant::now();
            let out = zucchini::apply(&old, &patch).unwrap();
            app.push(t.elapsed().as_secs_f64() * 1e3);
            assert_eq!(out, new);
        }
        println!("{name}: patch {} B, gen {:.1} ms, apply {:.1} ms", patch.len(), med(gens), med(app));
    }
}
