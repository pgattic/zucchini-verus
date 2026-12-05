//! Timing of in-process gens (`generate_patch_unchecked`) and apply
//! (`apply`, `apply_unverified`) on the PE testdata pairs. Run:
//! `cargo run --release -p zucchini --example perf_pe`.
use std::time::Instant;

fn med(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn main() {
    let d = format!("{}/testdata", std::env::var("ZUCCHINI_REFERENCE_DIR").expect("ZUCCHINI_REFERENCE_DIR is unset: run through `nix develop`"));
    for (a, b) in [("setup1.exe", "setup2.exe"), ("chrome64_1.exe", "chrome64_2.exe")] {
        let old = std::fs::read(format!("{d}/{a}")).unwrap();
        let new = std::fs::read(format!("{d}/{b}")).unwrap();
        let mut gens = vec![];
        let mut patch = vec![];
        for _ in 0..7 {
            let t = Instant::now();
            patch = zucchini::generate_patch_unchecked(&old, &new).unwrap();
            gens.push(t.elapsed().as_secs_f64() * 1e3);
        }
        let mut app = vec![];
        let mut appu = vec![];
        for _ in 0..15 {
            let t = Instant::now();
            let out = zucchini::apply(&old, &patch).unwrap();
            app.push(t.elapsed().as_secs_f64() * 1e3);
            assert_eq!(out, new);
            let t = Instant::now();
            let out = zucchini::apply_unverified(&old, &patch).unwrap();
            appu.push(t.elapsed().as_secs_f64() * 1e3);
            assert_eq!(out, new);
        }
        println!(
            "{a}->{b}: patch {} B, gen {:.1} ms, apply {:.1} ms, apply_unverified {:.1} ms",
            patch.len(),
            med(gens),
            med(app),
            med(appu)
        );
    }
}
