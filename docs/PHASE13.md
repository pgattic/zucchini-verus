# Phase 13: performance

Baseline (release, best of runs, 4-core machine, 2026-12-07; C++ = `zucchini-sys` 0.1.1 oracle with the crate's
default flags, not Chrome's build):

| Pair | New size | C++ gen | Rust gen | + certify | C++ apply | Rust apply |
| --- | --- | --- | --- | --- | --- | --- |
| setup1 -> setup2 (PE) | 943 KB | 360 ms | 297 ms | 313 ms | 20.7 ms | 14.1 ms |
| chrome64_1 -> 2 (PE) | 812 KB | 388 ms | 311 ms | 324 ms | 17.7 ms | 12.2 ms |
| coreutils -> coreutils-full (x86_64 ELF) | 1.6 MB | 749 ms | 598 ms | 632 ms | 54.5 ms | 34.2 ms |

Constraints: patch bytes unchanged (C++ byte-identity tests are the guard); no pair slower by more than 5%;
apply changes inside `zucchini-verified` keep all proofs and the trusted base unchanged.

## 13a. Benchmark harness

`crates/zucchini-oracle/examples/bench_vs_cpp.rs` (release): gen (uncertified, certified), apply (verified, C++)
and peak RSS on the pairs above plus aarch64 / armv7l ELF, DEX (Binary Eye 181 -> 182, Diary), ZTF and a
multi-element composite. Prints a markdown table; results recorded in this file before and after each step.

## 13b. Profile generation

Profile gen on chrome64, coreutils and Binary Eye with `perf` or `samply` (from nixpkgs via `nix shell`).
Record the top hotspots here. Fix what is cheap and output-preserving (allocation churn, redundant copies,
data-structure choices); candidates to check: suffix array construction, equivalence-map search, image index,
reference sorting.

## 13c. Parallel element generation

`generate_buffer_common` diffs each matched element and each raw gap independently, on one thread (as C++).
Run them on scoped threads (`std::thread::scope`, bounded by `available_parallelism` and an option
`GenerateOptions::threads`), assembling element patches in the original order so the output is byte-identical.
Measure the gain on multi-element inputs and peak memory.

## 13d. Apply (only if 13b shows a cheap win)

Apply is already 12-34 ms. Only consider verified bulk-copy rewrites of hot loops if profiling shows a clear
win; proofs must stay intact.

## Exit

Before/after table for every pair, peak memory, and the list of changes with their individual gains.
