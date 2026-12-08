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

## 13a. Benchmark harness (done)

`crates/zucchini-oracle/examples/bench_vs_cpp.rs` (PE, ELF, composite pairs) and
`crates/zucchini-oracle-all/examples/bench_vs_cpp_all.rs` (DEX, ZTF; the all-formats C++ oracle has clashing symbols, hence
a second example) share `crates/zucchini-oracle/examples/bench_common.inc` (`include!`d). Run, from the repo root:

```
nix develop -c cargo run --release -p zucchini-oracle     --example bench_vs_cpp     -- [--runs N] [name-substring...]
nix develop -c cargo run --release -p zucchini-oracle-all --example bench_vs_cpp_all -- [--runs N] [name-substring...]
```

Default N = 5, best of N. Every measurement runs in a child process (the example re-executes itself with `child <op> ...`),
which reports its best time and `VmHWM` (peak RSS, includes the old and new images), so memory is per operation. Columns:
Rust gen without certification (`generate_patch_with_uncertified`), Rust gen certified (`generate_patch_with`, the default
path), C++ gen, Rust apply (`zucchini::apply`, verified), C++ apply. The parent compares the Rust, certified-Rust and C++
patch bytes and prints `**MISMATCH**` (exit code 1) on any difference; no mismatch was seen on any pair, before or after.
Pairs: PE setup1->2, chrome64_1->2; ELF x86_64 and aarch64 coreutils -> coreutils-full, armv7l sed -> grep (armv7l
coreutils is multicall, so there is no near-twin pair; sed/grep is the existing differential pair); composite = setup1 +
pad + x86_64 coreutils + pad + aarch64 coreutils (3 elements) -> the "new" counterparts; DEX Binary Eye 181 -> 182 and Diary
1103 -> 1104; ZTF is a synthetic 6000-line text with `<line,col>` references where ~12% of lines change (no ZTF
fixtures exist in the reference data). DEX/ZTF use `GenerateOptions { formats }` on the Rust side.

Before (start of Phase 13; 4 cores, 2026-12-07, release, best of 5):

| Pair | New size | Patch | Rust gen (ms) | + certify (ms) | C++ gen (ms) | Rust apply (ms) | C++ apply (ms) | Rust = C++ |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| setup1->2 (PE) | 943 KB | 38459 B | 300.2 | 316.0 | 366.2 | 15.89 | 20.78 | yes |
| chrome64_1->2 (PE) | 812 KB | 108233 B | 309.7 | 323.2 | 397.6 | 14.45 | 18.23 | yes |
| x86_64 coreutils->full (ELF) | 1637 KB | 234545 B | 592.0 | 624.0 | 761.8 | 38.33 | 55.63 | yes |
| aarch64 coreutils->full (ELF) | 1648 KB | 274208 B | 635.9 | 678.7 | 802.8 | 41.71 | 66.30 | yes |
| armv7l sed->grep (ELF) | 266 KB | 141270 B | 252.4 | 259.2 | 363.5 | 6.33 | 10.60 | yes |
| composite PE+ELF64+ELFa64 | 4330 KB | 547279 B | 2041.2 | 2123.9 | 2466.7 | 93.71 | 141.84 | yes |
| Binary Eye 181->182 (DEX) | 2907 KB | 882031 B | 7082.9 | 7409.2 | 10701.6 | 281.49 | 976.17 | yes |
| Diary 1103->1104 (DEX) | 265 KB | 49597 B | 309.1 | 321.8 | 392.8 | 12.67 | 32.28 | yes |
| synthetic text (ZTF) | 178 KB | 116906 B | 94.4 | 95.5 | 187.0 | 1.29 | 2.53 | yes |

Peak RSS before (MB): gen Rust / C++ = 21/19 (setup), 18/16 (chrome64), 32/29 (x86_64), 32/29 (aarch64), 8/8 (armv7l),
61/61 (composite), 69/64 (Binary Eye), 10/10 (Diary), 7/7 (ZTF); apply Rust / C++ = 9/7, 9/7, 14/10, 14/10, 6/5, 24/18,
23/15, 6/6, 5/5. Certification adds ~5% to gen time (one verified apply plus a compare) and no peak memory.

Timing noise between identical runs is about 1%.

## 13b. Profile generation (done)

Tooling: `perf_event_paranoid = 2` blocks kernel events and call graphs (`-g` and `--call-graph dwarf` fail with
"Failure to open any events"), so only a flat user-space profile works:
`perf record -e cycles:u -F 1999 <bench child ...>` (perf from `nix shell nixpkgs#perf`, run outside `nix develop`
with the `ZUCCHINI_*` env vars exported), release build with `CARGO_PROFILE_RELEASE_DEBUG=true` and a separate
`CARGO_TARGET_DIR`. Inlined callees are attributed to their caller.

Hotspots before any change (self time, share of one raw generation):

| Function | chrome64 | x86_64 coreutils | Binary Eye |
| --- | --- | --- | --- |
| `EncodedView::projection` (per byte, via `Text::at` in suffix sort and lower bound) | 47% | 43% | 63% |
| `make_suffix_array` + `induced_sort` + `suffix_sort_impl` (SA-IS) | 26% | 33% | 11% |
| `EquivalenceMap::build` (candidate loop) | 10% | 7% | 7% |
| `get_token_similarity` | 6% | 5% | 10% |
| `suffix_lower_bound` | 5% | 2% | 4% |

After the changes below (self time):

| Function | chrome64 | x86_64 coreutils | Binary Eye |
| --- | --- | --- | --- |
| SA-IS (`induced_sort` + `suffix_sort_impl`) on `[u32]` | 40% | 55% | 30% |
| `suffix_lower_bound` | 21% | 6% | 17% |
| `EquivalenceMap::build` | 15% | 11% | 15% |
| `get_token_similarity` | 11% | 7% | 23% |
| `EncodedView::materialize` | 2% | 3% | 4% |

Everything else (disassembly, reference sorting, label pools, patch writing, histograms) is under ~3% each, so the
planned items "reference sorting", "label/target pool work" and "patch writing" are not worth touching.

Changes (each measured with the harness; patch bytes unchanged, all byte-identity tests pass):

1. **Materialize the projection of an `EncodedView` once** (`OnceLock<Vec<u32>>`, reset by `set_labels`; `Text::at` reads
   it). The old code recomputed `projection` (type lookup, a per-type binary search in the reference set, a target
   key lookup) for every character access of the suffix sort and of every lower-bound probe. Kept; gain 22-33% of gen time on
   PE/ELF (setup 300 -> 210 ms, chrome64 310 -> 233, x86_64 592 -> 463, armv7l 252 -> 153, composite 2041 -> 1650).
   Costs ~4 bytes per image byte per view in peak RSS.
2. **Fill the cache per reference instead of per byte** (`EncodedView::materialize`: bytes default to the raw value or the
   padding projection, then each reference start of its own type gets its label projection). Kept; further 6-10% (setup 210
   -> 187, chrome64 233 -> 213, x86_64 463 -> 423, composite 1650 -> 1521).
3. **Run the suffix array build and `suffix_lower_bound` on the materialized `&[u32]`** (`EncodedView::projections`)
   instead of through the view's `Text::at` (drops the `OnceLock` check per access, and the `SuffixOf` wrapper, which is
   removed). Kept; further 5-8% (setup 187 -> 174, chrome64 213 -> 199, x86_64 423 -> 393, composite 1521 -> 1412).

Rejected / not done: SA-IS micro-tuning and the `get_token_similarity` binary searches (target-key lookups) are
cache-miss bound and would need a larger restructuring than "cheap"; an `is_token` bitmap would gain ~2% on DEX only.
Next candidates if more is wanted: SA-IS on `u8`-wide keys for raw gaps, caching target keys per reference.

After (4 cores, same machine, best of 5; Rust apply unchanged since no apply code was touched):

| Pair | Patch | Rust gen (ms) | + certify (ms) | C++ gen (ms) | Rust gen vs before | Rust = C++ |
| --- | --- | --- | --- | --- | --- | --- |
| setup1->2 (PE) | 38459 B | 172.8 | 187.4 | 367.2 | -42% | yes |
| chrome64_1->2 (PE) | 108233 B | 200.0 | 212.8 | 399.1 | -35% | yes |
| x86_64 coreutils->full (ELF) | 234545 B | 392.5 | 427.9 | 761.8 | -34% | yes |
| aarch64 coreutils->full (ELF) | 274208 B | 386.9 | 426.7 | 807.8 | -39% | yes |
| armv7l sed->grep (ELF) | 141270 B | 143.0 | 150.5 | 362.7 | -43% | yes |
| composite PE+ELF64+ELFa64 | 547279 B | 1415.3 | 1503.1 | 2470.1 | -31% | yes |
| Binary Eye 181->182 (DEX) | 882031 B | 3250.5 | 3539.0 | 10301.7 | -54% | yes |
| Diary 1103->1104 (DEX) | 49597 B | 133.0 | 146.1 | 382.1 | -57% | yes |
| synthetic text (ZTF) | 116906 B | 78.0 | 79.4 | 186.3 | -17% | yes |

Peak RSS after (MB, Rust gen): 25 (setup), 21 (chrome64), 39 (x86_64), 39 (aarch64), 9 (armv7l), 83 (composite),
80 (Binary Eye), 12 (Diary), 9 (ZTF); i.e. +4 to +22 MB versus before (C++ gen: 19, 16, 29, 29, 8, 61, 64, 10, 7).
Rust apply times and RSS are unchanged. Rust gen is now 1.8-2.0x faster than C++ on PE/ELF and 3.2x on Binary Eye.

Note: a clean Verus verify of `zucchini-verified` takes ~13 s now (not ~17 s as older plans say); no verified code was
touched in 13a/13b.
## 13c. Parallel element generation (done)

Design (`generate_buffer_common` in `gen/mod.rs`, helper `run_jobs`):

- `GenerateOptions::threads: Option<NonZeroUsize>` (Rust-specific; CLI `-gen -threads=N`). `None` = `available_parallelism`,
  `Some(1)` = no thread is spawned (the old sequential code path, run inline). Plumbed through
  `generate_buffer_with_formats` / `generate_buffer_common`.
- `run_jobs(n, threads, weight, f)` runs `f(0..n)` on `min(threads, n)` `std::thread::scope` workers that pull job indices from
  a shared `AtomicUsize` (largest job first, for load balance) and return `(index, result)` pairs; the caller places them
  into slots, so results come back in index order. Worker panics are re-raised on the caller (`resume_unwind`) after the scope
  has joined, so `generate_total`'s `catch_unwind` still sees them and falls back to the proven literal patch (tests:
  `run_jobs_worker_panic_reaches_caller`).
- Two phases, as before: (1) one job per matched element (`generate_executable_element`; failure means "raw gap");
  (2) the gaps are computed from the successful elements, then one job per raw gap, all reading the single shared
  `old_sa_raw` (immutable, the only state shared between jobs; each job builds its own `ImageIndex`/views/equivalence map).
  The raw suffix array build between the phases stays sequential.
- Order and errors: match validation ("outside of the images", "Offset too large") is done up front in match order, jobs run
  for the matches before the first invalid one, and assembly walks the results in order, so "Duplicate match", "Gap collides
  with an element", a failing gap and "Overlapping matches" are reported exactly as the sequential code reports them (the
  first failing step in sequential order). The patch bytes are independent of `threads`.
- No `unsafe`, no new dependency; nothing in `zucchini-verified` touched.

Tests: `crates/zucchini/tests/threads.rs` (threads = 1 / 2 / 4 / default give identical bytes on a 2-PE-with-gaps input and on
the PE+ELF64+ELFa64 composite, plus single-element and raw inputs; certified output equals it), the `run_jobs` unit tests in
`gen/tests.rs`, and `cache_tests` in `gen/encoded_view.rs` (below). C++ byte-identity tests pass (default `threads = None`).

Projection cache test (13b follow-up): `view.projections()[i] == view.projection(i) as u32` and `== Text::at(i)` for every byte
of setup1/setup2 (PE) and x86_64 coreutils/coreutils-full (ELF), with views labelled as `create_equivalence_map` does (real
`TargetsAffinity` labels from a real equivalence map): first with trivial labels (this fills the cache), then after the
real `set_labels` (the cache must change, i.e. is invalidated), then after re-setting zero labels (back to the first result).
No mismatch. (The unlabelled state is not testable: `projection` itself asserts one label per target, and gen always sets labels.)

Results (4 cores, best of 5, `BENCH_THREADS=1` vs default; the harness now reads `BENCH_THREADS`):

| Pair | Rust gen 1 thread (ms) | Rust gen 4 threads (ms) | Change | Peak RSS 1 -> 4 threads (MB) |
| --- | --- | --- | --- | --- |
| setup1->2 (PE) | 171.0 | 172.2 | +1% (noise) | 25 -> 25 |
| chrome64_1->2 (PE) | 197.7 | 201.4 | +2% (noise) | 21 -> 21 |
| x86_64 coreutils->full | 384.5 | 389.3 | +1% (noise) | 39 -> 39 |
| aarch64 coreutils->full | 382.8 | 381.4 | 0% | 39 -> 39 |
| armv7l sed->grep | 144.6 | 145.1 | 0% | 10 -> 10 |
| composite PE+ELF64+ELFa64 | 1388.6 | 957.6 | -31% | 83 -> 157 |
| Binary Eye (DEX) | 3241.8 | 3246.2 | 0% | 80 -> 80 |
| Diary (DEX) | 131.1 | 131.2 | 0% | 12 -> 12 |
| synthetic text (ZTF) | 82.7 | 83.2 | +1% | 9 -> 9 |

Certified gen on the composite: 1481.9 -> 1050.9 ms (-29%). Patches are byte-identical to C++ on every pair (raw and certified).

Single-element pairs gain nothing, as expected: the one element (or the one gap, in these DEX/ZTF pairs, which have a single
element and tiny or no gaps) is one job. The composite has 3 elements plus 2 pad gaps; its time is now bounded by the largest
ELF element (~390 ms) plus the sequential parts (disassembly/matching, raw SA, certification), so 4 workers give 1.45x, not 3x.
Parallelism inside one element's algorithm is out of scope for this phase.

Memory: composite peak RSS 83 -> 157 MB (1.9x; C++ 61 MB), because up to 3 elements are live at once, each with its
materialized `u32` projections and suffix arrays. That is under the 2x threshold, so concurrency is not limited by job size;
workers are bounded by `threads` / cores, so peak memory is at most (workers x the largest element's footprint). Callers who
need the old footprint can set `threads = Some(1)` (`-threads=1`).

Decision: keep. Default is parallel (`None`); `Some(1)` reproduces the sequential path exactly.

## 13d. Apply (only if 13b shows a cheap win)

Apply is already 12-34 ms. Only consider verified bulk-copy rewrites of hot loops if profiling shows a clear
win; proofs must stay intact.

## Exit

Before/after table for every pair, peak memory, and the list of changes with their individual gains.
