# Phase 3: Win32 PE (x86 / x64)

Goal: patches for Windows executables that use the PE disassembler, bit-compatible with
stock C++ Zucchini in both directions.

The oracle (`zucchini-sys` 0.1.1) is built with `ENABLE_WIN=1`, `ENABLE_ELF=1`,
`ENABLE_DEX=0`, `ENABLE_ZTF=0`. Phase 3 ports only WIN; default-gen differential tests
therefore use inputs that contain no embedded ELF images (the PE testdata).

## Stages

### 3a. Disassembler (apply side) -- DONE
Port into `crates/zucchini/src/disasm/`:

| Rust module | C++ source |
| --- | --- |
| `address_translator.rs` | `address_translator.{h,cc}` |
| `type_win_pe.rs` | `type_win_pe.h` |
| `reloc_win32.rs` | `reloc_win32.{h,cc}` |
| `abs32_utils.rs` | `abs32_utils.{h,cc}` |
| `rel32_finder.rs` | `rel32_finder.{h,cc}` (x86 / x64 parts only, no ARM) |
| `rel32_utils.rs` | `rel32_utils.{h,cc}` (x86 parts) |
| `win32.rs` | `disassembler_win32.{h,cc}` (both `Win32X86Traits` and `Win32X64Traits`) |

The `Disassembler` enum gets `Win32X86` / `Win32X64` variants, plus a
`quick_detect`-style entry for element detection.

Acceptance: `cpp_default_gen_rust_apply_exe` (crates/zucchini-oracle) passes, i.e.
Rust applies C++ default (non-raw) patches for the `setup*.exe` and `chrome64_*.exe` pairs.

### 3b. Generation infrastructure (DONE)
Port into `crates/zucchini/src/gen/`: `binary_data_histogram`, `reference_set`, full
`image_index` (reference sets and target pools), `targets_affinity`,
`ensemble_matcher` + `heuristic_ensemble_matcher` (with the element detector passed in).

### 3c. Executable generation -- DONE
`element_detection` (`src/element_detection.rs`, incl. `ElementFinder`, moved from the
heuristic matcher module), the executable path of `zucchini_gen.cc` (`create_equivalence_map`,
`generate_raw_delta` with reference skipping, `generate_references_delta`,
`find_extra_targets`, `generate_extra_targets`, `generate_executable_element`,
`generate_buffer_common`), and `generate_buffer` using `HeuristicEnsembleMatcher`.
Public API: `zucchini::generate_patch` (default gen + apply-and-compare safety net with
fallback to the certified raw patch), `generate_patch_unchecked` (`#[doc(hidden)]`).
`zucchini -gen` without `-raw` uses `generate_patch`.

Acceptance: Rust default gen output is byte-identical to C++ default gen on the PE
testdata pairs (both directions), 24 mutated PE pairs, 16 composite inputs (random + exe +
random, concatenated exes, exe vs random, truncated exe, ...) and 40 random non-PE pairs; C++
and Rust apply every Rust patch to exactly `new`; `generate_patch == generate_patch_unchecked`
everywhere (the safety net never fires).

Notes:
- Stage 3b had left `get_token_similarity`'s reference branch as a TODO (always fatal
  mismatch); it is now the C++ affinity-based one (`0.5 * width` / `width` / `-2.0`). Without
  it the patches were valid but 5x bigger and 100x slower to generate.
- No reference mixers (Win32 has none); `GenerateBufferImposed` not ported.
- Any `Err` from `generate_executable_element` means "fall back to raw gap patching", as the
  C++ `false` return. Internal-consistency failures that C++ would index out of bounds on
  (missing pools/targets, reference straddling an equivalence) are `Err`, not panics.
- Ties: `EquivalenceMap::sort_by_destination` uses a stable sort where C++ uses unstable
  `std::sort` with no tie-break; no case in the test corpus differed from C++.
- Perf (dev profile, `opt-level = 3` for the crate, debug assertions on; test timings with
  parallel tests contending for CPU): chrome64 pair ~380-400 ms Rust vs ~440 ms C++ default gen;
  setup pair ~390 ms vs ~410 ms; concatenated setup+chrome ~860 ms vs ~940 ms.
- Ported `zucchini_gen_unittest.cc` (`FindExtraTargets`, `GenerateReferencesDelta`) in
  `gen/tests.rs`.

## Trust

Apply of disassembler patches stays unverified in this phase: `zucchini::apply` dispatches
to the verified applier only for all-`NoOp` patches. Generation output is still certified
by T4 when it reaches the verified applier; for PE patches, certification would need the
verified applier to cover reference correction (future work), so non-raw gen output is
checked by running the (unverified) Rust apply and falling back to the raw certified
patch on mismatch.

## Stage 3b notes (done)

- `ImageIndex::initialize(&mut Disassembler)` reads every group with
  `read_references(tag, 0, size)` and funnels into
  `initialize_with_references(Vec<(ReferenceTypeTraits, Vec<Reference>)>)`, which tests use in
  place of C++ `TestDisassembler`.
- `ReferenceSet` does not hold its `TargetPool`; use `ImageIndex::pool(set.pool_tag())`.
  `pool()`/`refs()` return `Option` (C++ `at()` would throw).
- Out-of-bounds references / duplicate type tags make `initialize` return false instead of
  DCHECK-ing. `ReferenceSet::at` and `EncodedView::projection` degrade gracefully on bad input.
- `EncodedView` projection: label * type_count + type + 257; padding 256 for trailing bytes.
  Missing labels count as label 0 (C++ UB). The C++ random-access iterator is not ported
  (`Text` impl covers it).
- `TargetsAffinity` takes `&[Offset]` (C++ `std::deque`). `EnsembleMatcher` is a trait with
  a free `trim()`; `HeuristicEnsembleMatcher<F>` takes the detector closure. `ElementFinder`
  lives in `heuristic_ensemble_matcher.rs` (move it with `element_detection` in 3c if
  desired); it skips empty / out-of-image detector results.
- Preserved quirks: `FindEmbeddedElements` loops while `len <= 256` and fails when
  `len >= 256`; `OutlierDetector` uses `max(1, n-1)` and `std::max` tie semantics; histogram
  distance sums int32 abs-diffs in f64 in bin order; outlier test only counts dist > 0 samples.
- Dropped: the verbose `std::ostream` match-info output (logging only). C++ `CHECK`s on
  too-small embedded elements become `run_match` returning false.

## 3a status and notes for reviewers

Done: all modules in the 3a table, `Disassembler::{Win32X86, Win32X64}`, `Disassembler::make`
for both types, and for the later element-detection port `disasm::quick_detect_win32(image) -> bool`
(`QuickDetect`) and `disasm::detect_win32(image, min_program_size) -> Option<(ExecutableType, size)>`
(the Win32 half of `MakeDisassemblerWithoutFallback`: x86 then x64, each QuickDetect + parse + size check).
`cpp_default_gen_rust_apply_exe` passes (no longer ignored); `cpp_default_gen_rust_apply_exe_mutants`
(24 mutated-PE patches, also compared with C++ apply) and `hostile_pe_patches_agree` (360 corrupted PE patches,
Rust vs C++ success/failure and bytes) pass.

API changes in `disasm/mod.rs`: `try_read_references(type_tag, lo, hi) -> Result<Vec<Reference>, Error>`
(C++ `CHECK` aborts become `Err(Fatal)`; `read_references` is the lossy wrapper), and writers are now
stateful objects: `make_writer(type_tag) -> ReferenceWriter`, `put_next(&mut image, ref) -> Result`.
`write_reference` remains as a fresh-writer convenience. `apply.rs` creates one writer per group like C++.

C++ quirks preserved (check these in review):
- `Parse` shrinks the image to the end of the last section; `size()` is that length, so apply fails
  (Fatal "size mismatch") for PE files with trailing data (e.g. signatures), as C++.
- The optional header must be fully present (0xE0/0xF0 bytes) whatever `size_of_optional_header` says,
  and the section table is read immediately after that fixed-size struct, not at `size_of_optional_header`.
- `AddressTranslator`: stable sorts replace unstable `std::sort` (only differs for inputs whose result is
  already implementation-defined in C++). The `*Cache` classes are dropped (pure memoization).
- `Abs32WriterWin32`: `AbsoluteAddress::FromRva` failure leaves the previous `value_` which is then still
  written; the address object persists across `PutNext` calls within one writer, so the writer is stateful.
  Out-of-range abs32 writes are silently ignored; reloc/rel32 out-of-range writes are C++ aborts -> `Err`.
- `RelocWriterWin32` skips (logs) entries whose RVA does not fit the block's 12-bit range.
- `Rel32ReaderX86`/reloc reader filter by reference *start* in `[lo, hi)` (rel32 body may stick out of `hi`);
  abs32 extractor `CHECK`s that `lo`/`hi` do not straddle a body -> `Err`.
- abs32 locations: reloc targets sorted (duplicates kept), then untranslatable removal, then overlap removal.
- rel32: per code section only `min(virtual_size, size_of_raw_data)` bytes, gaps between abs32 bodies, x64
  rip-relative opcodes (FF 15/25, 89/8B/8D with ModRM&C7==05) may point outside the section.
- Reloc writer parses reloc blocks from the disassembler's parse-time snapshot of the image; this equals the
  live image because apply creates the first (reloc) writer before any write, as C++ does lazily.
- ARM finders/utilities are not ported; ELF/Dex/ZTF remain unsupported (`make` returns `None`).
