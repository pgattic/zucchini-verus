# Phase 12: remove the unverified duplicates

Since Phases 6-10d every disassembler used by apply and gen is the Verus one in `crates/zucchini-verified`;
`zucchini::apply` runs the verified applier. The unverified ports are kept only as differential references.
The C++ oracle tests (`zucchini-oracle`, `zucchini-oracle-all`) are a stronger reference, so the duplicates can go.

Constraints: no change to patch bytes (all C++ byte-identity tests keep passing); Verus count unchanged
(932 items) or explained; no reduction in C++ differential coverage; ported Chromium unit tests are kept,
retargeted at the verified code, never deleted.

## 12a. Unverified disassemblers

- Remove `disasm/win32.rs`, `elf.rs`, `elf_arm.rs`, `dex.rs`, `ztf.rs` (`Unverified*` types) and every helper module
  that only they use (find with the compiler after removal: `abs32_utils`, `rel32_utils*`, `rel32_finder*`,
  `reloc_*`, `arm_utils`, `address_translator`, `type_*` are candidates; keep what gen or the adapters still use).
- Tests that compare verified vs unverified (`tests/*_verified_vs_unverified.rs`,
  `zucchini-verified/tests/pe_vs_unverified.rs`, the unverified arms of the hostile tests in the oracle crates):
  delete the comparison, keep their inputs as verified-vs-C++ cases where the C++ oracle covers the same ground.
- Ported Chromium unit tests (`disasm/ztf/tests.rs`, `dex/tests.rs`, `arm_utils/tests.rs`, in-file `#[cfg(test)]`
  modules): retarget at the verified implementation through its adapter or the verified crate's API.
- `docs/PORTING.md` module table: mark removed modules.

## 12b. Unverified apply and patch reader

- Remove `apply_unverified`, `apply::apply_buffer_unverified` and, if nothing else needs it,
  `patch::reader::EnsemblePatchReader`. `integration.rs` (`-keep`, `-verify`) reads headers through the verified
  parser instead. The patch writer stays (gen needs it).
- Oracle hostile tests compare the verified `zucchini::apply` with C++ directly.

## 12c. Shared verified helpers (optional)

Survey repeated patterns in `crates/zucchini-verified/src` (bounds-checked little-endian readers, reference
readers/writers across PE/ELF/DEX/ZTF). Do the refactor only if it saves at least ~500 lines without raising
verification time (today ~13 s); report the survey either way.

## Exit

Line counts before/after per crate; list of deleted tests and where their coverage now lives; Verus,
clippy, full test suite and CI green.

## Status

12a and 12b are done. 12c (shared verified helpers) was surveyed and deliberately not refactored (see 12c below); `crates/zucchini-verified/src` is untouched.

### Removed
- `crates/zucchini/src/disasm/`: `win32.rs`, `elf.rs`, `elf_arm.rs`, `dex.rs` (+ `dex/tests.rs`), `ztf.rs` (+ `ztf/tests.rs`),
  and the helpers only they used: `abs32_utils`, `address_translator`, `arm_utils` (+ `arm_utils/tests.rs`),
  `rel32_finder`, `rel32_finder_arm`, `rel32_utils`, `rel32_utils_arm`, `reloc_elf`, `reloc_win32`, `type_dex`,
  `type_elf`, `type_win_pe`, `type_ztf`. Kept and moved into `disasm/mod.rs`: `ReferenceWriter` (now five variants),
  `ReferenceMixer`, `MixedReference`. The adapters gained `VerifiedWin32Writer`.
- `zucchini::apply_unverified`, `zucchini::apply_buffer`, `apply::{apply_buffer_unverified, apply_buffer_unchecked,
  apply_element, ...}` (the unverified apply path), `patch::reader::EnsemblePatchReader`, `std_partition_point`.
- Kept: `PatchElementReader` and the stream sources (used by `offset_mapper`, `target_pool` and the ported
  `patch_read_write_unittest.cc` tests), the patch writer.
- New test-only helper `zucchini::apply::apply_without_new_check` (`#[doc(hidden)]`): the verified `apply_element` loop
  without the final size/CRC check. Hostile-patch tests use it to recompute `new_crc` so mutations reach the success
  path (replaces `apply_buffer_unchecked`).
- `integration.rs` (`-apply`, `-verify`) parses with `zucchini_verified::patch::parse_patch`; CLI tests unchanged and green.

### Tests retargeted (kept, now run on the verified code)
- `arm_utils/tests.rs` (all 15 incl. property tests) -> `zucchini-verified/tests/arm_utils_unit.rs` (14 tests; `split_bits`
  helper test and the others kept; the old generic `ArmAddrTraits` is the `ArmAddrType` dispatch).
- `rel32_finder_arm.rs` / `rel32_utils_arm.rs` unit tests (17) -> `zucchini-verified/tests/arm_rel32_unit.rs` (13 tests,
  the same expectations; the finder tests were already merged per mode, plus `prop_writer_reader_roundtrip`).
- `rel32_finder.rs` (x86) and `rel32_utils.rs` tests -> `zucchini-verified/tests/pe_finder_unit.rs` (8 tests).
- `reloc_elf.rs` tests (4) -> `zucchini-verified/tests/elf_reloc_unit.rs`.
- `abs32_utils`, `address_translator`, `reloc_win32` tests were already ported in `pe_unit.rs`.
- `elf.rs` (4), `elf_arm.rs` (6), `win32.rs` (3) tests -> `zucchini/tests/disasm_unit.rs` (13 tests) through the adapters.
- `dex/tests.rs` (10) -> `zucchini/tests/dex_unit.rs` (10); `ztf/tests.rs` (10) -> `zucchini/tests/ztf_unit.rs` (10).
- `patch/mod.rs` ensemble tests, `gen/tests.rs` `reconstruct`, `apply.rs` tests: use `parse_patch` / `zucchini::apply`.
- Oracle crates: every hostile test keeps its case counts and still compares status/bytes with C++; the Rust side is now
  the verified `zucchini::apply` (`differential.rs` x3 tests, `elf.rs` x2, `oracle-all` `dex.rs` x2, `ztf.rs` x2);
  the verified-vs-unverified `assert_verified_agrees` arms were dropped. `dex_apply_perf_binaryeye` now prints only the
  verified time.

### Tests converted to self-checks (verified-only, hostile inputs kept)
- `pe_vs_unverified.rs` -> `zucchini-verified/tests/pe_hostile.rs`: real PEs round trip (read then write back is the
  identity), mutated and truncated PEs (same mutators/seeds), random translator units; properties: totality, sizes and
  reference bodies in bounds, writers touch only their reference.
- `{win32,elf,elf_arm,dex,ztf}_verified_vs_unverified.rs` -> `zucchini/tests/hostile_images.rs` (mutated/truncated PE,
  ELF x86/x64/ARM fixtures, ZTF documents, DEX; same properties). The DEX part (synthetic image, all
  `$ZUCCHINI_DEX_TESTDATA` fixtures, truncations, zone-targeted and try/catch/LEB128 mutants; same seeds and case counts)
  adds verified-only checks of detection vs parsing and of writers on random reference streams (frame check). The old
  instruction-table equality has no unverified side; `dex_unit.rs` pins fixed opcode-table expectations instead.
- `parser_vs_unverified.rs` -> `parser_hostile.rs` (same generators; accepted patches must satisfy the format invariants).
- `zucchini/tests/verified_exec.rs` -> same file, mutated patches and hostile old images, now checking totality, the T2
  size/CRC property and determinism; the C++ comparison of the same kind of inputs is in the oracle crates.

### Tests deleted
- Verified-vs-unverified randomized comparisons with no hand-built case that the C++ oracle does not cover:
  `arm_utils_vs_unverified.rs`, `arm_rel32_vs_unverified.rs` (random finder/reader/writer/mixer and ELF fixture runs),
  `apply_vs_unverified.rs` (mutated-patch comparison; mutated-patch totality is in `apply.rs` tests, `verified_exec.rs`
  and the oracle hostile tests; `roundtrip_generated_patches` is covered by `crates/zucchini/tests/roundtrip.rs`), the random
  reloc/abs32 comparisons of `pe_vs_unverified.rs`. Their unit-expectation parts were preserved as `*_unit.rs`.
- `disasm/mod.rs::std_search_tests` (`std_partition_point` matches libstdc++ on unsorted input): the helper existed only for
  the deleted modules; the verified `lower_bound`/`upper_bound` have the same test with the same hash in
  `zucchini-verified/tests/pe_search.rs`.
- `rel32_finder_scan` (generic `Rel32Finder` loop with an injected mock scanner): the verified finder inlines the Intel
  scanner, no counterpart; the loop contract is covered by `x86_find_next`, `x86_accept` and its Verus proofs.
- `patch/mod.rs` and `apply.rs`: no test deleted; `apply.rs::verified_path_matches_unverified_port` became `apply_status_codes`.
- Kept as is: `dispatch_vs_glue.rs` (compares the verified dispatcher with the adapter glue, which is not removed code),
  `vs_unverified.rs`, `phase5a.rs` (compare verified buffer source / varint / crc / offset mapper / target pool with
  the kept ports).

### Numbers
- Verus: `932 verified, 0 errors`; escape grep prints only `src/disasm_link.rs`.
- clippy `--workspace --all-targets -- -D warnings`: clean.
- Full suite: 42 groups, 428 passed, 0 failed, 1 ignored (before: 42 groups, 516 passed). The drop is the deleted
  duplicate/differential tests above (the 88 removed tests are the unverified helpers' unit tests whose expectations now run
  once on the verified code, plus the Rust-vs-Rust comparisons).
- Lines (src / tests+examples), before -> after:

| crate | src before | src after | tests before | tests after |
| --- | --- | --- | --- | --- |
| zucchini | 20090 | 9333 | 3827 | 2992 |
| zucchini-cli | 267 | 267 | 475 | 475 |
| zucchini-oracle | 168 | 168 | 2091 | 2078 |
| zucchini-oracle-all | 168 | 168 | 1433 | 1405 |
| zucchini-sys-all | 109 | 109 | 0 | 0 |
| zucchini-verified | 18702 | 18702 | 4346 | 3771 |

### 12c

Decision: **not refactored.** `crates/zucchini-verified/src` is unchanged. The realistic saving from low-risk
candidates is about 100-150 lines (0.5-0.8% of the 18,702 lines), far below the ~500 threshold.

Baseline (clean build, `cargo clean -p zucchini-verified` first): `932 verified, 0 errors`, 13.3 s wall for
`cargo verus verify -p zucchini-verified` (the "~17 s" in the plan is stale). Source: 18,702 lines in 45 files; the
largest are `patch_spec.rs` 985, `patch.rs` 935, `offset_mapper.rs` 934, `arm/utils.rs` 902, `apply_guards.rs` 867.

Survey:

| Pattern | Locations | Est. saving | Risk | Done |
|---|---|---|---|---|
| LE readers `read_u16/32/64` | already one copy in `pe/type_win_pe.rs`, reused by ELF, DEX, PE; `buffer_source.rs` `get_u16_le/get_u32_le` is a cursor, different contract | 0 (already shared) | - | n/a |
| LE byte stores with "only `[loc, loc+w)` changes" ensures | `arm/utils.rs` `store_u16/u32`, `dex/writer.rs` `write_u16/u32`, `pe/rel32_utils.rs` `put_next`, `pe/reloc_win32.rs` `put_next`, `pe/abs32_utils.rs` `write` | ~40-60 (shared helper replaces ~8 lines per site but adds ~30) | Medium: ensures differ (`bool` vs `Result`, `u32` vs `usize` location, `!r ==> unchanged`), each call site's frame proof relies on the exact quantifier trigger | no |
| libstdc++ `upper_bound`/`lower_bound` loops | `pe/mod.rs` (u32 slice, 2 fns), `elf/reloc_elf.rs` `upper_bound_dims`, `elf/disassembler_elf.rs` ~141, `target_pool.rs` `lower_bound`, `offset_mapper.rs` `upper_bound` | ~40; each loop has a different element type and different sorted-ness spec (the latter two carry full `lower_bound_spec`/`upper_bound_spec` proofs) | Medium-high: a generic version needs a closure/`spec_fn` predicate, which Verus handles poorly and slows | no |
| Reference reader/writer scaffolding | `pe/{abs32,rel32,reloc_win32}_utils`, `arm/rel32_utils`, `elf/reloc_elf`, `dex/readers`, `ztf/disassembler_ztf` | ~0: each `next()`/`put_next()` has format-specific spec, invariants and `View`; the common part is a few lines of struct plumbing | High (Verus has no traits-with-specs reuse that would not need per-impl proofs) | no |
| Translator (`offset_to_rva`, `rva_to_offset`) | single implementation in `pe/address_translator.rs`, used by PE/ELF/ARM | 0 | - | n/a |
| Bounds/range lemmas | no duplicate lemma names; the only repeated `lemma_` stem is `lemma_total_order` (once per type, different orders) | ~0 | - | n/a |
| Duplicated spec fns | `le_u16/le_u32` in `buffer_source.rs` only; format modules reuse `refs_spec.rs` | ~0 | - | n/a |

Total of everything above, including the medium-risk items, is under about 150 lines. No trivially safe dedup was
found that is worth a proof-churn risk, so nothing was changed.

After: identical (no code change): 18,702 lines, `932 verified, 0 errors`, ~13.3 s. Trusted base unchanged
(`grep -rlE "assume|admit|external_body|no_decreases"` prints only `disasm_link.rs`).
