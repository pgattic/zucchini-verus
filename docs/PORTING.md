# Porting notes: Chromium Zucchini -> Rust

The C++ reference is the Chromium tree bundled in `zucchini-sys` 0.1.1, fetched and checksum-pinned by `flake.nix`,
exposed as `$ZUCCHINI_REFERENCE_DIR` and symlinked at `reference/chromium-zucchini/` by the dev shell; it is not stored in this
repository (BSD-3, Chromium authors). Chromium revision: 32586b65 (the pin of zucchini-sys 0.1.1; short hash, taken from the
zucchini-rs docs/chromium.md on main).
Read the matching C++ file before porting any module. This file records the
decisions and the non-obvious C++ semantics that a faithful port must keep.

## Ground rules

- Build and test only through the flake dev shell, from the repo root:
  `nix develop -c cargo build`, `nix develop -c cargo test`,
  `nix develop -c cargo clippy --all-targets`. Never use `nix build`.
- New files must be `git add`ed (the flake only sees tracked files). Do not commit.
- The only dependency of `crates/zucchini` is `zucchini-verified` (and transitively
  `vstd`), used for the verified apply and certified gen (Phase 5). No other external crates.
  Dev-dependencies are allowed only if clearly needed; prefer a tiny in-tree PRNG
  for randomized tests.
- No `unsafe`. No panics on untrusted input (patch bytes, old/new images):
  return `Err`. Use checked or explicitly `wrapping_*` arithmetic that matches C++
  unsigned wraparound. `debug_assert!` is fine for internal invariants that the
  C++ only `DCHECK`s.
- No `HashMap`/`HashSet` (iteration order). Use `BTreeMap`, sorted `Vec`.
- Prefer `while` loops and index arithmetic over long iterator chains in apply
  and patch-format code (Verus supports iterators only partially).
- Port the C++ unit tests that cover a module, as Rust `#[cfg(test)]` tests.
  Byte fixtures from `patch_read_write_unittest.cc` must be copied verbatim.

## Crate layout (`crates/zucchini`)

| Rust module | C++ source |
| --- | --- |
| `types.rs` | `image_utils.h` (offset_t, Reference, Equivalence, ExecutableType, Element, ElementMatch, TypeTag, PoolTag), `algorithm.h` (RangeIsBounded, RangeCovers), `buffer_view.h` (BufferRegion::FitsIn) |
| `status.rs` | `zucchini.h` status codes + an `Error { status, reason: &'static str }` type |
| `crc32.rs` | `crc32.cc` |
| `varint.rs` | `patch_utils.h` (Encode/DecodeVarUInt/VarInt) |
| `buffer_source.rs` | `buffer_source.cc` (only what the patch reader needs: get LE u8/u16/u32/i8, get_region, skip, is_empty, remaining) |
| `patch/header.rs` | `patch_utils.h` (PatchHeader 24 bytes, PatchElementHeader 22 bytes), version constants from `version_info.h` |
| `patch/reader.rs` | `patch_reader.{h,cc}` (element streams and `PatchElementReader`; the ensemble reader is the verified `zucchini_verified::patch::parse_patch`) |
| `patch/writer.rs` | `patch_writer.{h,cc}` |
| `offset_mapper.rs` | `OffsetMapper` in `equivalence_map.{h,cc}` |
| `target_pool.rs` | `target_pool.{h,cc}` |
| `disasm/mod.rs`, `disasm/noop.rs` | `disassembler.h`, `disassembler_no_op.*` (plus `ReferenceWriter`, `ReferenceMixer`, `MixedReference`) |
| `disasm/win32_verified.rs` | adapter over `zucchini_verified::pe::win32` (the Verus-verified Win32 disassembler used by `Disassembler::Win32X86/X64`) |
| `disasm/elf_verified.rs` | adapter over `zucchini_verified::elf` and `::arm` (the Verus-verified ELF disassemblers used by `Disassembler::ElfX86/ElfX64/ElfAArch32/ElfAArch64`, the verified mixer, plus `detect_elf`) |
| `disasm/dex_verified.rs`, `disasm/ztf_verified.rs` | adapters over `zucchini_verified::dex` and `::ztf` (used by `Disassembler::Dex/Ztf`, `detect_dex/ztf`) |
| removed in Phase 12 | `disasm/{address_translator,type_win_pe,reloc_win32,abs32_utils,rel32_finder,rel32_finder_arm,arm_utils,rel32_utils_arm,rel32_utils,win32,type_elf,reloc_elf,elf,elf_arm,type_dex,dex,type_ztf,ztf}.rs`: the unverified ports (`UnverifiedWin32`, `UnverifiedElf*`, `UnverifiedZtf`, unverified DEX) and their helpers; the C++ counterparts (`address_translator`, `abs32_utils`, `reloc_win32`, `rel32_finder`, `rel32_utils`, `arm_utils`, `type_*`, `disassembler_*`) live only in `crates/zucchini-verified/src/{pe,elf,arm,dex,ztf}/`. Their ported unit tests run against the verified code: `zucchini-verified/tests/{pe_unit,pe_finder_unit,elf_reloc_unit,arm_utils_unit,arm_rel32_unit}.rs`, `zucchini/tests/{disasm_unit,dex_unit,ztf_unit}.rs` |
| `crates/zucchini-verified/src/{pe,elf,arm}/` | Verus-verified disassemblers (PE Phase 6; ELF base + Intel 7a, ARM utilities / finders / readers / writers / mixer 7b, `elf/arm.rs` ARM disassembler 7c); `Disassembler` uses them through `disasm/{win32,elf}_verified.rs` |
| `gen/std_sort.rs` | libstdc++ `std::sort` (introsort), used where C++ sorts without a tie-break |
| `apply.rs` | `zucchini_apply.cc` (delegates to the verified applier; `apply_without_new_check` is a test-only helper) |
| `gen/suffix_array.rs` | `suffix_array.h` (SA-IS + naive + SuffixLowerBound) |
| `gen/image_index.rs`, `gen/reference_set.rs`, `gen/encoded_view.rs` | `image_index.*`, `reference_set.*`, `encoded_view.*` |
| `gen/binary_data_histogram.rs` | `binary_data_histogram.*` |
| `gen/targets_affinity.rs` | `targets_affinity.*` |
| `gen/ensemble_matcher.rs`, `gen/heuristic_ensemble_matcher.rs` | `ensemble_matcher.*`, `heuristic_ensemble_matcher.*` (detector passed as `Fn(&[u8]) -> Option<Element>`; `ElementFinder` lives in `element_detection.rs`) |
| `gen/equivalence_map.rs` | `EquivalenceMap` + similarity/extension fns in `equivalence_map.cc` |
| `element_detection.rs` | `element_detection.{h,cc}` (WIN + ELF x86/x64/AArch32/AArch64; `ElementFinder`, `detect_element_from_disassembler`, `make_disassembler_*`) |
| `gen/mod.rs` | `zucchini_gen.cc` (raw + executable paths incl. `ReferenceMixers` in `generate_raw_delta`, `generate_buffer_common`; `generate_buffer_with` = `GenerateBuffer(options)`, `generate_buffer_imposed`) |
| `gen/imposed_ensemble_matcher.rs` | `imposed_ensemble_matcher.{h,cc}` (`ImposedMatchParser`, `ImposedEnsembleMatcher`; detector passed as `Fn(&[u8]) -> Option<Element>`) |
| `lib.rs` | public API: `apply` (verified apply, all patches), `generate_raw_patch` and `generate_patch` (both certified by `certify`), `generate_patch_with(GenerateOptions { raw, imposed_matches, start_scan_at })` (certified), `generate_patch_unchecked` |

CLI crate `crates/zucchini-cli` (binary `zucchini`) mirrors `main_utils.cc`:
`-gen <old> <new> <patch> [-raw] [-keep] [-start-scan-at=#] [-impose=...]`, `-apply <old> <patch> <new> [-keep]`,
`-verify`, `-read [-dump]`, `-detect`, `-match`, `-suffix-array`, `-crc32 <file>`
(prints `CRC32: XXXXXXXX`, `AsHex<8>`: 8 uppercase hex digits). Tools and file API: `tools.rs` (`zucchini_tools.cc`),
`integration.rs` (`zucchini_integration.cc`), `io_utils.rs` (`io_utils.h` formatting); see `docs/PHASE9.md`.

## Semantics that must match exactly

### Patch format (bit-exact with format 2.0)
- All fixed-width integers are little-endian. Magic `"Zucc"` = 0x6363755A.
  `kMajorVersion = 2`, `kMinorVersion = 0`, `kInvalidVersion = 0xFFFF`.
- `ExecutableType` values are 4 ASCII chars packed little-endian
  (`b'P' | b'x'<<8 | b'8'<<16 | b'6'<<24` for "Px86"). Known: NoOp, Px86, Px64,
  Ex86, Ex64, EA32, EA64, "DEX ", "ZTF ". Unknown = 0xFFFFFFFF.
  `CastToExecutableType` maps anything else to Unknown; parsing then rejects Unknown.
- `DisassemblerVersionOfType` returns 1 for every known type (all C++
  disassemblers are version 1). Parsing rejects an element whose header version
  differs. Apply fails later (Fatal) for types whose disassembler isn't ported yet.
- Element with old_length == 0 or new_length == 0 is rejected.
- Varint decode (u32): accumulate `(b & 0x7F) << sh` with plain `<<` (high bits
  of the 5th byte silently drop), stop at first byte < 0x80; if `sh` reaches 35
  before that, fail. Return value is bytes consumed; 0 means failure.
  Signed: zigzag-like `tmp & 1 ? !(tmp >> 1) : tmp >> 1` (as i32).
- `EquivalenceSource::GetNext`: length = varuint; src = prev_src + varint
  (signed, checked in u32: fail if result < 0 or > u32::MAX); prev_src =
  src + length (checked); dst = prev_dst + varuint (checked); prev_dst = dst +
  length (checked). Returns None when any of the three buffers is empty.
- `RawDeltaSource::GetNext`: copy_offset = varuint + compensation (checked);
  diff = next i8; diff == 0 is an error; compensation = copy_offset + 1 (checked).
- `TargetSource::GetNext`: same delta + bias -1 scheme as raw delta offsets.
- `ValidateEquivalencesAndExtraData`: uses `RangeIsBounded(begin, size, bound)`
  = `begin < bound && size <= bound - begin` (note strict `<`: a zero-length
  equivalence at offset == bound is out of bounds). Also requires dst_end
  non-decreasing, total length (checked u32) <= new element size, and
  extra_data length == new size - total length exactly.
- `EnsemblePatchReader`: elements must tile the new file contiguously from 0
  to new_size; old regions must `FitsIn(old_size)`; patch must be fully consumed.
- `PatchElementReader`: pool_count u32, then per pool: u8 tag (0xFF is invalid),
  duplicate tags invalid, then a Buffer. Writer serializes pools in ascending tag
  order (C++ `std::map`).
- Writer: `EquivalenceSink` encodes `src_offset - prev_src_end` as wrapping u32
  reinterpreted as i32 then zigzag-encoded.

### Apply (`zucchini_apply.cc`)
- Order: CheckOldFile (size + CRC32) -> per element apply into a zeroed
  `new_size` buffer -> CheckNewFile (size + CRC32). Status codes:
  InvalidOldImage, Fatal (element failure), InvalidNewImage.
- Raw delta: `new[...] = new[...].wrapping_add(diff as u8)`.
- Equivalence/raw-delta lockstep exactly as in C++; every C++ `CHECK` becomes an
  `Err(Fatal)` (never panic).
- Reference correction: build `BTreeMap<PoolTag, Vec<group>>` from the old
  disassembler's groups; skip the work entirely when there are no groups
  (NoOp) but still require the reference-delta stream to be fully consumed.
  Extra-target lists for pools the disassembler doesn't have are ignored (C++
  behavior).

### OffsetMapper
- `PruneEquivalencesAndSortBySource` sorts by the tuple
  `(src_offset, length.wrapping_neg(), dst_offset)` — C++ computes `-a.length`
  on `uint32_t`, so length 0 sorts *first*, not last. Keep this; patch format 2.0
  depends on this exact order.
- Truncation uses `capped_delta` for dst as in C++; src is set to
  `current_src_end`.
- `NaiveExtendedForwardProject`: i64 arithmetic, clamp to `[0, new_size - 1]`.
- `ExtendedForwardProject`: port the upper_bound + tie-break logic exactly;
  offsets >= old_size are "fake offsets" mapped with `kOffsetBound`
  (`u32::MAX / 2`).
- `ForwardProjectAll`: uses `kInvalidOffset = u32::MAX - 1` as a removal
  sentinel (a genuine projection to that value is also removed; keep it).

### TargetPool
- `KeyForNearestOffset`: lower_bound, then prefer lower key on equal distance.
- `SortAndUniquify` = sort + dedup.

### Gen (raw path only in Phase 0)
- SA-IS must produce the unique suffix array; test it against the naive sort on
  random inputs (small alphabets and length 0/1/2 edge cases).
- `EquivalenceMap::SortByDestination` uses `std::sort` with no tie-break. Ties do occur (two
  candidates extended back to the same destination with equal similarity; seen on ELF), and the
  loser of `Prune` depends on the sort order, so `gen/std_sort.rs` reproduces libstdc++'s
  introsort exactly (the oracle is built against libstdc++). A stable sort gave non-identical
  (still valid) patches on 2 of 10 ELF pairs.
- Similarity scores are `f64`; keep the C++ operation order so results match.
  `kMismatchFatal = f64::NEG_INFINITY`.
- `EquivalenceMap::Prune`: `src_offset += delta` and `dst_offset += delta` are
  wrapping u32 ops in C++.
- Raw `-raw` gen and the C++ `GenerateBufferCommon` "no elements" fallback both
  produce one NoOp element covering both whole files. `generate_buffer` is now the full
  default pipeline (element detection + ensemble matcher); `generate_buffer_raw` is the raw one.
- EncodedView cardinality for a raw image is 257 (`0 * TypeCount + 257`).

## Deliberate deviation: imposed element size mismatch
This is the only case where our generator output differs from C++. Line numbers below are at
Chromium main `e61791a7` (identical in these three files to today's main); the pinned tree differs only
where noted. With `-impose`, `ImposedMatchParser::Parse` (`imposed_ensemble_matcher.cc:27`) runs the
detector on each imposed sub-image (lines 95-96; 92-93 in the pinned tree) but copies only `exe_type` from
the result (lines 107-108; 104-105 pinned) and keeps the user-imposed region size, so e.g. PE + padding +
PE, or even a PE with one trailing byte, imposed as one element is parsed by the disassembler as just the
first PE. `GenerateExecutableElement` (`zucchini_gen.cc:263`, disassemblers created at 268-271, same in the
pinned tree) never checks that the disassembler size equals the element size, but apply does
(`ApplyReferencesCorrection`, `zucchini_apply.cc:97`, check at 108-111; 107-110 pinned:
`disasm->size() != image.size()` is Fatal), so C++ emits a patch its own apply rejects. Reported upstream as [crbug.com/594466361](https://issues.chromium.org/issues/594466361).
`GenerateBufferCommon` (`zucchini_gen.cc:331`) already falls back to raw patching when an element
fails (376-383), which is what our check relies on. `generate_executable_element` now returns an
error when either disassembler's size differs from its element size; the element then becomes a raw
gap like any other failed element. Test: `crates/zucchini/tests/impose_size_mismatch.rs` and
`imposed_size_mismatch_composite` in `crates/zucchini-oracle/tests/gen_options.rs`.

## Upstream changes after the pin
Checked on 2026-12-07 against Chromium main at `e61791a7` (the 33 commits touching `components/zucchini`
after the pin, from `26ec7d02` to `e61791a7`; diffs read, plus targeted runs against the pinned C++).
None changes observable behaviour on 64-bit builds in a way that needs a change here:

| Commit | Change | Effect on this port |
| --- | --- | --- |
| `dbef94e7` (11-24) | `CodeItemParser`: `std::abs(INT32_MIN)` UB, `insns_size` overflow | None. Old and new C++ both reject these images on 64-bit; `dex/instr.rs` `parse_code_item` defines the `INT32_MIN` case explicitly (as old C++ in practice) and rejects. Six synthetic DEX images (INT32_MIN handler size, `insns_size` 0x80000001 / 0xFFFFFFFF) give the same accept/reject as upstream's new `CodeItemParserInvalidInputsRejected` and the same patch bytes as pinned C++. |
| `a5e4ef79` (12-01) | AArch64 `PostProcessRel32` bound, `MakeMixRel32` member pointer | None. Both bugs were behaviour-neutral in C++; `elf/arm.rs` uses per-kind address types. |
| `9e70bb01` (12-02) | Lazy ELF section/reference parsing | None on output (byte-identical upstream). We parse eagerly; making it lazy would only be a speedup and would touch the ELF proofs. |
| `c50238c6` (11-27) | `Zucchini-info` command; reject compiled-out types' versions in element match (de)serialisation | None on patches (all formats are compiled in; version mismatches already rejected at parse). `-info` CLI not ported. |
| others | Spanification, refactors, includes, build, tests, Python | None (edge cases of `GetArray` returning `base::span` and the win32 data-directory change checked: inputs that differ are rejected later either way). |
