# Phase 7: verified ELF disassemblers (totality)

Goal: the Phase 6 treatment for ELF. Re-implement the ELF disassemblers (x86, x64, AArch32,
AArch64) in Verus with T1 proven (no panic, no overflow, termination, in-bounds), switch the
`Disassembler::Elf*` variants to them for apply and gen, and keep the unverified port only as
a differential reference. After Phase 7 every supported element type rests only on Verus/Z3,
rustc, vstd, the 64-bit platform assumption, and the determinism-by-construction argument.

Same rules as Phase 6 (see docs/PHASE6.md): no `assume`/`admit`/`external_body`/
`no_decreases`; libstdc++-exact `lower_bound`/`upper_bound` from `pe/mod.rs` for every binary
search; the verified sort (`sort.rs`) with the port's tie outcome (and `gen/std_sort.rs`
semantics only where the port uses it — ELF disassemblers sort integers/sections; check); cheap
extras (writers only touch `[location, location + width)`, readers stay in `[lo, hi)`) where
they fall out.

## Stages

- **7a.** `type_elf`, `reloc_elf`, the `DisassemblerElf` base and `DisassemblerElfIntel`
  (x86, x64) in `crates/zucchini-verified/src/elf/`, reusing `pe/` building blocks
  (`AddressTranslator`, abs32 utilities, `Rel32FinderIntel`, `Rel32ReaderX86/WriterX86`) where
  the port shares them. Wiring of `ElfX86`/`ElfX64` + detection; differential and oracle tests.
- **7b.** `arm_utils`, ARM rel32 finders, ARM rel32 readers/writers and `Rel32MixerArm` in
  `crates/zucchini-verified/src/arm/` (pure; no disassembler wiring).
- **7c.** `DisassemblerElfArm` (AArch32 incl. Thumb2 detection, AArch64) on top of 7a + 7b,
  mixers wired into gen, wiring + tests.

## 7a status (done)

Verus: `src/elf` adds 130 verified functions (476 -> 606 on a tree without `src/arm`; the combined
tree with 7b reports 704, 0 errors). No `assume`/`admit`/`external_body`/`no_decreases`, no rlimit raised, in
`src/elf`. `pe/` is untouched (read-only reuse of `AddressTranslator`, `Abs32GapFinder`, `Rel32FinderIntel`,
`Rel32ReaderX86/WriterX86`, `Abs32*Win32`, `remove_*_abs32`, `Region`, `read_u16/32/64`, `sort_u32`, `RefGroup`).

Modules (`crates/zucchini-verified/src/elf/`, `pub mod elf;` in `lib.rs`), all T1-proven:

- `mod.rs`: `enum ElfKind { X86, X64, AArch32, AArch64 }` (class, machine, `R_*_RELATIVE`, widths, table
  entry sizes, header readers: replaces the port's `ElfTraits`; enum dispatch, no traits) and
  `stable_order(&Vec<u32>) -> Vec<usize>` (stable sorting permutation via the verified merge sort on packed
  `(key << 32) | index`, same trick as `pe::address_translator::stable_sort_by`; every index `< len` proven).
- `type_elf.rs`: constants, `Ehdr`/`Shdr`/`Phdr` (normalized `u64` fields), `read_{ehdr,shdr,phdr}{32,64}`.
- `reloc_elf.rs`: `SectionDimensionsElf` + `resolve_overlaps`, `align_ceil`, `RelocReaderElf` (`new`, `get_next`,
  `wf()` / `measure()` give termination: `Some` strictly decreases the measure), `RelocWriterElf` (writes only
  `[location, location + width)`, proven).
- `disassembler_elf.rs`: `quick_detect_elf(image, kind)`, `judge_section`, `parse_header` (all of `ParseHeader`),
  `DisassemblerElf { kind, image, translator, reloc_section_dims, exec_headers, abs32_locations }` with
  `parse(image, kind)` (= C++ `Parse` up to and including the abs32 locations), `read_relocs`, `read_abs32`,
  `make_reloc_writer`, `make_abs32_writer`, `size`, `num_equivalence_iterations`;
  `is_target_offset_in_elf_section_list(&[Shdr], offset)`; `enum ElfWriter { Empty, Reloc, Abs32, Rel32 }`.
- `intel.rs`: `DisassemblerElfIntel { base, rel32_locations }` (`parse(image, x64)`, `reference_groups`,
  `try_read_references`, `make_writer`), `parse_exec_section` (gap finder x verified Intel finder, as the port),
  `detect_elf_intel`.

Hook for 7c (replaces the port's `ElfArch` trait): `DisassemblerElf::parse(image, kind)` does everything except
rel32; `kind` already covers `AArch32` / `AArch64` for the header / section / reloc / abs32 logic (differential-tested
on the aarch64 and armv7l fixtures, see below). An architecture finishes its own parse by walking
`base.exec_headers` (already sorted, stable) and writing its own `parse_exec_section` + post-processing, exactly as
`intel.rs` does (`let base = DisassemblerElf::parse(..)?; for section in &base.exec_headers { .. }`). New writers
become further `ElfWriter` variants (7b's `Rel32WriterArm`/mixers); `is_target_offset_in_elf_section_list` is ready for
`IsTargetOffsetInExecSection`.

Wiring (`crates/zucchini`): `disasm/elf_verified.rs` (`DisassemblerElfIntel<const X64: bool>`, aliases
`DisassemblerElfX86/X64`, `detect_elf`, `quick_detect_elf_intel`, `VerifiedElfWriter`) is a thin adapter;
`Disassembler::ElfX86/ElfX64` hold it; `ReferenceWriter::ElfVerified(..)` is the new writer variant;
`element_detection` uses `detect_elf` (verified Intel, then the *unverified* ARM detection
`elf::detect_elf_arm_unverified`). The unverified port stays in `disasm/elf.rs`, renamed `UnverifiedElfX86/X64`
(`#[doc(hidden)]`) plus `detect_elf_unverified`; `DisassemblerElf<T>` / `ElfArch` stay for `elf_arm.rs` (7c migrates).
`crates/zucchini-oracle/tests/elf.rs::elf_layout` reads the verified base's public fields for the Intel kinds.

Binary searches: `RelocReaderElf::new` (two searches over the reloc dims) and
`is_target_offset_in_elf_section_list` are written as the libstdc++ `upper_bound` loop (identical to
`partition_point` on sorted input, and defined/identical to C++ on any input). In the *unverified* port no site had
to change: its only searches are `partition_point` in `reloc_elf.rs` (dims: sorted by `(offset, -size)` then
filtered), `elf.rs::is_target_offset_in_elf_section_list` (exec headers: sorted by `sh_offset`) and the PE helpers
already switched in Phase 6 (abs32 locations / rel32 locations: sorted before use). All searched arrays are sorted by
construction before the search, so none can be unsorted from a malformed file; nothing was switched in `disasm/mod.rs`.

Sorting: the port's stable `sort_by` (reloc dims by offset, then decreasing size) and `sort_by_key` (exec headers by
`sh_offset`) are reproduced exactly (stable): dims with two stable LSD passes (size descending, offset ascending)
through `stable_order`, exec headers with one; ties therefore keep section-table order, as in the port. abs32 / rel32
locations use `sort_u32` (u32 keys, stability irrelevant). Differential mutants duplicate / overlap section
headers to hit these ties.

Deviations from the unverified port (only unreachable or pathological inputs):

- `RelocReaderElf::new` returns `Err` for dims with `entry_size == 0` or a region not fitting `u32` (the port
  loops forever / aborts); `DisassemblerElf::parse` can never produce such dims (`sh_entsize` must be 8/12/16/24
  and offsets are bounded by the image size).
- If advancing the reloc cursor by an entry size overflows `u32` (needs an image within 24 bytes of 4 GiB) the
  reader is exhausted; the port wraps around.
- Section / segment tables with more than 65535 entries cannot occur (`e_shnum`/`e_phnum` are `u16`); the code
  rejects `> 0xFFFF` sections defensively.
- `Fatal` carries no reason string; `ElfWriter` is a plain enum without `Clone`/`Debug`.

Tests:

- `crates/zucchini/tests/elf_verified_vs_unverified.rs` (5 tests, about 3.5 min in the dev profile; they skip
  with a note when `ZUCCHINI_ELF_TESTDATA` is unset): on the x86_64 and i686 fixtures (both class
  settings; the wrong class must be rejected identically): parse acceptance, size, groups, section dims / exec
  headers, abs32 / rel32 locations, translator queries, every reference type over the full range and ~600 windows
  (near reference locations, random, `lo > hi`, unknown tags), writers on random reference streams (per-call result
  and bytes), `detect_elf` / `quick_detect`; ~1800 mutants x 2 classes (header, section table incl. header
  duplication for sort ties, segment table, reloc / exec section ranges, planted opcodes, truncation), truncation
  sweeps over the headers and section table, and a byte-by-byte sweep of the ELF header, the first section headers
  and program headers with 4 values each. `base_on_all_fixtures`: the verified `DisassemblerElf::parse` vs the
  unverified `DisassemblerElf<T>` for all four kinds on the x86_64, i686, aarch64 and armv7l fixtures (exactly one
  kind accepts each; dims, exec headers, abs32 locations, reloc / abs32 readers over windows,
  `is_target_offset_in_elf_section_list`) plus 250 mutants per file. Everything identical, nothing panics.
- The whole workspace passes (`cargo test`), including the oracle tests (byte-identical ELF default gen vs C++ on the
  x86_64 / i686 / aarch64 / armv7l pairs, mutants and composites, hostile ELF patches); `cargo clippy --all-targets`
  is clean.

Perf (`cargo run --release -p zucchini --example perf_elf`, x86_64 coreutils -> coreutils-full, in-process medians,
before = Phase 6 commit with the unverified ELF path): gen 607.6 ms -> 604.5 ms (equal; patch size identical,
234545 B), apply 32.4 ms -> 36.2 ms (1.12x; extra cost is the image copy, the merge sorts and a per-writer translator
copy), well inside the 1.5x budget.

Trust (as of 7a): for `Ex86` / `Ex64` elements the disassembler is no longer trusted for panic-freedom, same statement as the
PE one (Phase 6 final trust statement). (`EA32` / `EA64` followed in 7c; see the final trust statement at the end.)

## 7b status (done)

Verus: `nix develop -c cargo verus verify -p zucchini-verified` reports 0 errors; `src/arm` adds 98
verified functions (476 -> 574 before the 7a files landed; the combined tree reported 704 when 7b
finished). No `assume`/`admit`/`external_body`/`no_decreases` in `src/arm`. `pe/` is untouched
(read-only reuse of `AddressTranslator`, `Abs32GapFinder`, `lower_bound`, `Fatal`).

Modules (`crates/zucchini-verified/src/arm/`, `pub mod arm;` in `lib.rs`), all pure and T1-proven
(no panic / overflow, terminating, in-bounds):

- `utils.rs` (`arm_utils`): `enum ArmAddrType { A24, T8, T11, T20, T24, Immd14, Immd19, Immd26 }`
  with `match` dispatch instead of the port's marker-type traits; `enum ArmAlign { Align2, Align4 }`
  (`align_val`; a failed decode is `None`, not `Fail`). Per type `decode_*`, `encode_*`, `read_*`,
  `write_*` with the port's signatures (`u16` codes for T8/T11, `u32` otherwise; `Option` for failure),
  `fetch_arm_code32` / `fetch_thumb2_code16` / `fetch_thumb2_code32`, `store_*` (return `false` and write
  nothing when out of bounds; only `[idx, idx + width)` changes, proven), `get_*_target_rva_from_disp` /
  `get_*_disp_from_target_rva` (wrapping), `get_thumb2_instruction_size`. Dispatchers over `ArmAddrType`
  with a uniform `u32` code (16-bit types use the low 16 bits): `fetch`, `store`, `decode`, `encode`,
  `read`, `write`, `code_width`.
- `rel32_finder.rs`: `Rel32FinderArm { mode: ArmFinderMode::{AArch32Arm, AArch32Thumb2, AArch64}, .. }`,
  one monolithic struct like `pe::Rel32FinderIntel`: `new(mode)`, `set_region(begin, end)` (needs
  `begin <= end`; `end` may exceed the image, it is clamped), `find_next(&image, &translator) -> bool`,
  `accept()`, result in `.rel32: Rel32ArmResult { location, target_rva, addr_type: Option<ArmAddrType> }`
  (`None` = `ADDR_NONE`, set on end of scan). Proven: `wf()` preserved, `find_next` true => the position
  strictly advanced. The abs32 gap finder is `pe::rel32_finder::Abs32GapFinder::new(begin, end, &[u32],
  width)` (`gap_lo`/`gap_hi`).
- `rel32_utils.rs`: `Rel32ReaderArm::new(t, image, lo, hi, &locations, &translator)` +
  `get_next() -> Option<Reference>` (like `Rel32ReaderX86`; skips unfetchable / unreadable / untranslatable
  locations; cursor strictly advances), `Rel32WriterArm::new(t, translator)` + `put_next_checked(&mut image,
  Reference) -> Result<bool, Fatal>` / `put_next` (only `[location, location + width)` modified, nothing on
  `Ok(false)` / `Err`, proven), `arm_copy_disp(t, src, src_idx, dst, dst_idx) -> bool` (only `dst[dst_idx ..
  + width)` modified), `Rel32MixerArm::new(t, src, dst)` + `mix(src_off, dst_off) -> Result<MixedReference
  { bytes: [u8; 4], len }, Fatal>` (`Err` where the port errors; falls back to the plain dst bytes), `code_bytes`.

APIs for 7c: build one of the above per reference group (type tags and widths unchanged, see 4c); the
port's `Rel32FinderAArch32/64` + `Abs32GapFinder` nested loop becomes `Abs32GapFinder` +
`Rel32FinderArm::{set_region, find_next, accept}`; `ReferenceWriter` / `ReferenceMixer` variants map
to `Rel32WriterArm` / `Rel32MixerArm` with the group's `ArmAddrType`.

Deviations from the port (none observable):
- Enum dispatch instead of generic traits; one `ArmAddrType` for both AArch32 and AArch64 (the port's
  per-architecture `AddrType` numbering is not reproduced; 7c maps types to tags).
- `ArmAlign` has no `Fail`; codes are `u32` in the dispatchers.
- The finder loops use `end - cursor >= n` comparisons (no `cursor + n` overflow); behaviour is identical.
  The finder is one struct (scanner inlined), image/translator passed per call.
- `Rel32ReaderArm` uses libstdc++-exact `lower_bound` (the port uses `partition_point`; equal on sorted
  locations, which is the precondition).
- `Fatal` instead of the port's `Error`.
- Not proven (only differentially tested): `encode(decode(x)) == x`, `read(write(x)) == target`.

Tests (`crates/zucchini-verified/tests/`, `arm_common/mod.rs` shared helpers):
- `arm_utils_vs_unverified.rs` (11 tests): for all 8 types about 600k biased random codes each with
  decode / encode / read / write compared with the port (plus the roundtrip and `read(write)` properties),
  exhaustive 16-bit codes for T8/T11, systematic displacement sweeps around every power-of-two boundary,
  exhaustive Thumb2 size, RVA helpers, fetch/store on random buffers (incl. out-of-range indices), and
  the port's `arm_utils` unit expectations (fetch/store, `*_main`, BLX complication).
- `arm_rel32_vs_unverified.rs` (17 tests): finders in A32 / T32 / A64 modes on 4000 random images x
  regions x with/without abs32 gaps, plus out-of-image regions; the same on the `.text` of the ARM ELF
  fixtures (`aarch64/{coreutils,hello}`, `armv7l/{coreutils,gnused,gnugrep}`, all three modes, with and
  without gaps, up to 237k references per run; skipped when `ZUCCHINI_ELF_TESTDATA` is unset); readers,
  writers (write / reject / error, bounds-only-modified check), `arm_copy_disp` and mixer on random
  references; the port's `rel32_finder_arm` / `rel32_utils_arm` unit tests ported verbatim.

## 7c status (done)

Verus: `nix develop -c cargo verus verify -p zucchini-verified` reports **736 verified, 0 errors** (704 after 7b; 7c adds 32
functions in `src/elf/arm.rs`). No `assume`/`admit`/`external_body`/`no_decreases`, no rlimit raised. `pe/`, `arm/` and the 7a
files are untouched except `ElfWriter` (one new variant) and `pub mod arm;`.

`crates/zucchini-verified/src/elf/arm.rs` (T1: no panic / overflow, terminating, in-bounds, for every image):

- `DisassemblerElfArm { base: DisassemblerElf, rel32_table: Vec<Vec<u32>> }`, `parse(image, aarch64)` = base parse
  (`ElfKind::AArch32` / `AArch64`) + for each executable section (already `sh_offset`-sorted) `parse_exec_section` + the
  `PostProcessRel32` sort of the five tables (`sort_u32`, the port's `sort_unstable`; u32 keys, so no tie question).
- `parse_exec_section`: the section must lie inside the image (else skipped, like the port); mode = AArch64, or for AArch32
  `is_exec_section_thumb2` ? `AArch32Thumb2` : `AArch32Arm`; `Abs32GapFinder` x `Rel32FinderArm` (7b); a result is accepted when
  `rva_to_offset(target) != INVALID_OFFSET` and `is_target_offset_in_elf_section_list(exec_headers, target_offset)`; the address
  type index (`A24,T8,T11,T20,T24` = 0..4, `Immd14,Immd19,Immd26` = 0..2) selects the table. Tables are filled by `select_type`
  over a (location, type index) pair of vectors, then sorted.
- `is_exec_section_thumb2`: misaligned `sh_addr` / `sh_size` or a section outside the image force Thumb2; otherwise the share of
  4-byte words with `byte3 & 0xF0 == 0xE0` is compared with `0.4` (strict `<`). The port's `f64` test `num < den * 0.4` is
  written as `5*num < 2*den` (u128): `0.4f64 = 0.4 (1 + 2^-54)` and the relative error is below half an ulp of the product, so
  `num == 0.4 den` rounds to `num` and is not `<` in either form, and any other case differs by at least 0.2. Checked
  differentially on every section of the fixtures and of thousands of mutants.
- `reference_groups` (AArch32: reloc 4 / pool 0, abs32 4 / pool 1, then A24 4, T8 2, T11 2, T20 4, T24 4 in pool 2; AArch64:
  reloc 8, abs32 8, Immd14 / Immd19 / Immd26 4 each), `try_read_references` (`lo > hi` -> `Err`; reloc / abs32 via the base;
  rel32 via `Rel32ReaderArm` over the type's table with `[lo, hi)`; unknown tags -> no references), `make_writer`
  (`ElfWriter::{Reloc, Abs32, ArmRel32(Rel32WriterArm)}`; stateful like the port; the new `ElfWriter::ArmRel32` variant only
  touches `[location, location + width)`, proven in 7b), `make_mixer` (7b `Rel32MixerArm`), `detect_elf_arm`
  (AArch32 then AArch64, each behind `quick_detect_elf`).
- Deviation: `try_read_references` has no `wf` precondition (a missing table slot, which `parse` rules out, would yield no
  references); nothing else differs from the port. The mixer's out-of-range cases return `Err` like the port.

Wiring (`crates/zucchini`):

- `disasm/elf_verified.rs` now also holds `DisassemblerElfArm<const A64: bool>` (aliases `DisassemblerElfAArch32` /
  `DisassemblerElfAArch64`): parse, groups, readers (`ReferenceWriter::ElfVerified` writers), `make_mixer`
  (`VerifiedMixer` implementing the gen-side `ReferenceMixer` trait over the verified `Rel32MixerArm`), `base()`,
  `rel32_locations(i)`, `is_exec_section_thumb2`; `detect_elf` is verified end to end (Intel, then ARM).
- `Disassembler::ElfAArch32 / ElfAArch64` hold the verified types; `make_mixer` (gen's raw delta, `gen/mod.rs`
  `ReferenceMixers`), readers, writers and `ImageIndex` therefore all run verified code. `MixedReference::new` was added so the
  adapter can build the mixer output.
- The unverified ARM port is `#[doc(hidden)] UnverifiedElfAArch32 / UnverifiedElfAArch64` (+ `detect_elf_arm_unverified`) and, with
  the rest of `elf.rs`, `elf_arm.rs`, `reloc_elf.rs`, `arm_utils.rs`, `rel32_finder_arm.rs`, `rel32_utils_arm.rs`,
  `type_elf.rs`, `abs32_utils.rs`, `address_translator.rs`, `rel32_finder.rs`, `rel32_utils.rs`, `reloc_win32.rs`, `win32.rs`, only a
  differential reference. Production reachability check (grep + build): nothing in `apply.rs`, `gen/`, `element_detection.rs`,
  `lib.rs` or the `Disassembler` enum names them. What remains in the production build is the type-level residue:
  `ReferenceMixer` / `MixedReference` (a trait + a 5-byte struct, in `rel32_utils_arm.rs`, used by gen) and the
  `ReferenceWriter` enum variants that wrap unverified writers (`Reloc`, `Abs32`, `Rel32`, `ElfReloc`, `Arm*`; constructed only by
  the unverified disassemblers, never by `Disassembler`).
- Oracle tests (`crates/zucchini-oracle/tests/elf.rs`) read the verified base (`exec_headers`, `reloc_section_dims`, `image`) for all
  four kinds and call the verified `is_exec_section_thumb2`.

Tests: `crates/zucchini/tests/elf_arm_verified_vs_unverified.rs` (5 tests; skipped with a note if `ZUCCHINI_ELF_TESTDATA` is unset):

- `testdata_elf_arm`: on `aarch64/{coreutils,coreutils-full,hello}` and `armv7l/{coreutils,gnused,gnugrep}`: parse acceptance (the
  wrong kind must be rejected identically), size, groups, `num_equivalence_iterations`, base state (dims, exec headers, abs32
  locations), Thumb2 classification of every exec section, rel32 locations for all five table slots, translator queries,
  `is_target_offset_in_exec_section`, every reference type (reloc, abs32, each rel32 type and unknown tags) over the full range and
  ~600 windows (near references, random, `lo > hi`), writers for every tag on random reference streams (per-call result and the
  resulting bytes), mixers on random (src, dst) pairs of (image, mutated image) in three combinations, `detect_elf` against
  `detect_elf_unverified` and `quick_detect`.
- `mutated_elf_arm` (250 mutants per file x 2 kinds = 3000 comparisons): header / section table (incl. duplicated section headers for
  sort ties) / segment table bytes, reloc and exec ranges, planted ARM / Thumb2 / AArch64 branch encodings of every type inside
  executable sections, "force-thumb2" variants (misaligned `sh_addr` / `sh_size`), truncation.
- `forced_thumb2_elf_arm`: for each armv7l fixture, every exec section (and all at once) forced into Thumb2 three ways, then the full
  comparison; asserts the forced section is classified Thumb2 and that Thumb2 rel32 references (T8..T24) are found on real bytes.
- `truncated_elf_arm` (cuts through headers, section table, random), `header_field_sweeps_arm` (every byte of the ELF header, first
  section / program headers, 4 values each).
- All identical; nothing panics. Release profile run: 238 s for the five tests.
- Whole workspace: `cargo test` passes, including the oracle tests (byte-identical ARM default gen vs C++ on the aarch64 and armv7l
  pairs, mutants and composites, hostile ARM patches); `cargo clippy --all-targets` is clean.

Perf (`cargo run --release -p zucchini --example perf_elf`, in-process medians; before = the same tree with the ARM disassemblers
switched back to the unverified port; patch sizes identical before and after):

| pair | gen before -> after | apply before -> after |
|---|---|---|
| x86_64 coreutils -> coreutils-full (7a, unchanged) | 612 -> 598 ms | 36.9 -> 36.9 ms |
| aarch64 coreutils -> coreutils-full | 633 -> 637 ms | 33.0 -> 40.8 ms (1.24x) |
| armv7l sed -> grep | 255 -> 252 ms | 5.2 -> 6.4 ms (1.23x) |
| armv7l coreutils -> sed | 709 -> 697 ms | 20.3 -> 25.0 ms (1.23x) |

Within the 1.5x budget; the added apply cost is the image copy, merge sorts and a per-writer translator copy, as in 7a / 6.

## Final trust statement (Phase 7)

For every supported element type (`NoOp`, `Px86`, `Px64`, `Ex86`, `Ex64`, `EA32`, `EA64`) the disassembler is Verus-verified total
(T1: no panic, no overflow, in-bounds, terminating) for every input, for apply and for gen (the reference finders / readers /
writers / mixers). The trusted base is: Verus / Z3, the Rust compiler and std, vstd, the 64-bit platform assumption
(`global size_of usize == 8`, enforced by a `const` assertion), determinism of the disassemblers (true by construction: safe
Rust, no globals, no `HashMap`, no I/O, no time), and the glue listed below. Which references are found is not specified or
proven (it is not needed for T1-T4); fidelity to C++ rests on the differential tests and the oracle (byte-identical default gen).

### Remaining unverified code that apply or gen executes for a supported element type

Apply (`zucchini::apply`, hence `zucchini -apply`), all in `crates/zucchini`; none of it interprets reference semantics:

1. `lib.rs::apply`: `patch::reader::EnsemblePatchReader::new(patch)` is the *unverified* patch parser, run on the untrusted patch
   before the verified applier (which re-parses with its own verified parser). Its success/failure decides the returned status
   (`PatchReadError`) and it must not panic; the verified T3 statement is about `apply_verified`, not about this pre-parse.
   `apply_buffer` -> `apply::apply_verified` only maps `Status` values.
2. `impl zucchini_verified::disasm_model::Disasm for Disassembler` (`disasm/mod.rs`): `make` (`ExecutableType::from_u32`,
   `Disassembler::make` match), `groups` (map), `read` (`try_read_references(..).ok()`), `write` (`make_writer` + one `put_next` per
   reference). The `Disassembler` enum dispatch (`make`, `size`, `exe_type`, `reference_groups`, `try_read_references`,
   `make_writer`) is a plain `match`.
3. The adapters `disasm/win32_verified.rs` and `disasm/elf_verified.rs` (type mapping `TypeTag` / `PoolTag` / `Reference` / `Error`,
   `into_iter().map(..).collect()`, `ReferenceWriter::{Win32, ElfVerified}` construction) and `ReferenceWriter::put_next`
   (`disasm/win32.rs`, enum dispatch + `map_err`); `NoOpDisassembler`.
4. `types.rs` (`ExecutableType::from_u32`, `Reference`, tags), `status.rs` (`Error`), and the CLI / file I/O.
5. Allocation: `Vec` growth / OOM aborts are outside every Verus T1 claim (as in all earlier phases).

Gen (`generate_patch`, `generate_raw_patch`): the whole generator (`gen/*`, `offset_mapper.rs`, `target_pool.rs`,
`element_detection.rs`, `patch/writer.rs`, `VerifiedMixer`, the mixer plumbing in `gen/mod.rs`) is unverified by design.
Its output is not trusted: `certify` (verified, T4) runs `apply_spec` on the candidate and falls back to the proven literal
patch, so a wrong candidate is never returned. What the generator can still do is panic or loop (a denial of service, not a
wrong patch), and `generate_patch_unchecked` / uncertifiable inputs (empty files, > 4 GiB) return the uncertified candidate.
`certify` calls the same `Disasm` glue as apply (items 2-4).

Not done: no functional specification of ELF / PE / ARM semantics (which references are found). Item 1 (the unverified patch
pre-parse in `lib.rs::apply`) was left as is; `zucchini::apply::apply_verified(old, patch)` already calls the verified applier directly.

## Post-7c: apply pre-parse removed

`zucchini::apply` (hence `zucchini -apply`) now calls `apply::apply_verified` directly; the
unverified `EnsemblePatchReader` no longer runs on untrusted patch bytes in the apply path, so
audit item 1 above is closed. The verified parser decides `PatchReadError` (T3 covers it).
`zucchini -verify` still uses the unverified reader for its diagnostic message.

## Phase 8: audit items 2-4 closed

The routing glue is now verified: `impl Disasm for Disassembler`, the `Disassembler` enum dispatch,
`ExecutableType::from_u32`, the adapters `disasm/{win32_verified,elf_verified}.rs` and `ReferenceWriter` dispatch are no longer on the
apply path (items 2, 3 and the `from_u32` part of 4 closed). `zucchini::apply` calls `zucchini_verified::apply::apply`, which uses
`dispatch::VerifiedDisassembler`; the only assumption is `src/disasm_link.rs` (determinism of the verified code). The same holds for
`certify` in gen (`certify_patch`). What remains in `crates/zucchini` on the apply path is the `Status` -> `Error` mapping and CLI / file
I/O. See `docs/PHASE8.md`.
