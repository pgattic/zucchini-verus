# Phase 6: verified Win32 PE disassembler (totality)

Goal: shrink the Phase 5 trusted contract for PE elements. After Phase 5 the `Disasm`
implementation must be (a) deterministic and (b) panic-free. (a) already holds by
construction for this codebase (safe Rust, `#![forbid(unsafe_code)]`, no globals, no
`HashMap` iteration, no I/O or time), so the remaining assumption is (b). Phase 6 proves
(b) for `Px86` / `Px64` by re-implementing the Win32 disassembler in Verus.

## Approach

- New Verus modules under `crates/zucchini-verified/src/pe/`, ported from the unverified
  Rust port (`crates/zucchini/src/disasm/{address_translator,type_win_pe,reloc_win32,
  abs32_utils,rel32_finder,rel32_utils,win32}.rs`, x86/x64 parts) and the C++ in
  `reference/chromium-zucchini/`.
- Proven: T1 for every exec fn (no panic, no arithmetic overflow, termination, all indexing
  in bounds). No functional spec of PE semantics is attempted; fidelity to C++ is checked by
  differential tests (unverified port, C++ oracle byte-identity).
- Optional cheap extras where they fall out: writers only modify bytes inside
  `[location, location + width)`; readers return references inside `[lo, hi)`.
- The `Disassembler::Win32X86 / Win32X64` variants in `crates/zucchini` switch to the
  verified implementation for both apply and gen. The unverified `disasm/win32.rs` path is
  kept only as a differential reference (`#[doc(hidden)]`/test use).
- Same rules as before: no `assume` / `admit` / `external_body` / `no_decreases`.
  Use the 5a verified sort (`sort.rs`) where the C++ sorts.

## Stages

- **6a.** `address_translator`, `type_win_pe` (header parsing helpers), `reloc_win32`,
  `abs32_utils`.
- **6b.** `rel32_finder` (x86/x64), `rel32_utils` (x86), `DisassemblerWin32` (parse,
  groups, readers, stateful writers), wiring into `Disassembler`, differential tests,
  perf check.

After 6b the trusted base for PE elements is: Verus/Z3, the Rust compiler, and the
determinism argument above.

## 6a status (done)

Verus: `nix develop -c cargo verus verify -p zucchini-verified` reports
`425 verified, 0 errors` (302 before 6a; +123). No `assume`/`admit`/`external_body`/
`no_decreases` in `src/pe`. `global size_of usize == 8;` is declared in `pe/mod.rs` (crate-wide
Verus fact: the port and C++ assume a 64-bit `size_t`; offsets are `u32`).

Files (`crates/zucchini-verified/src/pe/`, all `pub` fields, plain exec APIs):

- `mod.rs`: `Fatal` (unit error, where the port returns `Err(Status::Fatal)`), `upper_bound(&[u32], usize)`
  and `lower_bound(&[u32], usize)`: since 6b exact transliterations of libstdc++'s `std::upper_bound` /
  `std::lower_bound` (the `len`/`half` loop), well defined and equal to C++ on ANY input (see 6b); return `<= len`.
- `address_translator.rs`: `Unit`, `TranslatorStatus`, `AddressTranslator { units_sorted_by_offset,
  units_sorted_by_rva, fake_offset_begin }` with `new()`, `initialize(Vec<Unit>) -> TranslatorStatus`
  (self unchanged on error), `offset_to_rva`, `rva_to_offset`, `is_rva_valid`, `offset_to_unit`,
  `rva_to_unit`, `fake_offset_begin()`, `clone_translator()` (writers own a translator, as in the
  port), consts `RVA_BOUND`, `INVALID_RVA`, `OFFSET_BOUND`, `INVALID_OFFSET`, `range_is_bounded`,
  `range_covers`. Stable sorts (port: `sort_by_key`) use `stable_sort_by`: pack `(key << 32) | index`
  into `u64` and run the verified merge sort `sort::<u64>` (`SortKey for u64` is defined here), then
  gather by index (index `< n` is proven from multiset equality). `(rva_begin, rva_size)` is done as
  two LSD passes. Same outcome as the port for ties (stable).
- `type_win_pe.rs`: constants; `read_u16/u32/u64(&[u8], off) -> Option<_>` (`Some` iff in bounds,
  proven); `ImageSectionHeader::{parse, is_code_section}`; `read_win32_header(image) -> Option<usize>`
  (offset after `PE\0\0`); `quick_detect_win32`; `parse_pe_headers(image, x64) -> Option<PeHeaders>`
  (everything `DisassemblerWin32::Parse` does before reading sections: DOS/COFF/optional header
  checks, data-directory count, base-reloc directory, image base, `size_of_image < RVA_BOUND`,
  section table fits and `n >= 1`; ensures `1 <= number_of_sections <= 0xFFFF`,
  `sections_begin <= len`, section table fits); `read_sections(image, sections_begin, n)`.
  (6a left the per-section checks etc. to 6b; they are now in `win32.rs::DisassemblerWin32::parse`.)
- `reloc_win32.rs`: `Region {offset, size}` (`BufferRegion`: `lo`, `hi` saturating, `fits_in`),
  `find_reloc_blocks(image, region, &mut Vec<u32>) -> bool`, `RelocRvaReaderWin32::new(image, region,
  &[u32] block offsets, lo, hi) -> Result<_, Fatal>` + `get_next() -> Option<RelocUnitWin32>`,
  `RelocReaderWin32::new(rva_reader, reloc_type, offset_bound, &translator)` + `get_next() ->
  Option<Reference>`, `RelocWriterWin32::new(type, Vec<u32>, AddressTranslator)` + `put_next(&mut
  [u8], Reference) -> Result<(), Fatal>`.
- `abs32_utils.rs`: `Bitness`, `AbsoluteAddress::{new -> Result, width, value, set_value, from_rva,
  to_rva, read, write}`, `Abs32RvaExtractorWin32::new(image, addr, &[u32] sorted locations, lo, hi) ->
  Result<_, Fatal>` + `get_next`, `Abs32ReaderWin32::new(extractor, &translator)` + `get_next`,
  `Abs32WriterWin32::new(addr, translator)` + `put_next(&mut [u8], Reference)` (stateful, silently
  ignores out-of-range writes), `remove_untranslatable_abs32(image, addr, &translator, &mut Vec<u32>)
  -> Result<usize, Fatal>`, `remove_overlapping_abs32_locations(width, &mut Vec<u32>) -> usize`.

Sorting of the reloc targets before `remove_untranslatable_abs32` (`locations.sort_unstable()` in
`ParseAndStoreAbs32`) is for 6b: use `sort::sort_u32` (u32 keys, so stability is irrelevant).

Invariants / proven extras:

- Readers carry an open `wf()` (`RelocRvaReaderWin32`: `end_it <= len`, `cur <= cur_end <= len`;
  extractor: `cur, end <= locations.len()`); constructors ensure it, `get_next` requires and
  preserves it and ensures the cursor never moves backwards and strictly advances when it returns
  `Some` (this gives termination of the skip loops and of `remove_untranslatable_abs32`, and
  `removed <= len`). 6b must only call `get_next` on values obtained from the constructors (not
  required to prove `wf` by hand).
- Writers (`RelocWriterWin32::put_next`, `Abs32WriterWin32::put_next`, `AbsoluteAddress::write`):
  length preserved and every byte outside `[location, location + width)` is unchanged (reloc: width
  2; abs32: up to 8).
- `RelocReaderWin32::get_next` yields `location + 2 <= end_it` (`end_it <= hi`); the differential
  tests additionally check `location >= lo` for the reloc and abs32 readers.
- `read_*` return `Some` iff the read is in bounds; `read_win32_header` ensures the returned offset is
  in bounds. No translator invariant (sortedness, non-overlap) is needed for T1: the binary searches
  only need indices `< len`, and every arithmetic op the C++ wraps is an explicit `wrapping_*`.
- Preconditions that are *not* enforced (semantic, no safety impact): sortedness of the location array given
  to `Abs32RvaExtractorWin32::new` and of `reloc_block_offsets`. Since 6b the binary searches are libstdc++
  transliterations, so even unsorted input gives exactly the index C++ would; callers (`DisassemblerWin32`)
  always pass sorted data (`find_reloc_blocks` output, sorted abs32 / rel32 locations).

Deviations from the port (none observable on real inputs):

- `AddressTranslator::initialize` returns `ErrorOverflow` for more than `2^31 - 1` units (needed to
  pack indices into `u64` keys; PE section tables have at most 65535).
- `find_reloc_blocks` does `reloc_block_offsets.push(pos as u32)` with C++/port truncating semantics
  (`pos < 2^31` there anyway because `size < OFFSET_BOUND`).
- Error values are the unit struct `Fatal` (the port's `Error` has a `&'static str` reason).
- Writers take `&mut [u8]` (`image[i] = b`), identical to the port's `put_next(&mut [u8], ..)`.

Tests (`crates/zucchini-verified/tests/`):

- `pe_unit.rs` (28 tests): the port's Rust ports of `address_translator_unittest.cc`,
  `reloc_win32_unittest.cc`, `abs32_utils_unittest.cc` (including the 720-permutation merge test)
  run unchanged against the verified code.
- `pe_vs_unverified.rs` (differential vs `zucchini::disasm`): random translator units (60k, with
  boundary queries), `testdata/{setup1,setup2,chrome64_1,chrome64_2}.exe` (every RVA / offset,
  parse acceptance, translator equality, reloc blocks, reloc reader/RVA reader over hundreds of
  ranges, abs32 location pipeline equal to `DisassemblerWin32::abs32_locations()`, extractor/reader
  over random ranges, abs32 and reloc writers with random references and a write-frame check, wrong
  bitness), 700 mutants per file x both bitnesses with corrupted headers/reloc area/truncation,
  every truncation point inside the headers, random reloc blocks with random translators (4000), and
  random reads of the header readers. Results (including `Err`/`None`) are identical, nothing
  panics. Takes about a minute (unoptimized test code).

(6a) Not done: per-section unit construction and the rest of `Parse`, rel32 finder and
utilities, `DisassemblerWin32` and its wiring: all done in 6b, below.

## 6b status (done)

Verus: `nix develop -c cargo verus verify -p zucchini-verified` reports `476 verified, 0 errors`
(425 after 6a; +51). No `assume` / `admit` / `external_body` / `no_decreases`, no rlimit raised, in
`src/pe`. (`vstd::slice::{slice_subrange, slice_to_vec}` are used for the image shrink; they are part of
vstd's trusted base like the rest of vstd.)

New files (`crates/zucchini-verified/src/pe/`):

- `rel32_finder.rs`: `Abs32GapFinder` (`new(begin, end, &[u32], width)`, `find_next`, `gap_lo/gap_hi`;
  `measure()` strictly decreases on every `true`, which is the termination argument of the callers'
  loops) and `Rel32FinderIntel` (the generic `Rel32Finder` loop with the `Rel32FinderIntel` scanner inlined, x86
  and x64 selected by a flag; `set_region`, `find_next(image, translator)`, `accept`; `region_begin`
  strictly advances on every `true`, `accept` never moves it back). Image and translator are passed per
  call instead of stored.
- `rel32_utils.rs`: `Rel32ReaderX86` (filters by location start only, as C++), `Rel32WriterX86`
  (writes only `[location, location + 4)`).
- `win32.rs`: `DisassemblerWin32` (`x64: bool`): `parse` (all of `Parse`: header checks from
  `type_win_pe`, per-section `fits_in` / `range_is_bounded` checks, units, `offset_bound`,
  `has_text_section`, translator init, image shrink), `size`, `num_equivalence_iterations`,
  `reference_groups`, lazy `ParseAndStoreRelocBlocks` / `ParseAndStoreAbs32` (reloc targets, verified
  `sort_u32`, untranslatable and overlapping removal) / `ParseAndStoreRel32` (gap finder x rel finder per code
  section, `sort_u32`), `try_read_references(tag, lo, hi)` (`lo > hi` is `Err`, unknown tags give no references,
  reloc / abs32 / rel32 readers over `[lo, hi)`), `make_writer(tag)` returning the stateful
  `ReferenceWriter { Empty, Reloc, Abs32, Rel32 }` (reloc writer parses blocks lazily from the parse-time image, as
  C++), `abs32_locations()` / `rel32_locations()`; free functions `quick_detect_win32`, `detect_win32`.
  `parse` ensures only `image.len() <= input.len()` and bitness: T1 is the theorem, fidelity is differential.
- Small 6a changes: `parse_pe_headers` also ensures `sections_begin <= 0x1_0000_1000`; `lower_bound` /
  `upper_bound` take `usize` keys; the translator's own two searches use the same libstdc++ loop.

Binary searches. 6a's searches matched std's `partition_point` only on sorted input. They are now exact
transliterations of libstdc++ `std::lower_bound` (`if v[mid] < x { first = mid + 1; len -= half + 1 } else { len = half }`)
and `std::upper_bound` (`x < v[mid]` selects the left half), so on unsorted data the answer is whatever C++ computes
(tests: `zucchini-verified/tests/pe_search.rs` and `disasm/mod.rs::std_search_tests` check a hash of 100k results
on unsorted arrays against a g++/libstdc++ run of the same loop). The unverified port got the same helper
(`disasm::std_partition_point`) at all PE sites (translator x2, `Abs32GapFinder`, `Rel32ReaderX86`, reloc reader and
writer, abs32 extractor) so both stay identical to each other and to C++.

Call sites that could see unsorted data in a malformed file: none. Every searched array is sorted by construction
before the search: translator units (sorted in `initialize`, which rejects the PE otherwise), `reloc_block_offsets`
(strictly increasing positions from `find_reloc_blocks`; on failure the region is dropped and the list unused),
abs32 locations (`sort_unstable` then order-preserving filters), rel32 locations (sorted), ELF section
dimensions / headers (sorted), `OffsetMapper` equivalences (`PruneEquivalencesAndSortBySource`), `TargetPool`
targets and gen's `ReferenceSet` / targets (sorted, deduplicated). The remaining `partition_point` / `binary_search`
calls (`reloc_elf.rs`, `elf.rs`, `rel32_utils_arm.rs`, `gen/*`, `target_pool.rs`, `offset_mapper.rs`) are therefore
left as they are; only the PE ones were switched, as hardening, because the verified code has to be total and
identical on any input given to its public constructors.

Platform assumption (trusted). `global size_of usize == 8;` (in `pe/mod.rs`, crate-wide) is an *assumption* the
verifier makes about the target: the port and C++ assume a 64-bit `size_t`, and the overflow proofs rely on
`u32 as usize` sums fitting in 64 bits. Verus does not check it against the real target and rustc ignores it, so
nothing would stop a 32-bit build from silently invalidating the proofs. `pe/mod.rs` therefore also has
`const _: () = assert!(usize::BITS == 64);` (outside `verus!`): a 32-bit build fails to compile. The README and
this document list it as a trusted platform assumption (64-bit target).

Wiring (`crates/zucchini`):

- `disasm/win32_verified.rs`: `DisassemblerWin32` is now a thin adapter over `zucchini_verified::pe::win32`
  (maps `ExecutableType`, `TypeTag`, `Fatal` -> `Error`); `Disassembler::Win32X86 / Win32X64` hold it for
  make, groups, reads, writers (`ReferenceWriter::Win32`), `detect_win32` (element detection, gen's
  `ImageIndex`) and the `Disasm` impl. The `impl Disasm for Disassembler` is unchanged.
- `disasm/win32.rs` is now `#[doc(hidden)] UnverifiedWin32` (+ `detect_win32_unverified`,
  `quick_detect_win32_unverified`): used only by tests as the differential reference. `Disassembler` no longer
  derives `Clone` (the verified types are not `Clone`; nothing cloned it).

Tests:

- `crates/zucchini/tests/win32_verified_vs_unverified.rs` (4 tests, about 40 s in the dev profile): on
  `setup1/2`, `chrome64_1/2` (both bitnesses, the wrong one must be rejected identically): parse acceptance, size,
  groups, translator queries, abs32 / rel32 locations, every reference type over the full range and about 600
  `[lo, hi)` windows per type (near reference locations, so abs32 straddling `Err` is hit; random; `lo > hi`;
  unknown tags), call order permutations (writers first like apply; rel32 before reloc), writers on random
  reference streams (real references with perturbed targets and random locations; per-call `Ok/Err` and the
  resulting bytes equal), detection (`detect_win32`, `quick_detect_win32`); then 4000 mutants (header, reloc and
  code bytes, planted rel32 opcodes, truncation, both bitnesses), 1600 reloc/abs32-targeted corruptions and
  about 1400 truncations. Results, including failures, identical; nothing panics.
- `zucchini-verified/tests/pe_search.rs`, `pe_unit.rs`, `pe_vs_unverified.rs` (6a) still pass; the latter now
  names `UnverifiedWin32`.
- The whole workspace passes, including the oracle tests: PE default gen byte-identical to C++ (setup / chrome64
  pairs, mutants, composites) and the hostile PE patch tests, now running on the verified disassembler.
  `cargo clippy --all-targets` is clean.

Perf (`cargo run --release -p zucchini --example perf_pe`, in-process medians, before = previous commit with the
unverified Win32 path, after = verified path): gen (`generate_patch_unchecked`) setup1->setup2 310 ms ->
312 ms, chrome64_1->chrome64_2 322 ms -> 323 ms (equal); apply (`zucchini::apply`) setup 12.8 ms -> 15.3 ms
(1.2x), chrome64 11.5 ms -> 13.4 ms (1.17x). The added apply cost is the parse (image copy, verified merge
sorts instead of `sort_unstable`) and a per-writer translator copy; well inside the 1.5x budget, no hot-spot work
needed.

### Final trust statement for PE elements

For `Px86` / `Px64` elements the disassembler is no longer a trusted component for panic-freedom: it is
Verus-verified total (T1: no panic, no overflow, in-bounds, terminating) for every input. What remains trusted
for a PE element is the same base as for the rest of the verified crate (Verus/Z3, the Rust compiler, vstd) plus
(a) determinism of the disassembler, which holds by construction (safe Rust, `#![forbid(unsafe_code)]` in the
adapter paths, no globals, no `HashMap`, no I/O or time), and (b) the 64-bit platform assumption above.
Which references are found remains untrusted (it is not specified), exactly as in Phase 5; fidelity to C++ is
established by the differential tests and the oracle, not by proof. (Superseded by Phase 7: the ELF disassemblers are
verified too, see `docs/PHASE7.md`, final trust statement.)

Not done: no functional specification of PE semantics (ELF was verified in Phase 7).
