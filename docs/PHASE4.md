# Phase 4: ELF (x86, x64, AArch32, AArch64)

Goal: ELF patches bit-compatible with stock C++ Zucchini in both directions (the oracle,
`zucchini-sys` 0.1.1, is built with `ENABLE_ELF=1`).

## Test fixtures

The dev shell sets `ZUCCHINI_ELF_TESTDATA` to a directory of real ELF binaries substituted
from cache.nixos.org (see `elfTestdata` in `flake.nix`), laid out as
`<arch>/<package>/bin/...`:

| arch | packages | natural old/new pairs |
| --- | --- | --- |
| `x86_64` | coreutils (multicall), coreutils-full (multicall), hello | coreutils/bin/coreutils vs coreutils-full/bin/coreutils |
| `i686` | coreutils (separate binaries), gnused, gnugrep | sibling coreutils binaries, sed vs grep |
| `aarch64` | coreutils, coreutils-full, hello | as x86_64 |
| `armv7l` | coreutils, gnused, gnugrep (cross, gnueabihf) | sibling coreutils binaries, sed vs grep |

Tests must skip (with a printed note), not fail, when the variable is unset. Use mutated
variants (byte flips, injected branch/call opcodes for the arch, block moves) as well.

## Stages

### 4a. ELF core + Intel (x86 / x64)
`type_elf.h`, `reloc_elf.{h,cc}`, `disassembler_elf.{h,cc}` (the `DisassemblerElf` base and
`DisassemblerElfIntel`), registration in `Disassembler` and in `element_detection`
(C++ detection order). Acceptance: byte-identical default gen vs C++ and cross apply on the
x86_64 and i686 fixtures and their mutants, plus composites (ELF + PE, ELF embedded in random
data).

### 4b. ARM utilities
`arm_utils.{h,cc}` and the ARM parts of `rel32_finder` / `rel32_utils`
(`Rel32FinderArm`, AArch32 ARM/Thumb2 and AArch64 finders, ARM rel32 readers/writers), with
their C++ unittests. Pure modules, no disassembler wiring.

**Status: done (4b).** Files: `disasm/arm_utils.rs` (+ `arm_utils/tests.rs`),
`disasm/rel32_finder_arm.rs`, `disasm/rel32_utils_arm.rs`. All C++ unittests for these
(`arm_utils_unittest.cc` in full incl. the `SplitBits` helper, ARM tests of
`rel32_finder_unittest.cc` and `rel32_utils_unittest.cc`) are ported, plus xorshift property
tests (encode(decode(x)) round trip per address type; write-then-read round trip, and
"in-range aligned target always writes" for non-BLX types).

C++ quirks preserved:
- `kArmAlignFail == 0`: `ArmCopyDisp`/mixer treat a failed decode as "no copy".
- `GetThumb2InstructionSize` heuristic; T32 scan advances by the decoded size even when the
  32-bit instruction is truncated by the region end.
- BLX handling: A24 BLX (cond 0xF) is 2-aligned with H in disp bit 1; T24 BLX (T2) requires
  H == 0, target aligned down to 4 *after* sign extension, and `GetThumb2DispFromTargetRva`
  rounds the disp up so a 2-aligned instruction can write a 4-aligned target.
- T20 rejects cond 0b1111 (`0x03C00000`), T8 rejects cond 0b1111; T24 `J1/J2 = I1/I2 ^ S ^ 1`.
- Signed `%`/shift/wrap semantics (`disp % 2`, `>>` arithmetic, wrapping adds for RVAs).
- Reader passes `INVALID_RVA` instr RVAs through to `Read` (they fail alignment) and skips
  targets that map to `INVALID_OFFSET`; writer silently drops rejected writes (C++ only logs).
- Scanners align the cursor with `IncrementForAlignCeil{2,4}` relative to image offset 0, so
  abs32 gaps can shift THUMB2 alignment (tested: `0x2E` missed in the abs32 THUMB2 test).

Deviations (Rust shape):
- Out-parameter functions return `Option` (`decode -> Option<(ArmAlign, disp)>`, `encode`/`write`
  return the new code; unmodified-on-failure is implicit). `ArmAddrTraits` is a trait with marker
  types `AddrTraitsA24/T8/T11/T20/T24/Immd14/Immd19/Immd26`.
- C++ `CHECK`s on out-of-image fetch/store become `None`/`false`/`Err`; the reader skips such
  locations; `Rel32MixerArm::mix` returns `Err`.
- The mixer's rate-limited `OutputArmCopyDispFailure` warning is not ported (no logging).
- Finders reuse the generic `Rel32Finder<S: Rel32Scanner>`: `Rel32FinderAArch32::new_aarch32`,
  `Rel32FinderAArch64::new_aarch64`, result via `.rel32()` (`Rel32ArmResult { location,
  target_rva, addr_type }`).

Mixer hook for 4c (documented in `rel32_utils_arm.rs`): `trait ReferenceMixer { fn mix(&self,
src_offset, dst_offset) -> Result<MixedReference, Error> }`; `gen::generate_raw_delta` takes a
`&BTreeMap<TypeTag, Option<Box<dyn ReferenceMixer + '_>>>` and, in its reference branch, when a
mixer exists emits a raw-delta unit for each of the `width` bytes where
`mixed[j].wrapping_sub(old[src+i+j]) as i8 != 0` (copy offset `base_copy_offset + i + j`).

### 4c. ARM disassemblers (done, see "4c status" below)
`DisassemblerElfArm`, `DisassemblerElfAArch32` (incl. Thumb2 section detection),
`DisassemblerElfAArch64`, reference mixers (`MakeMixRel32`) used by gen's raw delta.
Acceptance: as 4a on the aarch64 and armv7l fixtures.

## Trust
As in Phase 3: ELF apply is unverified; `generate_patch` falls back to the certified raw
patch if the Rust apply does not reproduce the new file.

## 4a status (done)

Modules: `disasm/type_elf.rs`, `disasm/reloc_elf.rs`, `disasm/elf.rs`, `gen/std_sort.rs`;
`Disassembler::{ElfX86, ElfX64}`, `detect_elf`, and `element_detection` now follows the C++
order (Win32 x86, x64, then ELF x86, x64; ELF AArch32/AArch64 are stage 4c).

Structure / extension point for ARM: `ElfTraits` (layout and architecture constants; the
Elf32/Elf64 headers are read into normalized `Ehdr`/`Shdr`/`Phdr` structs), `DisassemblerElf<T>`
(header validation, section judging, translator, reloc dims, sorted exec headers, abs32
locations, reloc/abs32 readers and writers) and the `ElfArch<T>` hook trait
(`parse_exec_section(&mut self, &DisassemblerElf<T>, &Shdr)`, `post_process_rel32`). Intel's hook
state is `rel32_locations`; ARM adds its own `ElfArch` impl (per-type rel32 location tables),
reference-group list and readers/writers/mixers on top. `is_target_offset_in_elf_section_list`
is ported for ARM's `IsTargetOffsetInExecSection`. `ReferenceWriter` (disasm/win32.rs) gained an
`ElfReloc` variant.

Preserved quirks: image shrunk to the max of section/segment table ends, segment ends and
non-NOBITS section ends (apply then fails on trailing data, like C++); section-name string table
checked (last byte NUL); `BufferSource(image, off)` truncates `off` to the size (so `e_phnum == 0`
with a bogus `e_phoff` still contributes `min(e_phoff, size)` to the offset bound); sections with
`sh_size == 0`, `sh_addr == 0`, `.bss` at offset 0 and `.tbss` are ignored; NOBITS sections only
feed the translator; reloc sections need `sh_entsize == sizeof(Elf_Rel[a])`; reloc dims sorted by
(offset, decreasing size) then `ResolveOverlaps`; reloc reader's lo/hi struct alignment, `r_info`
type masks (0xFF for ELF32, low 32 bits for ELF64), 64-bit `r_offset` must fit 32 bits, target
must translate and the abs body must fit the shrunk image; abs32 = reloc targets sorted, then
untranslatable removal, then overlap removal; rel32 gaps between abs32 bodies per exec section in
`sh_offset` order, targets must be valid RVAs and inside the section unless `can_point_outside`;
reloc group width is `sizeof(r_offset)` (8 on x64), abs32 width 4/8, rel32 width 4 (also x64).
C++ `CHECK`s become `Err`. Unstable `std::sort`s over equal keys (reloc dims with identical
offset+size, exec headers with equal `sh_offset`) use stable sorts: only pathological inputs.

Deviation / finding: `EquivalenceMap::SortByDestination` has no tie-break and real ELF data does
tie (two candidates extended back to the same start, equal similarity), which changed which
candidate `Prune` keeps; with a stable sort 2 of 10 pairs differed (patches still valid).
`gen/std_sort.rs` now reproduces libstdc++'s `std::sort` and everything is byte-identical. This
is specific to the oracle's C++ standard library; the order is unspecified in C++.

Tests (`nix develop -c cargo test`): ported `disassembler_elf_unittest.cc`
(`IsTargetOffsetInElfSectionList`, `QuickDetect`) and `reloc_elf_unittest.cc` (`ResolveOverlaps`,
`ReadWrite32`, `Limit32`, `Limit64`), plus a synthetic x64 ELF parse / read / write test with
truncation and bit-flip fuzzing (never panics) and `std_sort` tests. Oracle tests in
`crates/zucchini-oracle/tests/elf.rs` (skip when `ZUCCHINI_ELF_TESTDATA` is unset, ~45 s):

| test | result |
| --- | --- |
| `elf_default_gen_pairs_byte_identical` (x86_64 coreutils/coreutils-full/hello, i686 coreutils/sed/grep, 10 directed pairs) | 10/10 byte-identical to C++ |
| `elf_default_gen_mutants_byte_identical` (flips, injected call/jmp/jcc/rip-rel opcodes, block moves, reloc-entry flips; both directions) | 20/20 byte-identical |
| `elf_default_gen_composites_byte_identical` (ELF+PE, PE+ELF, x86+x64 ELF, ELF in random data, ELF vs random, trailing data, truncated) | 16/16 byte-identical |
| `cpp_default_gen_rust_apply_elf_mutants` | 8 C++ patches applied by Rust to exactly `new`, equal to C++ apply |
| `hostile_elf_patches_agree` (450 corrupted C++ patches, new CRC repaired) | Rust and C++ agree on status and bytes in all cases (337 ok, 97 err, 0 C++ crashes) |
| `hostile_elf_old_images_agree` (240 corrupted old images with repaired old CRC) | agree in all cases |
| `arm_elf_inputs_do_not_crash` | Rust gen/apply on armv7l/aarch64 pairs works (raw), C++ applies the Rust patch |

Every case in the byte-identity tests also checks: C++ applies the Rust patch, Rust applies both
patches, and `generate_patch == generate_patch_unchecked` (safety net never fires).
Timing (dev profile): ~0.7 s Rust vs ~0.8 s C++ for the 1.7 MB x86_64 coreutils pair, ~2.4 s vs
2.9 s for the i686 sed -> coreutils (152 KB -> 1.9 MB).

Not done in 4a (done in 4c): ARM ELF types (ARM ELF was treated as raw data).

## 4c status (done)

Modules: `disasm/elf_arm.rs` (`ElfAArch32Traits`, `ElfAArch64Traits`, `DisassemblerElfArm<T>` with
aliases `DisassemblerElfAArch32` / `DisassemblerElfAArch64`, `is_exec_section_thumb2`, `make_mixer`);
`Disassembler::{ElfAArch32, ElfAArch64}` (+ `Disassembler::make_mixer`); `detect_elf` and
`element_detection` follow the C++ order Win32 x86, x64, ELF x86, x64, AArch32, AArch64;
`ReferenceWriter` gained eight ARM rel32 variants; `gen::ReferenceMixers` and the mixer branch of
`generate_raw_delta`.

Reference groups (type tag, width, pool): AArch32 reloc (0, 4, 0), abs32 (1, 4, 1), A24 (2, 4, 2), T8
(3, 2, 2), T11 (4, 2, 2), T20 (5, 4, 2), T24 (6, 4, 2); AArch64 reloc (0, 8, 0), abs32 (1, 8, 1),
Immd14 (2, 4, 2), Immd19 (3, 4, 2), Immd26 (4, 4, 2). Reloc/abs32 reuse the 4a base readers
(`R_ARM_RELATIVE` = 23, `R_AARCH64_RELATIVE` = 0x403, abs32 via `AbsoluteAddress(bitness, 0)`).
`ParseExecSection` mirrors C++: gap finder per exec section, Thumb2 decided per section by
`IsExecSectionThumb2`, a candidate is accepted only if its target maps to an offset inside some
exec section; locations go to a per-address-type table (indexed by address type, not tag) that
`PostProcessRel32` sorts.

Mixers (verified against `zucchini_gen.cc`): `GenerateExecutableElement` builds
`reference_mixers` from the OLD disassembler's groups with `GetMixer(old_image, new_image,
old_disasm)`, so src = old image and dst = new image; a `std::map<TypeTag, ...>` entry exists
for every group, null for reloc/abs32 (and all x86/Win32 groups). `GenerateRawDelta` emits raw
delta for the `width` bytes of a reference where the mixed bytes differ from the old bytes.
`GenerateBufferRaw` uses an empty map. Apply does not use mixers (confirmed: `zucchini_apply.cc`
has none): the raw delta is applied first, then the reference writers (`Rel32WriterArm`) re-encode
the displacement into whatever bits the raw delta left. Note the C++ AArch64 groups reference
`DisassemblerElfAArch32::MakeMixRel32<AArch64 traits>`; the factory does not use `this`, so
behavior equals the AArch64 class's.

Findings:
- armv7l coreutils is a multicall binary (all 108 files identical, 1.7 MB); sed / grep are small.
  None of the armv7l exec sections (.text, .plt, .init, .fini) is classified as Thumb2: the nixpkgs
  armv7l-hf toolchain emits ARM mode. Thumb2 is covered by the `force-thumb2` mutants (clear the AL
  nibble in the main exec section, then inject T8/T11/T20/T24 encodings; the forced image yields
  T8 ~1200, T11 ~800, T20 ~30, T24 ~100 references) and ARM mode by natural images and
  `force-arm`; mixed-mode pairs (natural vs forced) are tested in both directions.
- No unstable sorts on the ARM path can tie: rel32 location tables and abs32 locations are sorts
  of distinct integers (equal elements are indistinguishable), exec headers / reloc dims keep the
  4a behavior. The 4a `std_sort` for `SortByDestination` covers the one order-sensitive sort, and
  all ARM cases came out byte-identical with no new fix needed.
- The mixer fallback (`ArmCopyDisp` fails, e.g. BL whose displacement is not 4-aligned into a
  BLX) writes the plain new bytes; the C++ rate-limited warning is not ported.

Quirks / deviations:
- `generate_raw_delta` returns `Err` (instead of C++ `reference_mixers.at()` aborting) if the type
  has no map entry, and when a mixed reference is shorter than `width` or straddles the
  equivalence (C++ only `DCHECK`s).
- Rust writers are an enum (`ReferenceWriter`) and mixers `Box<dyn ReferenceMixer + '_>`.
- `Rel32Finder` / `Abs32GapFinder` use image offsets instead of iterators, as in 4a/4b.
- C++ `disassembler_elf_unittest.cc` has no ARM-specific tests; ARM unit tests are new
  (`disasm/elf_arm.rs`): `QuickDetect` for ARM headers, synthetic AArch32 (ARM mode and Thumb2
  mode) and AArch64 ELFs (groups, readers, writers, mixers, detection), the Thumb2 density
  threshold (0.4, strict `<`; misaligned address/size forces Thumb2) and truncation / bit-flip
  fuzzing (never panics).

Oracle tests (`crates/zucchini-oracle/tests/elf.rs`, skipped when `ZUCCHINI_ELF_TESTDATA` is
unset); the whole file (14 tests) takes ~75 s in the dev profile, run in parallel:

| test | result |
| --- | --- |
| `arm_default_gen_pairs_byte_identical` (a64 coreutils/coreutils-full/hello, a32 coreutils/sed/grep; 10 directed pairs) | 10/10 byte-identical |
| `arm_default_gen_mutants_byte_identical` (flips, injected BL/B/B.cond/CBZ/CBNZ/TBZ/TBNZ/ADRP, ARM B/BL/BLX + Thumb2 T8/T11/T20/T24, block moves, reloc flips, force-arm, force-thumb2; both directions on small pairs) | 27/27 byte-identical |
| `arm_default_gen_composites_byte_identical` (a32+i686+PE, PE+a64+x64, a32+a64, x64+a32, ARM in random data, ARM vs random, trailing data, truncated, a32 vs a64 vs x64) | 17/17 byte-identical |
| `cpp_default_gen_rust_apply_arm_mutants` | 10 C++ patches applied by Rust to exactly `new` |
| `hostile_arm_elf_patches_agree` (450 corrupted patches, new CRC repaired) | Rust and C++ agree in all cases (314 ok, 126 err, 0 C++ crashes) |
| `hostile_arm_elf_old_images_agree` (240 corrupted old images, CRC repaired) | agree in all cases (8 ok, 232 err) |
| `arm_elements_detected_and_rel32_types_covered` | patches contain `EA32` / `EA64`; every rel32 address type occurs |
| `arm_exec_section_modes` | reports section modes; forced ARM / Thumb2 classification checked |

As in 4a, every case also checks that C++ applies the Rust patch, Rust applies both patches, and
`generate_patch == generate_patch_unchecked`. Timing (dev profile): ~0.7 s Rust vs ~0.8 s C++ for
the a64 / a32 coreutils pairs, ~2.7 s vs 3.3 s for a32 sed -> coreutils.
