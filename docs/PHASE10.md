# Phase 10: DEX and ZTF

## Background

Chromium compiles `disassembler_dex.cc` / `disassembler_ztf.cc` into every build and gates them
with `buildflags.h` (`components/zucchini/BUILD.gn`):

- `ENABLE_DEX = !(is_win && is_official_build)`: on everywhere except official Windows builds.
- `ENABLE_ZTF = !is_official_build`: on only in developer builds.
- `ENABLE_ELF = ENABLE_WIN = true`.

Detection decides which element types a *generated* patch contains, so a patch generated with
DEX/ZTF on may contain elements a Windows-official C++ applier rejects. The Rust port therefore
makes formats a **runtime** option of generation (detection), defaulting to the Windows-official
set (WIN + ELF), which is also what the stock oracle (`zucchini-sys` 0.1.1) builds. Apply accepts
every type the port supports (a superset is harmless).

## Oracle with all formats

`zucchini-sys` 0.1.1 hard-codes the flags in `shim/components/zucchini/buildflags.h`. A second
oracle builds the same C++ with all four flags on:

- `crates/zucchini-sys-all`: a minimal copy of `zucchini-sys` (build.rs, shim, patches, src; not
  the `chromium/` tree) with `buildflags.h` set to all-on, a different package name and `links`
  key. Its build reads the Chromium sources from the official crate tarball, which the flake
  fetches by its crates.io checksum (`26631e07...` in Cargo.lock) and exposes via an env var.
- `crates/zucchini-oracle-all`: wrappers like `zucchini-oracle` (separate crate so the two C++
  copies never link into one binary).

## Stages

- **10a.** Oracle-all, DEX/ZTF fixtures in the flake, runtime format option
  (`Formats { dex, ztf }` through element detection, `GenerateOptions`, CLI), baseline
  tests (all-on oracle vs Rust with dex+ztf on, on existing PE/ELF corpora).
- **10b.** ZTF port (`type_ztf.h`, `disassembler_ztf.{h,cc}`), unverified first, oracle-checked.
- **10c.** DEX port (`type_dex.h`, `disassembler_dex.{h,cc}`), unverified first, oracle-checked.
- **10d.** Verus re-implementations of ZTF and DEX (T1), wired into the verified dispatcher
  (`dispatch.rs`), as in Phases 6-7.

## 10a status: done

### Runtime formats API (for 10b / 10c)

`crates/zucchini/src/element_detection.rs`:

```rust
pub struct Formats { pub dex: bool, pub ztf: bool }   // Default = both false; Formats::ALL
pub fn make_disassembler_without_fallback_with(image, formats) -> Option<Disassembler>
pub fn detect_element_from_disassembler_with(image, formats) -> Option<Element>
```

The old `make_disassembler_without_fallback` / `detect_element_from_disassembler` are the default-formats
versions. WIN and ELF are always on. Also: `zucchini::Formats` (re-export), `GenerateOptions::formats`,
`gen::generate_buffer_with_formats`, `tools::read_references_with`; `tools::detect_all` / `match_all` read
`options.formats`. CLI (Rust-specific, documented in the README): `-dex`, `-ztf`, `-all-formats` on `-gen`,
`-read`, `-detect`, `-match`.

Detection order (C++): Win32 x86, x64, ELF x86, x64, AArch32, AArch64, **DEX, ZTF**.

**Hook points to fill in** (all marked `HOOK (stage 10x)`):

| Where | Stage | What |
| --- | --- | --- |
| `element_detection.rs` `fn detect_dex(image, min_program_size) -> Option<(ExecutableType, usize)>` | 10c | stub returning `None`; return `(ExecutableType::Dex, size)` after QuickDetect + parse + `size >= min` |
| `element_detection.rs` `fn detect_ztf(...)` | 10b | same for `ExecutableType::Ztf` |
| `disasm/mod.rs` `Disassembler::make` | 10b/10c | commented arms; `Dex \| Ztf => None` today. Add enum variants + every `match self` arm (`size`, `exe_type`, `reference_groups`, `make_writer`, ...), and `tools::exe_type_string` |
| `crates/zucchini/src/element_detection.rs` test `formats_tests::stub_hooks_detect_nothing` | 10b/10c | asserts the stubs are inert; delete/adjust when wiring in |

`Disassembler::make` (apply and generation of an already detected element) ignores `Formats`: apply accepts
every supported type. Only detection is gated. Default behaviour is unchanged (all existing tests pass).

### Oracle with all formats

- `crates/zucchini-sys-all`: copy of `zucchini-sys` 0.1.1 minus `chromium/`, the `prebuilt` feature, the optional
  speed patches (only `libstdcxx-span.patch` remains) and the lib-dir/export env vars. `shim/components/zucchini/buildflags.h`
  has all four flags = 1 (header comment explains). `links = "zucchini_all"`, static lib `libzucchini_all.a`, crate
  `zucchini_sys_all`. build.rs reads the Chromium tree from `ZUCCHINI_SYS_ALL_CHROMIUM_DIR` (then
  `ZUCCHINI_SYS_CHROMIUM_DIR`) and fails with a clear message if neither is set. `cargo build` outside the dev shell
  therefore fails for this crate (and the workspace) by design.
- `flake.nix`: `zucchiniSysCrate = fetchurl https://static.crates.io/crates/zucchini-sys/zucchini-sys-0.1.1.crate`
  with sha256 = the Cargo.lock checksum `26631e07...`; unpacked into `zucchiniSysSrc`; the devShell exports
  `ZUCCHINI_SYS_ALL_CHROMIUM_DIR=<src>/zucchini-sys-0.1.1/chromium`.
- `crates/zucchini-oracle-all`: `cpp_generate`, `cpp_generate_with`, `cpp_apply`, `cpp_apply_limited`, bin
  `cpp-apply-worker` (for 10b/10c hostile tests), same API as `zucchini-oracle`. Never depend on both oracle
  crates from one package: both archives define `zucc_*` and the Chromium symbols (the two crates are separate
  packages with separate test binaries, `cargo test --workspace` builds them independently; verified no link clash).
- Tests `crates/zucchini-oracle-all/tests/baseline.rs`: Rust gen with every `Formats` combination is byte-identical to
  all-on C++ on PE pairs (setup, chrome64), PE raw/start-scan-at, ELF pairs (x86_64, aarch64, i686, armv7l), cross apply
  both ways; DEX fixtures round-trip through the all-on C++; `all_on_oracle_detects_dex` proves the flags are effective
  (all-on patch for a real DEX pair differs from the PE+ELF-only Rust one). Since `zucchini-oracle` already pins
  Rust(default) == stock C++, the chain stock == Rust == all-on holds for inputs without DEX/ZTF (the two C++ builds
  cannot be compared in one process).

### Fixtures (`ZUCCHINI_DEX_TESTDATA`, `dexTestdata` in flake.nix)

Layout: `smali/<name>.dex` and `real/<app>_<versioncode>.dex`.

- `smali/{all,const-method-handle-min,const-method-type-min,invoke-custom-min,invoke-polymorphic}.dex`:
  Chromium's `reference/chromium-zucchini/testdata/*.smali`, assembled at fixture-build time by `apktool b` (apktool 3.0.3
  bundles smali 3.0.9; the jar has no standalone smali CLI, so each .smali is built as a one-file apktool project with
  `minSdkVersion: 28`, then `classes.dex` is unzipped). All come out as DEX version 039 (2572, 632, 540, 1400, 1136 bytes).
  The derivation runs java (JRE comes from nixpkgs' apktool wrapper); this is a fixture derivation only.
- `real/`: `classes.dex` of F-Droid APKs, fetched by fixed URL + sha256 (the fetched APK is the fixed-output derivation, the
  extraction is a separate derivation):

| file | source (all `https://f-droid.org/repo/<id>_<code>.apk`) | APK sha256 | dex size | license |
| --- | --- | --- | --- | --- |
| `org.billthefarmer.diary_1103.dex` | org.billthefarmer.diary 1103 | `2f0df919...bd75` | 272080 | GPL-3.0 (Diary, billthefarmer) |
| `org.billthefarmer.diary_1104.dex` | org.billthefarmer.diary 1104 | `b0266ba5...be6b` | 271840 | GPL-3.0 |
| `org.billthefarmer.diary_1105.dex` | org.billthefarmer.diary 1105 | `979e8cd8...93ef` | 271904 | GPL-3.0 |
| `de.markusfisch.android.binaryeye_181.dex` | de.markusfisch.android.binaryeye 181 (1.75.6) | `fd1e1e5a...c2ce` | 2977708 | MIT (Binary Eye, Markus Fisch) |
| `de.markusfisch.android.binaryeye_182.dex` | de.markusfisch.android.binaryeye 182 (1.75.7) | `6dd37373...cd3f` | 2976948 | MIT |

  Natural pairs: diary 1103->1104, 1104->1105 (270 KB each), binaryeye 181->182 (3 MB). (Licenses as listed in F-Droid
  metadata; only used as test data, not redistributed in the repo.) Full hashes are in `flake.nix`.
- ZTF: no external fixtures; 10b synthesizes.

Tests skip with a printed note when `ZUCCHINI_DEX_TESTDATA` is unset.

## 10c status: DEX port as standalone modules (done, not wired)

Files: `crates/zucchini/src/disasm/type_dex.rs` (`type_dex.h`: type codes, struct sizes / offsets,
`BYTE_CODE` table + `OPCODE_TABLE`, `MapItem`), `disasm/dex.rs` (`disassembler_dex.{h,cc}`),
`disasm/dex/tests.rs` (`disassembler_dex_unittest.cc` + synthetic-DEX tests). Only `pub mod dex;` and
`pub mod type_dex;` were added to `disasm/mod.rs`. NOT yet wired into `Disassembler`,
`element_detection.rs`, or gen (10a owns those hook points).

### API for wiring (`DisassemblerDex`)
- `DisassemblerDex::quick_detect(image) -> bool` (`ReadDexHeader`), `parse(image) -> Option<Self>`
  (copies the image shrunk to header `file_size`), `size()` (= `file_size`, so apply's size check
  rejects a DEX with trailing bytes, like C++), `exe_type()` = `ExecutableType::Dex`,
  `num_equivalence_iterations()` = 4, `exe_type_string()` = `"DEX (version N)"`.
- `reference_groups() -> Vec<ReferenceTypeTraits>`: 42 groups, element `i` has `type_tag == i`,
  pool tags non-decreasing (17 pools, `dex::pool::*`; types in `dex::ref_type::*`). Works on
  `DisassemblerDex::default()` too (the unit test does).
- `try_read_references(tag, lo, hi) -> Result<Vec<Reference>, Error>` (`&mut self` for symmetry;
  `Err` only for an unknown tag), `read_references` lossy wrapper.
- `make_writer(tag) -> DexWriter` with `put_next(&mut [u8], Reference) -> Result<(), Error>`.
  `DexWriter` owns copies of the map items (no borrow); stateless. The enum needs a new
  `ReferenceWriter::Dex(DexWriter)` variant (in `win32.rs`) or an equivalent.
- No mixers (`make_mixer` -> `None`).
- Element detection: after Win32/ELF, before ZTF: `quick_detect` then `parse` and `size() >= kMinProgramSize` (`MakeDisassemblerWithoutFallback`).

### Reference types (type tag: name, width, pool)
| tag | type | width | pool |
| --- | --- | --- | --- |
| 0-4 | TypeIdToDescriptorStringId, ProtoIdToShortyStringId, FieldIdToNameStringId, MethodIdToNameStringId, ClassDefToSourceFileStringId | 4 | 0 StringId |
| 5, 6 | CodeToStringId16, CodeToStringId32 | 2, 4 | 0 |
| 7 | ProtoIdToReturnTypeId | 4 | 1 TypeId |
| 8-10 | FieldIdToClassTypeId, FieldIdToTypeId, MethodIdToClassTypeId | 2 | 1 |
| 11, 12 | ClassDefToClassTypeId, ClassDefToSuperClassTypeId | 4 | 1 |
| 13, 14 | TypeListToTypeId, CodeToTypeId | 2 | 1 |
| 15, 16 | CodeToProtoId, MethodIdToProtoId | 2 | 2 ProtoId |
| 17, 18 | CodeToFieldId, MethodHandleToFieldId | 2 | 3 FieldId |
| 19 | AnnotationsDirectoryToFieldId | 4 | 3 |
| 20, 21 | CodeToMethodId, MethodHandleToMethodId | 2 | 4 MethodId |
| 22, 23 | AnnotationsDirectoryToMethodId, ...ToParameterMethodId | 4 | 4 |
| 24 | CodeToCallSiteId | 2 | 5 CallSiteId |
| 25 | CodeToMethodHandle | 2 | 6 MethodHandle |
| 26, 27 | ProtoIdToParametersTypeList, ClassDefToInterfacesTypeList | 4 | 7 TypeList |
| 28 | AnnotationsDirectoryToParameterAnnotationSetRef | 4 | 8 AnnotationSetRefList |
| 29-32 | AnnotationSetRefListToAnnotationSet, AnnotationsDirectoryTo{Class,Field,Method}AnnotationSet | 4 | 9 AnnotationSet |
| 33 | ClassDefToClassData | 4 | 10 ClassData |
| 34, 35, 36 | CodeToRelCode8 / 16 / 32 | 1, 2, 4 | 11 Code |
| 37 | StringIdToStringData | 4 | 12 StringData |
| 38 | AnnotationSetToAnnotation | 4 | 13 Annotation |
| 39 | ClassDefToStaticValuesEncodedArray | 4 | 14 EncodedArray |
| 40 | ClassDefToAnnotationDirectory | 4 | 15 AnnotationsDirectory |
| 41 | CallSiteIdToCallSite | 4 | 16 CallSite |

Writers: index types (pools 0-6 except abs-offset ones) write the target's item index as u16 / u32
(`WriteTargetIndex`); pools 7-10, 12-16 write the absolute u32 target; types 34-36 write
`(target - location) / 2 + 1` as i8 / i16 / i32.

### Quirks preserved
- `Parse` needs a valid header (`d e x \n`, 3 ASCII digits, `\0`; version 35/37/38/39; `file_size` in
  `[112, image.len()]`; `map_off >= 112`), then `0 < map list size <= 21` items that fit, each item
  `covers_array(offset, size, base_size)` with the `GetItemBaseSize` table (unknown types: 1), each
  type at most once. Absent map items are all-zero (offset 0 = "empty" for the item readers).
  Type lists / annotation sets / set-ref lists (`ParseItemOffsets`, 4-aligned jagged `N T...`),
  annotations directories (`AF*M*P*`) and code items must parse; at least one code item is required.
- Code item skipping: 4-byte alignment, `insns_size * 2` skip, padding + tries only if `tries_size > 0`,
  uleb128/sleb128 limited to 5 bytes (5th byte's high bits dropped; failure leaves the cursor),
  `abs(INT_MIN)` becomes a huge `size_t` (rejected by the remaining-bytes check).
- `Instruction::opcode` in filters is the *table entry's first opcode* (`0x52` = all iget/iput, `0x60` =
  sget/sput, `0x6E`/`0x74` invoke families, `0x32`/`0x38` if-test/testz, ...). Unknown opcodes stop the
  parser for that code item; 31t payload offsets must be `>= layout` units and `< remaining units`,
  and lower the instruction/payload boundary.
- `ItemReferenceReader` skips targets 0 and 0xFFFFFFFF and *stops* at an invalid target;
  `CachedItemListReferenceReader` skips only 0 (so `0xFFFFFFFF` field/method indices ARE emitted as
  references) and stops at an invalid target; `InstructionReferenceReader` skips an invalid target and
  continues. Readers filter by reference start in `[lo, hi)` (atomicity assumption, no width check).
- MethodHandle readers pass the item start to the mapper (`mapper_wants_item`); items whose handle type
  is not in the field (0-3) / method (4-8) range yield the 0xFFFFFFFF sentinel (skipped), types >= 9
  are invalid (stop).
- rel8/rel16 targets are `location + (delta - 1) * 2` in wrapping u32 (no bounds check, may point
  anywhere); rel32 uses i64, must fit u32 and be `< kOffsetBound`, else invalid.
- `ReadTargetIndex` / `ReadTargetOffset32` use the shrunk image size for bounds.
- `WriteTargetIndex`: index `>= map.size` is silently ignored (C++ logs); an index that does not fit
  u16 (C++ `checked_cast` abort) is `Err`; `target - map.offset` wraps in u32. Rel writers silently
  ignore a delta that does not fit (C++ `CheckedNumeric` invalid); odd byte diffs only hit a C++
  `DCHECK` and are not rejected here. Any write outside the image is `Err`.
- Sorting: none. The sorted offset lists are built in image order (never sorted) and searched with the
  exact libstdc++ `upper_bound` loop (`std_partition_point`), so unsorted/malformed input behaves as C++.
- Differences: readers are eager (identical sequence); `InstructionParser` clamps the insns range to the
  image instead of C++ UB; reads outside the image (impossible after Parse) map to "invalid target".

### Tests
`disasm/dex/tests.rs`: `ReferenceGroups` (ported), opcode table gaps/variants, leb128, a synthetic DEX
(every header/pool kind except call sites and string16) with exact per-type reference counts and some
exact locations/targets, sub-range reads, read-then-write-back round trip (identical bytes), writer
semantics, header rejections, truncation (every prefix) and bit-flip fuzzing (12000 images) that must
not panic, and `ZUCCHINI_DEX_TESTDATA` (recursive scan: parse, round trip, counts printed; skipped with a
note when the variable is unset, as it was when 10c was written).

Unfinished for 10c: wiring (`Disassembler::Dex`, `ReferenceWriter` variant, `element_detection`,
`make`), oracle comparison against `zucchini-sys-all` (reference sets must match C++ on the real
fixtures; no real DEX file has been parsed yet).

## 10c wiring + oracle stage: done (DEX)

### Wiring
`Disassembler::Dex(DisassemblerDex)` (all `match self` arms: `size`, `exe_type`, `num_equivalence_iterations`,
`reference_groups`, `try_read_references`, `make_writer`; no mixer), `Disassembler::make` arm for `ExecutableType::Dex`,
`ReferenceWriter::Dex(DexWriter)` (in `disasm/win32.rs`), `tools::exe_type_string` (`"DEX (version N)"`),
`element_detection::detect_dex` (QuickDetect + parse + `size >= MIN_PROGRAM_SIZE`, after ELF, before ZTF). The 10a stub
test became `dex_like_header_not_detected`. Gen needed no change: ImageIndex, reference-aware raw delta and the
label iterations (`num_equivalence_iterations = 4`) are generic over `Disassembler`.
Apply: `zucchini::apply` (verified dispatcher) returns `Fatal` on patches with DEX elements until 10d;
`generate_patch_with` with `formats.dex` falls back to the literal patch when a DEX element is generated (certify rejects).
`apply_unverified` / `apply_buffer_unverified` apply DEX through `Disassembler::make`.

### Oracle results (`crates/zucchini-oracle-all/tests/dex.rs`, Rust gen with `formats.dex` vs all-on C++ gen)
| case | result |
| --- | --- |
| real pairs: diary 1103->1104, 1104->1105, 1105->1103, binaryeye 181->182, 182->181 | 5/5 byte-identical |
| diary all ordered pairs | 6/6 |
| smali fixtures all ordered pairs (20) + smali<->diary1104 (10) | 30/30 |
| mutants (code flips, string edits, index changes, block moves, random flips, appended data) of diary and smali->diary, both directions, + 3 binaryeye | 27/27 |
| composites (DEX+PE, PE+DEX, DEX+DEX, DEX+PE+ELF, ELF+DEX+PE, ..., DEX in random data, truncated, trailing) | 22/22 |
| cross apply | C++ applies every Rust patch and unverified Rust applies every C++ patch to exactly `new`; 6 C++ patches of mutants too |
| hostile corrupted patches (900, 3 bases) | unverified Rust never panics; agrees with C++ on status and output (477 both ok, 337 both err, 0 disagreement) |
| hostile corrupted old images (900) | same (175 ok / 725 err, 0 disagreement) |
| default formats (dex off) on DEX inputs | equals C++ `-raw` patch (checked on diary pair and smali pair) |

### Fixes made to the DEX port
None were needed: the 10c port matched C++ on every case on the first run.

### Perf (debug profile `cargo test`, binaryeye 181->182, 2.98 MB)
Rust 8.2 s vs C++ 10.9 s (the C++ library is built with the crate's own optimization flags; the Rust side is an
unoptimized build, so it is likely faster in release).

## 10b status: ZTF port and oracle stage (done)

Files: `crates/zucchini/src/disasm/type_ztf.rs` (`type_ztf.h`: `LineCol`, `DeltaLineCol`, `kMaxDimValue`, the
int16-truncating `+`/`-`), `disasm/ztf.rs` (`disassembler_ztf.{h,cc}`: `ZtfTranslator`, `ZtfParser`, `ZtfWriter`,
`DisassemblerZtf`), `disasm/ztf/tests.rs` (`disassembler_ztf_unittest.cc`, all 8 cases with the same fixtures and
expected reference sets, plus size-bound, footer/header overlap and writer edge tests). Wiring: `Disassembler::Ztf`,
`ReferenceWriter::Ztf(ZtfWriter)` (owns a clone of the translator, <= 1000 offsets), `Disassembler::make`,
`element_detection::detect_ztf` (after DEX; `quick_detect`, `parse`, `size() >= kMinProgramSize`),
`tools::exe_type_string` ("Zucchini Text Format"). The 10a stub test was already replaced by the DEX stage.

### Reference types
24 groups, tag `pool * 6 + (rel ? 3 : 0) + digits - 1`, pool tag = pool (Angles `<>` 0, Braces `{}` 1, Brackets `[]` 2,
Parentheses `()` 3); widths: abs `2*digits + 3` (5, 7, 9), rel `2*digits + 5` (7, 9, 11). Abs form
`<open>LLL,CCC<close>` (1-based, `digits` digits each); rel form `<open>[+-]LLL,[+-]CCC<close>` (delta from the line/col of
the `<open>` byte; `-0` / `-00` rejected). `num_equivalence_iterations` = 2, version 1.

### Quirks preserved
- Header `ZTxt` plus a total length of at least 9 for `QuickDetect`; `Parse` finds the *first* `txTZ\n` scanning from
  offset 0 (header and footer may overlap: `ZTxtxTZ\nX` parses with size 8) and shrinks to it; trailing bytes are not part
  of the element (so `apply` requires element size == `size()`).
- `Init` fails when a line is >= 1000 bytes including `\n`, or when there would be more than 999 newlines (998 body lines
  + footer line is the maximum). No `\r` checks: CRLF text is accepted.
- Reader: scans every offset in `[lo, hi)`; a match whose target is invalid/out of the file advances by 1 (not by the width);
  a valid reference skips its width. Matching needs the full width inside `hi` (not `size()`), so references straddling `hi` are
  not seen. Relative targets use int16-truncating `LineCol + DeltaLineCol`.
- Writer: skipped silently when the target is invalid, a number does not fit the digit count (`abs(v) >= 10^digits`), the span
  runs past the image, or contains `\n` (the writer uses the translator of the *new* image, parsed before reference
  correction). Rel writes validate with `IsValid(location, delta)`. Digits are written zero padded, sign `+` for 0.
- Port differences (no panics): reader with `hi > size()` or unknown tag is `Err` (C++ CHECK / OOB), writer with
  `location + width` overflowing u32 is `Err`.

### Tests and results
`crates/zucchini-oracle-all/tests/ztf.rs` (own `Rng`, document model with line ids so references follow their target lines
through edits; text edits, line insertion/deletion, retargeting, retyping, CRLF, noise tokens like `<1,1`, `<<1,1>>`, `{ ,1}`,
digit limits 9/10, 99/100, 998/999 lines, line length 999/1000):
- `ztf_synthesized_pairs_identical`: 220 pairs of 3 to 700 lines, Rust gen (formats.ztf) byte-identical to all-on C++ gen on
  all; 186 contain a ZTF element; C++ applies the Rust patch, `apply_unverified` applies the C++ patch, both reproduce `new`.
- `ztf_all_reference_types_present`: a document with all 24 types (each read at least 22 times), 10 mutated pairs identical.
- `ztf_edge_documents`: identical, CRLF, LF<->CRLF, tiny docs, minimal 16 byte doc, limits above, ZTF <-> junk / empty,
  two docs back to back, trailing / leading data, early footer inside the text: all identical.
- `ztf_composites_identical`: 24 composites (ZTF embedded in random / zero / text filler, next to PE `setup` pair, ELF x86_64
  coreutils pair (1.7 MB), two ZTF docs): all identical (1 to 2 ZTF elements each).
- `ztf_generate_patch_with_falls_back_to_certified_raw`: `generate_patch_with(formats.ztf)` yields a patch without ZTF
  elements which the verified `apply` reproduces; default formats equal the C++ raw patch; verified `apply` of a ZTF patch
  is `Err` until 10d (asserted in `check_pair`).
- Hostile: 6000 bit-flipped / byte-changed C++ patches (12000 old-image corruptions) via `cpp-apply-worker`: Rust and C++ agree
  on status and output on every case (1695 / 304 both-ok, 1007 / 5696 both-err, no C++ crash).
Fixes needed: none, the port matched C++ on the first full run. (Mutation check: breaking the `-0` rule makes the pairs test fail.)

Unfinished for 10b: the Verus ZTF (10d) so verified `apply` / certified gen cover ZTF.
