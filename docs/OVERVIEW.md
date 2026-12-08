# zucchini-verus: overview

An independent Rust reimplementation of Chromium's Zucchini (patch format 2.0), with machine-checked
[Verus](https://github.com/verus-lang/verus) proofs for patch application. Written as part of master's coursework; not
affiliated with Google or the Chromium project.

## What it is

- **Apply** (`zucchini::apply`, `zucchini -apply`): verified in Verus (`crates/zucchini-verified`, ~18.7k lines
  including specs and proofs, 932 verified items, ~13 s to check). This includes re-implementations in Verus of
  every disassembler apply uses: Win32 PE (x86, x64), ELF (x86, x64, AArch32, AArch64), DEX and ZTF.
- **Generation** (`zucchini -gen`): an unverified, line-by-line port of the C++ generator (`crates/zucchini`),
  byte-identical to C++ on every input we have tested, wrapped in a verified certification step.
- **CLI**: all of `zucchini_main` (`-gen`, `-apply`, `-verify`, `-read`, `-detect`, `-match`, `-crc32`,
  `-suffix-array`, `-impose`, `-start-scan-at`, `-keep`), same output text and exit codes.

## What is proven

For any old file and any patch bytes (including corrupted or adversarial ones):

1. **Totality.** Apply never panics, never overflows, never reads or writes out of bounds, and terminates.
2. **Integrity.** A successful result has exactly the size and CRC32 named in the patch header.
3. **Functional correctness.** Apply's result, including which failure status it returns, equals a specification
   `apply_spec` written as a direct transliteration of `ApplyBuffer` / `ApplyReferencesCorrection`.
4. **Certified, total generation.** For any non-empty old and new file up to 4 GiB, `-gen` returns a patch `p`
   with `apply_spec(old, p) == Ok(new)`: the generator's candidate is checked with the verified applier, and a
   proven literal patch replaces it if it fails, errors or panics.

**Not proven:** which references a disassembler finds, and the generator's heuristics (how small patches are).
In `apply_spec` the disassemblers appear as uninterpreted functions; their implementations are proven total but
not proven to match C++. That is covered by differential testing.

**Trusted:** Verus/Z3, rustc, vstd; a 64-bit target (compile-time assertion); four one-line assumptions that the
verified disassembler code is deterministic (`disasm_link.rs`, checked in CI to be the only escape hatch);
status-code mapping and file I/O.

## How it is tested against C++

The test suite builds stock C++ Zucchini from source (via the `zucchini-sys` crate, plus a build with DEX/ZTF
enabled) and compares:

- patch bytes, Rust gen vs C++ gen: PE (`setup*.exe`, `chrome64_*.exe` testdata), real ELF binaries for x86,
  x86_64, aarch64 and armv7l, real-world DEX (F-Droid apps), smali testdata, ZTF, mutants and multi-element
  composites, `-impose` and `-start-scan-at`;
- cross application: C++ patches applied by Rust, Rust patches applied by C++;
- thousands of randomly corrupted patches and corrupted old images: same success/failure, same status code, same
  output (C++ runs in a separate worker process, since it can crash on some of them).

The Chromium unit tests for the ported modules are ported as Rust tests.

## Findings that may interest Zucchini maintainers

- **Generator/apply mismatch with imposed matches.** `ImposedMatchParser` keeps the user-imposed region size and
  takes only the type from detection. `GenerateExecutableElement` (`zucchini_gen.cc`) does not check that
  `disasm->size()` equals the element size, but `ApplyReferencesCorrection` (`zucchini_apply.cc`) does. Imposing
  e.g. `setup1.exe + padding + chrome64_1.exe` as one element makes C++ `-gen` succeed with a patch that its own
  `-apply` rejects (status 10). Still present on main (`e61791a7`); reported as [crbug.com/594466361](https://issues.chromium.org/issues/594466361). Our generator applies the same size check and
  falls back to a raw diff for that element (202 KB patch in that example, applies in C++ and Rust). See
  [`PORTING.md`](PORTING.md#deliberate-deviation-imposed-element-size-mismatch).
- **Undefined behaviour forced into the open.** Verus requires every arithmetic edge case to be handled
  explicitly, so the port had to define `std::abs(INT32_MIN)` in `CodeItemParser` and similar cases. Upstream
  fixed that one independently in `dbef94e7`; our behaviour matches the fixed version.
- **Upstream changes since our pin** (zucchini-sys 0.1.1, Chromium `32586b65`, up to main `e61791a7`) were
  reviewed; none changes observable behaviour on 64-bit builds. Table in
  [`PORTING.md`](PORTING.md#upstream-changes-after-the-pin).

## Performance

Release build, 4 cores, best of 5 (C++ is `zucchini-sys` with its default flags, not Chrome's official build, so
treat the comparison as indicative):

| Pair | C++ gen | Rust gen (certified) | C++ apply | Rust apply (verified) |
| --- | --- | --- | --- | --- |
| setup1 -> setup2 (PE) | 367 ms | 187 ms | 21 ms | 16 ms |
| chrome64_1 -> chrome64_2 (PE) | 399 ms | 213 ms | 18 ms | 14 ms |
| coreutils -> coreutils-full (x86_64 ELF) | 762 ms | 428 ms | 56 ms | 38 ms |
| Binary Eye 181 -> 182 (DEX) | 10.3 s | 3.5 s | 976 ms | 281 ms |

The generator gain comes from caching `EncodedView` projections once per reference instead of recomputing them on
every suffix-array character access (output unchanged). Details and memory figures in
[`PHASE13.md`](PHASE13.md).

## Where to look

- [`README.md`](../README.md): status, theorems, build and test commands, CLI.
- `crates/zucchini-verified/src/apply_spec.rs`: the specification apply is proven against.
- [`PHASE1.md`](PHASE1.md) to [`PHASE13.md`](PHASE13.md): how each part was built and verified.
- [`PORTING.md`](PORTING.md): C++ semantics the port preserves, and the one deliberate deviation.
