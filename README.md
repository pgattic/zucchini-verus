# zucchini-verus

A Rust reimplementation of Chromium's [Zucchini](https://chromium.googlesource.com/chromium/src/+/main/components/zucchini/)
binary patcher, with [Verus](https://github.com/verus-lang/verus) proofs that patch application is correct.

This is an independent reimplementation. It is not affiliated with, endorsed by or supported by Google or
the Chromium project. "Chromium" and "Zucchini" refer to the original C++ implementation, used here as the
reference for behaviour and patch format compatibility.

For a one-page summary of what is proven, how it is tested against C++ and what we found, see
[`docs/OVERVIEW.md`](docs/OVERVIEW.md).

## Status

Feature-complete with C++ Zucchini (patch format 2.0):

- All executable formats: Win32 PE (x86, x64), ELF (x86, x64, AArch32, AArch64), DEX and ZTF. DEX and ZTF are
  opt-in (`-dex`, `-ztf`, `-all-formats`), matching Chrome's official builds, which leave them out.
- Patch generation (raw and executable-aware, including `-impose` and `-start-scan-at`) is byte-identical to
  C++ on every tested input.
- All C++ CLI commands: `-gen`, `-apply`, `-verify`, `-read`, `-detect`, `-match`, `-crc32`, `-suffix-array`.
- Like the C++ tool, a patch involving an empty old or new file is generated but cannot be parsed back
  (elements with zero length are rejected).

## What is proven

Patch application (`zucchini::apply`, hence `zucchini -apply`) runs the Verus-verified applier in
`crates/zucchini-verified` for every patch. For any old file and any patch:

- **T1 Totality.** No panic, no arithmetic overflow, no out-of-bounds access, and termination. This covers
  every disassembler used by apply (PE, ELF, ARM, DEX, ZTF), each re-implemented in Verus.
- **T2 Integrity.** A successful result has exactly the size and CRC32 named in the patch header.
- **T3 Functional correctness.** The result and failure status equal the specification `apply_spec`, which
  transliterates C++ `ApplyBuffer` / `ApplyReferencesCorrection`.
- **T4 Certified, total generation.** For non-empty inputs of at most 4 GiB, `zucchini::generate_patch*`
  (hence `zucchini -gen`) always returns a patch satisfying `apply_spec(old, patch) == Ok(new)`. The
  unverified generator's candidate is checked with the verified applier; if it does not reproduce `new`,
  or the generator returns an error or panics, a proven literal patch is returned instead. Only
  non-termination or out-of-memory in the generator can prevent a result.
- **Round trip.** `certify::roundtrip` combines T3 and T4 as one verified function: for all such `old`,
  `new` and any untrusted candidate, `apply(old, certified patch) == Ok(new)`. See
  [`docs/PHASE11.md`](docs/PHASE11.md).

Not proven: which references a disassembler finds, and the generator's heuristics. Both are checked by
differential tests against C++ (below). For executable elements `apply_spec` refers to the disassemblers
through uninterpreted spec functions (`dm_parse`, `dm_groups`, `dm_read`, `dm_write` in `disasm_model.rs`).

Trusted base:

- Verus with Z3, rustc and std, and vstd.
- A 64-bit target: the verified crate declares `global size_of usize == 8`, and a `const` assertion makes
  32-bit builds fail to compile.
- `crates/zucchini-verified/src/disasm_link.rs`: four one-line `external_body` methods assuming the verified
  disassembler code is deterministic. `grep -rlE "assume|admit|external_body|no_decreases" crates/zucchini-verified/src`
  must list only that file (CI checks this).
- Status-code mapping and file I/O in `crates/zucchini` and the CLI.
- Out-of-memory is not covered.

Details per phase: [`docs/PHASE1.md`](docs/PHASE1.md) (apply core), [`PHASE2.md`](docs/PHASE2.md) (T4),
[`PHASE5.md`](docs/PHASE5.md) (executable patches), [`PHASE6.md`](docs/PHASE6.md) to [`PHASE8.md`](docs/PHASE8.md)
(PE and ELF disassemblers, routing), [`PHASE10.md`](docs/PHASE10.md) (DEX, ZTF). Porting rules and C++
semantics that must be preserved: [`docs/PORTING.md`](docs/PORTING.md); Verus conventions: [`docs/VERUS.md`](docs/VERUS.md).

## Build and test

The toolchain comes from the Nix flake; run everything through the dev shell:

    nix develop -c cargo build
    nix develop -c cargo test --workspace
    nix develop -c cargo clippy --workspace --all-targets
    nix develop -c cargo verus verify -p zucchini-verified   # Verus proofs

CI (`.github/workflows/ci.yml`) runs the trusted-base check, the Verus proofs, clippy and the full test suite.

## CLI

    zucchini -gen <old_file> <new_file> <patch_file> [-raw] [-keep] [-start-scan-at=#] [-impose=#+#=#+#,#+#=#+#,...]  [-dex] [-ztf] [-all-formats] [-threads=#]
    zucchini -apply <old_file> <patch_file> <new_file> [-keep]
    zucchini -verify <patch_file>
    zucchini -read <exe> [-dump] [-dex] [-ztf] [-all-formats]
    zucchini -detect <archive_file> [-start-scan-at=#]  [-dex] [-ztf] [-all-formats]
    zucchini -match <old_file> <new_file> [-start-scan-at=#] [-impose=#+#=#+#,#+#=#+#,...]  [-dex] [-ztf] [-all-formats]
    zucchini -crc32 <file>
    zucchini -suffix-array <file>

Exactly one command switch is required; usage text, argument counts and exit codes follow `main_utils.cc`.
`-impose=<old_off>+<old_size>=<new_off>+<new_size>,...` imposes element matches (invalid specs fall back to a raw
patch, as in C++); `-start-scan-at=<n>` starts element detection at offset n (ignored with `-raw`/`-impose`).
`-read` prints per-reference-type statistics (`-dump`: every location/target pair), `-detect` the regions and types
of the executables found in a file, `-match` the element matches (with the heuristic matcher's diagnostics, or the
`-impose=` string that reproduces them), `-suffix-array` only builds the suffix array (a benchmark). Their output
text matches the C++ tools. `CRC32:` is printed with uppercase hex digits.

`-dex`, `-ztf` and `-all-formats` are Rust-specific (C++ fixes the formats at compile time with `ENABLE_DEX` /
`ENABLE_ZTF`): they enable detection of DEX / ZTF elements in `-gen`, `-read`, `-detect` and `-match`. The default
(PE + ELF only) is what the stock build does. `-apply` needs no switch: the verified applier handles every
format. Library: `zucchini::Formats { dex, ztf }`, `GenerateOptions::formats`.

`-threads=<n>` (Rust-specific, `-gen` only) bounds the worker threads that generate independent elements and raw gaps in
parallel (default: all cores; `-threads=1` spawns none). The patch bytes do not depend on it. Library:
`GenerateOptions::threads`.

`-keep` behaves as in C++ for `-gen` and `-apply`: the output file is created (truncated) before the inputs are read
and removed again if the command fails after the output was mapped, unless `-keep` is given (then a failed `-apply`
leaves a zero-filled file of the patch's new size). Failures before that point (unreadable or empty input, malformed
patch, generation failure) leave the empty output file behind, as C++ does. Empty files cannot be mapped by C++ and are
read errors here too. The exit code is the Zucchini status code (0 on success, 1 invalid parameters, 2 file read error,
3 file write error, 4 patch read error, 5 patch write error, 6 invalid old image, 7 invalid new image, 10 fatal); a failure other than
invalid parameters also prints `Failed with code N` on stderr. Details: `docs/PHASE9.md`.

## Differential testing

`crates/zucchini-oracle` (not published, not a dependency of the core crate) builds stock
Chromium Zucchini C++ through the crates.io crate `zucchini-sys` (=0.1.1, no optional
features, so no patched sources) and exposes `cpp_generate` / `cpp_apply`. The dev shell
provides clang (C++23) and sets `ZUCCHINI_SYS_FROM_SOURCE=1`; the first build of the oracle
compiles the C++ and takes a few minutes.

    nix develop -c cargo test -p zucchini-oracle

Over ~150 random old/new pairs (mutated copies, unrelated data, up to 256 KiB) plus the
`setup*.exe` / `chrome64_*.exe` testdata, the tests check: Rust raw gen -> C++ apply, C++ raw
gen -> Rust apply, Rust raw patch bytes == C++ raw patch bytes, and Rust vs C++ apply on
thousands of randomly corrupted patches (same success/failure, same status code, same output;
C++ runs in a separate worker process). Default (non-raw) gen is tested on the PE testdata,
mutated PE variants and composite inputs: Rust default gen vs C++ default gen (byte-identical),
C++ and Rust apply of the Rust patch, and C++ default gen -> Rust apply. The same runs on real
ELF binaries for x86, x86_64, aarch64 and armv7l (`ZUCCHINI_ELF_TESTDATA`, skipped when unset):
default gen is byte-identical on 100 pairs, mutants and composites (including forced Thumb2 and
ARM mode), plus hostile ELF patches and old images. `-impose` and `-start-scan-at` are tested
the same way.

`crates/zucchini-sys-all` + `crates/zucchini-oracle-all` build the same C++ with DEX and ZTF
enabled (a different package, `links` key and static library name, in separate test binaries because the C symbols
are identical). The flake fetches the official `zucchini-sys-0.1.1.crate` (fixed-output, crates.io checksum) and exports
its `chromium/` tree as `ZUCCHINI_SYS_ALL_CHROMIUM_DIR`; it also provides `ZUCCHINI_DEX_TESTDATA` (smali-assembled
and real-world DEX files). See `docs/PHASE10.md`.

    nix develop -c cargo test -p zucchini-oracle-all

## License

BSD-3-Clause, see [`LICENSE`](LICENSE). This is a port of Chromium code, which is BSD-3-Clause licensed; the
Chromium copyright notice is kept in `LICENSE`. The C++ reference used for porting and testing is not stored in this
repository: it is the Chromium tree bundled in `zucchini-sys` 0.1.1, fetched and checksum-pinned by `flake.nix`, exposed as
`$ZUCCHINI_REFERENCE_DIR` and symlinked at `reference/chromium-zucchini/` by the dev shell. It keeps its original license.

Test fixtures that are not part of this repository (Linux binaries from nixpkgs, Android apps from F-Droid) are
downloaded by `flake.nix` at development time and keep their own licenses.
