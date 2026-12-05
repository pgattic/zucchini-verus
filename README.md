# zucchini-verus

A Rust port of Chromium's [Zucchini](https://chromium.googlesource.com/chromium/src/+/main/components/zucchini/)
binary patcher, structured so the core library can later be verified with Verus.

This is an independent reimplementation. It is not affiliated with, endorsed by or supported by Google or
the Chromium project. "Chromium" and "Zucchini" refer to the original C++ implementation, used here as the
reference for behaviour and patch format compatibility.

## Status

Phase 0:

- Patch format 2.0 reader and writer (bit-exact with the C++ implementation).
- `apply` (old file + patch -> new file) with CRC32 checks.
- Raw patch generation (suffix-array based equivalence matching, no disassembly).
- Disassemblers: x86/x64 Windows PE (Phase 3) and ELF x86/x64/AArch32/AArch64 (Phase 4) are ported; DEX is ported and verified (opt-in with `-dex`, Phases 10c and 10d-DEX) and ZTF is ported and verified (opt-in with `-ztf`, Phases 10b and 10d-ZTF), so
  files containing only those are patched as raw data. ELF default gen is byte-identical to C++ on the real-binary fixtures for all four architectures, including ARM reference mixers (see `docs/PHASE4.md`).
- Non-raw `-gen` (`zucchini::generate_patch`) runs the C++ default pipeline (element
  detection, ensemble matching, reference-aware patches for PE and ELF images;
  byte-identical to C++ on the PE and ELF fixtures). Its result is certified with the
  verified apply (T4, below) and falls back to the literal patch if the candidate does
  not reproduce the new file. `-gen -raw` produces the certified raw patch.
- Like the C++ tool, a patch involving an empty old or new file is generated but
  cannot be parsed back (elements with zero length are rejected).

Patch application (`zucchini::apply`, hence `zucchini -apply`, for ALL patches including
executable elements) is formally verified with Verus: total with no panics or
overflow (T1), output has exactly the header's size and CRC (T2), and output and failure
status equal the specification `apply_spec` (T3), which transliterates
`ApplyReferencesCorrection`. See [`docs/PHASE1.md`](docs/PHASE1.md) and
[`docs/PHASE5.md`](docs/PHASE5.md).

Trust statement (Phase 5 baseline; PE and ELF are now verified, see below): the disassemblers (reference finding and writing) were NOT verified.
They sit behind the trait `zucchini_verified::disasm_model::Disasm`, whose methods are
specified against *uninterpreted* spec functions (`dm_parse`, `dm_groups`, `dm_read`,
`dm_write`). The only thing trusted about a disassembler is that each method is a
deterministic function of its arguments and of the (exe type, image) it was parsed from, and
that it does not panic; nothing about which references it finds. Raw (`NoOp`) patches do not
depend on any disassembler (their spec uses no uninterpreted function). Patch generation
(`zucchini::generate_patch` / `generate_raw_patch`, hence `zucchini -gen`) is certified: for
non-empty files, every patch it returns satisfies `apply_spec(old, patch) == Ok(new)` (T4),
whatever the unverified generator did. Because `apply_spec` is a function of the same
disassembler functions, a user applying the patch with the same (deterministic)
disassembler code gets exactly `new`. See [`docs/PHASE2.md`](docs/PHASE2.md).

The Windows PE disassembler (`Px86` / `Px64`, Phase 6, [`docs/PHASE6.md`](docs/PHASE6.md)) is the exception:
it is re-implemented in Verus (`crates/zucchini-verified/src/pe/`) and proven total (no panic, no overflow, all
indexing in bounds, terminating) for every input; `Disassembler::Win32X86 / Win32X64` use it for apply and for
gen. For PE elements only determinism and a platform assumption remain trusted: the verified crate declares
`global size_of usize == 8` (a 64-bit target), which Verus does not check, so a `const` assertion makes 32-bit
builds fail to compile. Which references the PE disassembler finds is not proven; it is checked by differential
tests against the unverified port (kept only as a test reference) and against C++ (byte-identical default gen).
The ELF disassemblers (`Ex86` / `Ex64` in Phase 7a, `EA32` / `EA64` in Phases 7b / 7c,
[`docs/PHASE7.md`](docs/PHASE7.md)) get the same treatment: `crates/zucchini-verified/src/elf/` (ELF header /
section / segment parsing, relocation sections, the `DisassemblerElf` base, `DisassemblerElfIntel`,
`DisassemblerElfArm` incl. the AArch32 Thumb2 heuristic) and `src/arm/` (ARM branch utilities, rel32 finders,
readers, writers and the reference mixer) are proven total, `Disassembler::ElfX86 / ElfX64 / ElfAArch32 /
ElfAArch64` use them for apply and gen, and the unverified ports are test references. After Phase 7 no supported
element type (PE x86 / x64, ELF x86 / x64 / AArch32 / AArch64, NoOp) relies on an unverified disassembler for
panic-freedom; the Phase 7 audit of the remaining glue is in `docs/PHASE7.md`, closed by Phase 8 (below).

Phase 8 ([`docs/PHASE8.md`](docs/PHASE8.md)) moves the last apply-side routing glue (exe-code dispatch, reference groups, reader and
writer dispatch) into the verified crate (`dispatch.rs`, T1). The single remaining assumption about disassemblers is
`crates/zucchini-verified/src/disasm_link.rs`: four one-line `external_body` methods asserting that the verified disassembler code is
deterministic (`rg -n "assume|admit|external_body|no_decreases" crates/zucchini-verified/src` lists only that file). `zucchini::apply`
and the certification in `generate_patch` call `zucchini_verified::apply::apply` / `certify::certify_patch`; the code left in
`crates/zucchini` on the apply path only maps status codes.

Phase 10d-DEX ([`docs/PHASE10.md`](docs/PHASE10.md)) re-implements the DEX disassembler in Verus
(`crates/zucchini-verified/src/dex/`: header / map list / code item parsing, the Dalvik instruction table and parser,
the item, cached-list and instruction readers for all 42 reference types, writers) and proves it total (no panic, no
overflow, in-bounds, terminating, writers touch only `[location, location + width)`); `Disassembler::Dex` uses it for apply
and gen through the dispatcher (`Inner::Dex`). Which references it finds is checked by differential tests against the
unverified port (kept as a hidden reference) and byte-identity with the all-formats C++ oracle, not proven.

Phase 10d-ZTF ([`docs/PHASE10.md`](docs/PHASE10.md)) re-implements the Zucchini Text Format disassembler in Verus
(`crates/zucchini-verified/src/ztf/`: `ZtfTranslator`, the matchers / readers and writers of the 24 reference types,
reference groups, detection) with the same T1 guarantees (no panic, no overflow, in bounds, terminating; writers only
touch `[location, location + width)`), routes `EXE_ZTF` through the verified dispatcher, and makes `Disassembler::Ztf` an adapter over it
(`disasm/ztf_verified.rs`, the unverified `UnverifiedZtf` is a hidden differential reference). ZTF elements are therefore covered by
the same trust statement as PE and ELF: only determinism of the verified code (`disasm_link.rs`) is assumed.

See `docs/PORTING.md` for porting rules and C++ semantics that must be preserved.

## Build and test

The toolchain comes from the Nix flake; run everything through the dev shell:

    nix develop -c cargo build
    nix develop -c cargo test
    nix develop -c cargo clippy --all-targets
    nix develop -c cargo verus verify -p zucchini-verified   # Verus proofs, see docs/VERUS.md

## CLI

    zucchini -gen <old_file> <new_file> <patch_file> [-raw] [-keep] [-start-scan-at=#] [-impose=#+#=#+#,#+#=#+#,...]  [-dex] [-ztf] [-all-formats]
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
(PE + ELF only) is what the stock build does. DEX is ported, wired and verified (10c, 10d-DEX; `-dex` works: gen is byte-identical to C++, and the verified `apply` applies C++- and Rust-generated DEX patches; `generate_patch_with` certifies them without falling back). ZTF is ported, wired and verified (10b, 10d-ZTF; `-ztf` works: gen is byte-identical to C++, and the verified `apply` applies C++- and Rust-generated ZTF patches; `generate_patch_with` certifies them without falling back).
Library: `zucchini::Formats { dex, ztf }`, `GenerateOptions::formats`.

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
C++ runs in a separate worker process). Phase 3 adds default (non-raw) gen tests on the PE
testdata, mutated PE variants and composite inputs: Rust default gen vs C++ default gen
(byte-identical), C++ and Rust apply of the Rust patch, and C++ default gen -> Rust apply.
Phase 4a adds the same for real x86 / x86_64 ELF binaries (`ZUCCHINI_ELF_TESTDATA`, skipped when unset): default gen byte-identical on 46 pairs/mutants/composites, plus hostile ELF patches and old images.
Phase 4c adds aarch64 / armv7l: default gen byte-identical on 54 more pairs/mutants/composites (incl. forced Thumb2 and ARM mode), plus hostile ARM patches and old images.

Phase 10 adds `crates/zucchini-sys-all` + `crates/zucchini-oracle-all`: the same C++ built with DEX and ZTF
enabled (a different package, `links` key and static library name, in separate test binaries because the C symbols
are identical). The flake fetches the official `zucchini-sys-0.1.1.crate` (fixed-output, crates.io checksum) and exports
its `chromium/` tree as `ZUCCHINI_SYS_ALL_CHROMIUM_DIR`; it also provides `ZUCCHINI_DEX_TESTDATA` (smali-assembled
and real-world DEX files). See `docs/PHASE10.md`.

    nix develop -c cargo test -p zucchini-oracle-all

## License

This is a port of Chromium code, which is BSD-3-Clause licensed. A reference copy
of the original C++ sources lives under `reference/chromium-zucchini/` with its
original license headers.
