# zucchini-verus

A Rust port of Chromium's [Zucchini](https://chromium.googlesource.com/chromium/src/+/main/components/zucchini/)
binary patcher, structured so the core library can later be verified with Verus.

## Status

Phase 0:

- Patch format 2.0 reader and writer (bit-exact with the C++ implementation).
- `apply` (old file + patch -> new file) with CRC32 checks.
- Raw patch generation (suffix-array based equivalence matching, no disassembly).
- Disassemblers (x86/x64 PE, ELF, DEX, ZTF) are not ported yet, so non-raw `-gen`
  currently behaves exactly like `-gen -raw`.
- Like the C++ tool, a patch involving an empty old or new file is generated but
  cannot be parsed back (elements with zero length are rejected).

See `docs/PORTING.md` for porting rules and C++ semantics that must be preserved.

## Build and test

The toolchain comes from the Nix flake; run everything through the dev shell:

    nix develop -c cargo build
    nix develop -c cargo test
    nix develop -c cargo clippy --all-targets

## CLI

    zucchini -gen <old_file> <new_file> <patch_file> [-raw] [-keep]
    zucchini -apply <old_file> <patch_file> <new_file> [-keep]
    zucchini -verify <patch_file>
    zucchini -crc32 <file>

Exactly one command switch is required. `-keep` is accepted and ignored;
`-impose` and `-start-scan-at` are not supported yet. The exit code is the
Zucchini status code (0 on success, 1 invalid parameters, 2 file read error,
3 file write error, 4 patch read error, 6 invalid old image, 7 invalid new image,
10 fatal). Failed `-apply` does not leave a partial output file.

## License

This is a port of Chromium code, which is BSD-3-Clause licensed. A reference copy
of the original C++ sources lives under `reference/chromium-zucchini/` with its
original license headers.
