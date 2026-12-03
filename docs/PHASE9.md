# Phase 9: CLI and API parity with C++ `zucchini`

Everything except new formats (DEX, ZTF). The oracle shim (`zucchini-sys` 0.1.1,
`zucc_generate_options`) already exposes `start_scan_at` and `imposed_matches`, so both
generation options can be differential-tested for byte identity.

## 9a. Generation options
- `imposed_ensemble_matcher.{h,cc}` (`ImposedMatchParser`, `ImposedEnsembleMatcher`) and
  `GenerateBufferImposed` in `zucchini_gen.cc`.
- `start_scan_at` (`GenerateBuffer` options / `ElementFinder` start) as in
  `zucchini_commands.cc` / `zucchini_gen.cc`.
- CLI: `-gen ... -impose=<spec>` and `-start-scan-at=<n>` with C++ parsing and error behaviour.
- Oracle: wrappers taking these options; byte-identical tests vs C++.
- Library: `GenerateOptions { raw, imposed_matches, start_scan_at }` style API, output still
  certified (`certify_patch`).

## 9b. Tools, `-keep`, file API
- `zucchini_tools.{h,cc}`: `ReadReferences` (`-read <exe> [-dump]`), `DetectAll`
  (`-detect <archive> [-start-scan-at=#]`), `MatchAll` (`-match <old> <new> [-impose=..]`),
  `-suffix-array <file>`, with output text matching the C++ formatting exactly.
- `zucchini_integration.{h,cc}`: file-based `apply` / `generate` (temp/partial-output
  handling, `keep` semantics), used by the CLI; `-keep` implemented as in C++.
- CLI usage/help text and exit codes as in `main_utils.cc`.

## 9a status / API notes (for 9b)
- `zucchini::gen::imposed_ensemble_matcher`: `ImposedMatchParser::new().parse(spec: &str, old, new, detector: Fn(&[u8]) -> Option<Element>) -> ImposedParseStatus`
  (`Success | InvalidDelimiter | ParseError | OutOfBound | OverlapInNew | TypeMismatch`), then
  `num_identical()`, `matches()`, `bad_matches()` (`take_matches()`/`take_bad_matches()`).
  `ImposedEnsembleMatcher::new(spec, detector)` implements `EnsembleMatcher` (production detector:
  `element_detection::detect_element_from_disassembler`).
- `zucchini::gen::generate_buffer_with(old, new, is_raw, imposed, start_scan_at: u32)`,
  `generate_buffer_imposed`; `zucchini::GenerateOptions { raw, imposed_matches: Option<String>,
  start_scan_at: Option<u32> }` + `generate_patch_with(old, new, &opts)` (certified).

### 9a done
- Port: `gen/imposed_ensemble_matcher.rs` (C++ unittest ported in-file), `generate_buffer_with`,
  `GenerateOptions` / `generate_patch_with` (certified like `generate_patch`; `generate_patch_with_uncertified`
  for tests). `start_scan_at` only reaches `HeuristicEnsembleMatcher` (-> `ElementFinder`); ignored under
  `-raw` and `-impose`, as in C++. Imposed parse failures are not errors: `GenerateBufferCommon` falls back
  to a raw patch (C++ behaviour; the CLI exit code is 0).
- CLI: `-impose=`, `-start-scan-at=` (libstdc++ `istringstream >> uint32_t` semantics: junk -> 0,
  overflow -> u32::MAX, `-n` wraps). Last occurrence of a repeated switch wins.
- Oracle: `cpp_generate_with(old, new, raw, imposed, start_scan_at)`; tests in
  `crates/zucchini-oracle/tests/gen_options.rs`: imposed (PE pairs, composites, ELF, invalid specs),
  start_scan_at (PE, composites incl. inside/after embedded exes and beyond EOF, ELF), precedence. All
  byte-identical to C++ (PE imposed 36/36, composites 54/54, ELF imposed 30/30, scan PE 20/20,
  composites 70/70, ELF 44/44).
- Quirk: imposing the whole of a PE+pad+PE composite as one element yields a patch that C++ itself
  cannot apply (status 10); Rust output is byte identical, and certification replaces it by a
  literal patch that applies.

## 9b status (done)
Modules in `crates/zucchini`: `tools.rs` (`read_references`, `detect_all`, `match_all`, `suffix_array`,
`exe_type_string`, `element_match_to_string`; all print to `&mut dyn Write` and return a `Status`),
`integration.rs` (`generate`, `apply`, `verify_patch`, `read_input` on file paths), `io_utils.rs`
(`as_hex` = `AsHex<N>`, `cast_executable_type_to_string`). `HeuristicEnsembleMatcher` gained
`enable_verbose()` / `take_log()` for the C++ `std::ostream* out` diagnostics (compare / match lines,
text grid, `Best dists:`), which `-match` prints. CLI: `-read`, `-detect`, `-match`, `-suffix-array`, usage
text, switch parsing (lone `--` ends switches), `Failed with code N` on stderr as in `zucchini_main.cc`,
`-keep` on `-gen` / `-apply`. Tests: `crates/zucchini/tests/{tools,integration}.rs`, new tests in
`crates/zucchini-cli/tests/cli.rs`.

C++ behaviours reproduced (Linux build of `zucchini_integration.cc`):
- The output file is created/truncated before any input is read. Failures before it is mapped (missing or
  empty input, bad patch header, generation failure) leave that empty file behind, as C++ does.
  Once mapped, it is deleted on failure unless `-keep`; with `-keep` a failed apply leaves a zero-filled file
  of the patch's `new_size` bytes (C++ leaves a partially written mapping; the verified applier produces no
  partial output).
- Precedence of errors follows the C++ order: unwritable output (`FileWriteError`) is only noticed after the
  patch/old inputs were read and the patch header parsed.
- `CRC32:` is printed with `AsHex<8>`, i.e. uppercase hex (earlier Rust CLI printed lowercase).

Formatting details not confirmable (no oracle for the tools; derived from the C++ source):
- Empty input files: assumed `FileReadError` (`mmap` of length 0 fails in `base::MemoryMappedFile`). Same for
  an output of `new_size == 0`, which gives `FileWriteError`.
- `-detect` on an empty buffer prints `-nan%` (x86 `0.0/0.0` through glibc `printf`); unreachable via the CLI
  because empty files are read errors.
- `%.4f` / `%.5f` / `%.2f` are Rust `{:.N}`; both round the exact binary value to nearest, so they agree.
- `-verify` prints nothing on success, as C++ (exit code 0).
- The terse `LOG(INFO)` / `LOG(WARNING)` output (e.g. "-start_scan_at option is meaningless under
  -imposed", resource-usage lines) is not reproduced; error messages on stderr are Rust-specific
  (`Error: <Status> (<code>): ...`), only exit codes, the usage text and the `Failed with code` line match.
- `-suffix-array` prints nothing (as C++); inputs above `u32::MAX` bytes return `InvalidOldImage`.
