# Phase 8: move the apply-side routing layer into the verified crate

After Phase 7, `zucchini::apply` runs `zucchini_verified::apply::apply_verified::<Disassembler>`
where `Disassembler` is the enum in the *unverified* `crates/zucchini`: its `impl Disasm`
(`make` / `groups` / `read` / `write`), the enum dispatch, `ExecutableType::from_u32`, the
adapters `disasm/{win32_verified,elf_verified}.rs` and `ReferenceWriter` dispatch are trusted
by inspection (Phase 7 audit).

## Goal

- A verified dispatcher in `crates/zucchini-verified` (e.g. `src/dispatch.rs`):
  `enum VerifiedDisassembler { Win32(pe::win32::DisassemblerWin32), ElfIntel(..), ElfArm(..) }`
  with `make(exe: u32, image) -> Option<(Self, usize)>` (= `MakeDisassemblerOfType` for the
  supported types: Px86, Px64, Ex86, Ex64, EA32, EA64; anything else `None`; NoOp is native
  and never reaches it), `groups`, `read(tag, lo, hi)`, `write(tag, cur, refs)` (fresh
  stateful writer per call, as today), all T1-verified.
- The link to the uninterpreted model (`dm_parse`, `dm_groups`, `dm_read`, `dm_write`) cannot
  be proven without a functional spec of the disassemblers. It becomes the ONLY assumed part:
  `impl Disasm for VerifiedDisassembler`, each method a one-line `#[verifier::external_body]`
  call of the verified dispatcher, in one small file (`src/disasm_link.rs`). The assumption
  is "this verified, safe-Rust code is deterministic" (the determinism-by-construction
  argument), stated in one place.
- Non-generic entry points in the verified crate: `apply::apply(old, patch)` and
  `certify::certify_patch(old, new, candidate)` using `VerifiedDisassembler`.
- `zucchini::apply` and `generate_patch`'s certification call these; the remaining code in
  `crates/zucchini` on the apply path is a status-code `match`.
- The unverified `Disassembler` enum stays for gen (gen is untrusted; `certify` checks it).

## Status: done

Verus: **755 verified, 0 errors** (was 736).

### What was built

- `crates/zucchini-verified/src/dispatch.rs` (verified, T1): `VerifiedDisassembler { exe: u32, img: Ghost<Seq<u8>>, inner: Inner }`,
  `Inner = NoOp(size) | Win32(..) | ElfIntel(..) | ElfArm(..)`. `make(exe, image)` maps exactly the codes the old glue
  mapped (`Px86`/`Px64` -> Win32 x86/x64, `Ex86`/`Ex64` -> ELF Intel, `EA32`/`EA64` -> ELF ARM, size = `size()` of the parsed
  disassembler; `NoOp` -> `Some` with size `image.len()`, no groups, empty reads, writes succeed, as the old glue did through the
  trait; Dex, Ztf, Unknown and every other code -> `None`). It proves `exe`/`img` identity of the result (`ensures d.exe == exe &&
  d.img@ == image@`) and that `read`/`write` preserve it. `groups` = `(type_tag, pool_tag)` of `reference_groups()`; `read` =
  `try_read_references(..).ok()`; `write` = a fresh writer per call, `put_next` per reference in order, `false` on the first error.
- `src/disasm_link.rs`: `impl Disasm for VerifiedDisassembler`; `exe()`/`img()` are open spec fns over the fields; each of the four
  methods is a one-line `#[verifier::external_body]` call of the dispatcher.
- `apply::apply(old, patch)` and `certify::certify_patch(old, new, candidate)`: the generic functions instantiated with
  `VerifiedDisassembler`, same `ensures`/`requires`.
- `crates/zucchini`: `zucchini::apply`, `apply::apply_verified` and `apply_buffer` call `zucchini_verified::apply::apply`
  and only map `Status`; `generate_patch` / `generate_raw_patch` call `certify_patch`. `impl Disasm for Disassembler` was removed
  (the unverified `Disassembler` enum stays for gen and as the differential reference).

### Final trusted base for apply (exact list)

1. Verus / Z3, rustc and std, vstd, `global size_of usize == 8` (const-asserted).
2. **The one assumed item**: `disasm_link.rs`, 4 `external_body` one-liners, whose only content is "the verified exec code of
   `dispatch.rs` is deterministic: its result is a function of (exe, parsed image, arguments)", which is what the uninterpreted
   `dm_parse`/`dm_groups`/`dm_read`/`dm_write_raw` say. It cannot be proven without a functional spec of what the disassemblers return.
3. `crates/zucchini` on the apply path: only the `Status` -> `Error` `match` (and CLI / file I/O). `lib.rs::apply` -> `apply::apply_verified`
   -> `zucchini_verified::apply::apply`.
4. Allocation (OOM aborts) is outside T1, as before.

No `ExecutableType::from_u32`, adapter, enum dispatch, `ReferenceWriter` dispatch or type mapping is trusted any more.

### Escape check

`rg -n "assume|admit|external_body|no_decreases" crates/zucchini-verified/src` must list only `src/disasm_link.rs` (4 attributes plus
its doc comment). Nothing else in `src` may contain these words (comments included).

### Tests

- `crates/zucchini/tests/dispatch_vs_glue.rs`: `Glue` is a copy of the old `impl Disasm for Disassembler` (`ExecutableType::from_u32`,
  `Disassembler::make`, adapters). For exe codes 0..=12, all 10 `ExecutableType` codes, and bogus codes (including `NoOp+1`), on
  PE testdata (setup1/2, chrome64_1/2), every ELF file in `$ZUCCHINI_ELF_TESTDATA` (skipped if unset), empty, zero and random images:
  `make` result and size, `groups`, reads over random and degenerate windows (lo > hi, past the end) for tags 0..6, writes of the
  image's own references plus hostile ones (out of range, `u32::MAX - 1`), byte-for-byte and result. Also checks the `EXE_*` constants
  against `ExecutableType::to_u32`.
- The oracle, `apply_vs_unverified`, `phase2` and the other tests were switched to `apply::apply` / `certify_patch`.

### Perf (release CLI, avg of 10 runs, before -> after)

chrome64_1 -> chrome64_2 apply: 17 ms -> 16 ms; armv7l gnugrep -> coreutils date apply: 32 ms -> 30 ms (unchanged within noise).
