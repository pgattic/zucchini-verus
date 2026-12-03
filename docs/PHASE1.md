# Phase 1: verified apply core

Goal: a Verus-verified implementation of Zucchini patch application for raw
(NoOp) elements, proven total, integrity-checked and equal to a mathematical
specification of patch format 2.0. Disassembler-backed element types are out of
scope here; for them the spec and the implementation both return "unsupported".

All verified code lives in `crates/zucchini-verified` (see `docs/VERUS.md` for
how to verify and how Verus is pinned). Read `docs/PORTING.md` for the C++
semantics; the spec must encode exactly those semantics, not a cleaned-up
version, because the C++ applier is the compatibility target.

## Theorems

Let `old: &[u8]` and `patch: &[u8]` be arbitrary (attacker-controlled) inputs.
`apply_verified(old, patch) -> Result<Vec<u8>, Status>` is the exec entry point.

- **T1 Totality.** `apply_verified` verifies with no `assume`, no
  `#[verifier::external_body]` on anything it calls except the documented
  trusted base below, no `admit`, and every loop has a `decreases` clause. Verus
  then guarantees: no arithmetic overflow, no out-of-bounds indexing, no panic,
  and termination, for every input.
- **T2 Integrity.** `ensures r is Ok ==> r->Ok_0@.len() == header.new_size &&
  crc32_spec(r->Ok_0@) == header.new_crc`, where `header` is the spec-parsed
  patch header.
- **T3 Functional correctness.** `ensures r is Ok <==> apply_spec(old@,
  patch@) is Some`, and when Ok, `r->Ok_0@ == apply_spec(old@, patch@)->0`. The
  `Status` on failure should match the spec's failure class (PatchReadError,
  InvalidOldImage, Fatal, InvalidNewImage); prove this if it is cheap, otherwise
  state only Ok/Err agreement and record the gap.
- **T5 Format (stretch).** A spec serializer `serialize_spec(SPatch) ->
  Seq<u8>` with `parse_spec(serialize_spec(p)) == Some(p)` for well-formed `p`.
  Needed later for Phase 2 (proven literal fallback patch).

## Spec structure (all `spec fn`, over `Seq<u8>` and `nat`/`int`)

Keep the spec small and obviously faithful; reviewers must be able to read it
against the C++ in one sitting.

1. `crc32_spec(s: Seq<u8>) -> u32`: bitwise definition (fold over bytes; for
   each byte 8 rounds of `r = (r >> 1) ^ (0xEDB88320 & mask)`), init
   `0xFFFFFFFF`, final xor `0xFFFFFFFF`. The exec version uses the 256-entry
   table; prove each table entry equals the bitwise byte step (`by
   (bit_vector)` or `by (compute)`), then the fold equivalence.
2. `varuint32_spec(s: Seq<u8>) -> Option<(u32, nat)>` and
   `varint32_spec`, exactly the C++ decode (including the silently dropped high
   bits of the fifth byte and failure at shift 35).
3. Stream decoders as spec fns returning decoded sequences:
   - `equivalences_spec(src_skip, dst_skip, copy_count) -> Seq<SEquiv>`:
     decode until any of the three buffers is empty or a decode/overflow
     failure, mirroring `EquivalenceSource::GetNext` (note: the C++ apply loop
     stops at the first `None`, whether exhaustion or error, and then checks
     `Done()`).
   - `raw_deltas_spec(skip, diff) -> Seq<SRawDelta>`, `ref_deltas_spec`,
     `targets_spec`.
   Model "stop at first failure, then require done()" explicitly, since that is
   how the C++ distinguishes trailing garbage.
4. `parse_spec(bytes) -> Option<SPatch>`: header (24 bytes LE), element count,
   per element: 22-byte element header with the same validity checks as
   `ParseElementMatch`, seven length-prefixed buffers, pool list (tag != 0xFF,
   no duplicates), `ValidateEquivalencesAndExtraData`, element tiling of the new
   file, full consumption. Keep raw buffers in `SElement` (as `Seq<u8>`) and
   decode streams lazily in the apply spec, matching where the C++ decodes.
5. `apply_element_spec(old_region: Seq<u8>, e: SElement, new_len: nat) ->
   Option<Seq<u8>>`:
   - copy/extra step: concatenation over equivalences of
     `extra_chunk ++ old.subrange(src, src+len)`, plus the final extra chunk;
     `None` if extra data runs short or either stream has leftovers.
   - raw delta step: fold over decoded raw deltas, each locating its
     equivalence by running prefix sums of lengths exactly as `ApplyRawDelta`
     does; byte update is `((b as int + diff as int) mod 256)`.
   - reference step: for exe type NoOp, `None` unless the reference-delta
     stream is empty; for any other exe type, `None` (unsupported in Phase 1).
6. `apply_spec(old, patch) -> Option<Seq<u8>>`: `parse_spec`, old size + CRC
   check, per element apply into its new region (old region sliced from `old`),
   new size + CRC check.

## Trusted base (must stay this small)

Verus + Z3 + rustc; `vstd` specs for `Vec`/slices; the spec functions above
(reviewed by hand against the C++); nothing else. File I/O and the CLI stay in
unverified crates that only call `apply_verified`.

## Milestones (each ends with `verus` clean, tests green, differential tests
run against the verified apply)

| # | Deliverable | Notes |
| --- | --- | --- |
| M1 | `crc32`, varint decode, `BufferSource` reads with T1/T3-style specs | Warm-up; establishes crate conventions |
| M2 | Exec patch parser whose result's view equals `parse_spec(patch@)` | Structs with `View` impls into spec types |
| M3 | Raw element apply (copy/extra, raw delta, NoOp reference check) equal to `apply_element_spec` | The core proof |
| M4 | `apply_verified` end to end: T1, T2, T3 | Wire into `crates/zucchini-oracle` differential tests and the roundtrip tests alongside the unverified apply |
| M5 (done) | `zucchini::apply` delegates to `zucchini-verified` for raw-only patches; unverified apply kept only for disassembler elements | The core crate now depends on `zucchini-verified` (and transitively vstd); see Status |

## Conventions for verified code

- `u32`/`usize` arithmetic only where proven in range; use `nat`/`int` in specs.
- `while` loops with explicit `invariant` and `decreases`; no iterator chains.
- Prefer `Vec<u8>` + slices; no `HashMap`.
- Every `external_body` or `assume` outside tests is a bug unless listed in the
  trusted base; CI-style check: `rg -n "assume|admit|external_body|no_decreases" crates/zucchini-verified/src`.
  Since Phase 8 this must list **only** `src/disasm_link.rs` (the four one-line
  `external_body` methods of `impl Disasm for VerifiedDisassembler`, the assumption
  that the verified disassembler code is deterministic; see `docs/PHASE8.md`).
- Keep functions small; Verus verification time grows quickly with function
  size. Use `#[verifier::rlimit(..)]` only with a comment saying why.

## Status

### M1 (done)

`crates/zucchini-verified` is split into `crc32.rs`, `varint.rs`,
`buffer_source.rs`; `cargo verus verify -p zucchini-verified` reports
`49 verified, 0 errors` (about 5 s). No `assume`/`admit`/`external_body` in src
(the only trusted pieces are vstd's `slice_subrange` and friends).

- `crc32_spec(s)`: bitwise fold (`crc_fold`, `crc_byte_step` = xor the byte into
  the register, then 8 rounds of `(r >> 1) ^ (POLY if r & 1)`), init
  `0xFFFFFFFF`, final xor `0xFFFFFFFF`. `calculate_crc32` ensures
  `r == crc32_spec(data@)`. It builds the 256-entry table in a verified loop
  (each entry proven equal to `crc_rounds(i, 8)`) on every call; the byte step
  equivalence is `lemma_table_step` (xor-linearity of a round plus "rounds on a
  value with low byte zero are just a shift"). Cost: 2048 simple ops per call.
- `varuint32_spec`/`varint32_spec: Seq<u8> -> Option<(value, nat consumed)>`,
  defined by the recursion `varuint_from(s, i, sh, val)` that is the C++ loop
  state. `decode_var_uint32`/`decode_var_int32` ensure exact agreement with the
  spec and `1 <= n <= s.len()`. Encoders are not done (needed for T5).
- `BufferSource<'a>` (wraps `&'a [u8]`, `View` = remaining bytes): `new`,
  `as_slice`, `is_empty`, `remaining`, `skip`, `get_region`, `get_u8`, `get_i8`,
  `get_u16_le`, `get_u32_le`, `parse_var_uint32`, `parse_var_int32`.
- Spec decisions: failure consumes nothing for every `get_*`, `get_region` and
  `parse_var_*` (as in the unverified crate / C++ `GetVarUInt`); `skip(n)` with
  `n > remaining` consumes everything and returns false. Varint spec uses `u32`
  `|` and `<<` exactly like C++ (5th-byte high bits drop; failure when the shift
  would reach 35 or input is exhausted). `i8` reads are specified through
  `i8_of_byte`. The `BufferSource` view is `closed`, so clients reason through
  method contracts.
- Plain-Rust note: `use` of spec fns from another module must be written as a
  path inside `verus!` contracts (spec items are erased in normal builds).
- Tests: unit tests per module plus `tests/vs_unverified.rs` (differential vs
  the unverified crate: random CRC inputs, exhaustive small-alphabet varints up
  to 6 bytes, 0x80 runs, all 5th bytes, 200k random varints, random
  `BufferSource` op sequences).

### M2 (done)

Verified patch parser. `cargo verus verify -p zucchini-verified` reports
`113 verified, 0 errors` (about 3 s of Verus time, 6 s wall including cargo; M1
alone was 49). No `assume`/`admit`/`external_body`/`no_decreases` in src, no
`rlimit` overrides. `cargo test` and `cargo clippy --all-targets` are clean.

New files in `crates/zucchini-verified`:

- `src/patch_spec.rs`: spec only (plus small lemmas): `SPatchHeader`,
  `SElementHeader`, `SElementMatch`, `SElement` (match + seven raw buffers as
  `Seq<u8>` + `pools: Seq<(u8, Seq<u8>)>` in file order), `SPatch`;
  `parse_spec(bytes) -> Option<SPatch>` built from `p_header`,
  `p_element_header`/`check_element_match`, `p_buffer`, `p_pools`,
  `p_element` (`PatchElementReader::Initialize`, with `validate_spec` exactly
  between the extra-data buffer and the raw-delta buffers), `p_elements`
  (tiling, FitsIn, `current_dst_offset`), then the final size/consumption checks.
  Stream decoders: `eq_step`/`eq_run`/`equivalences_spec`/`equivalences_rest`,
  `raw_step`/`raw_run`/`raw_deltas_spec`, `ref_step`/`ref_run`/`ref_deltas_spec`,
  `target_step`/`target_run`/`targets_spec`, `extra_step`, and `*_done`.
  Validation: `validate_spec(em, src_skip, dst_skip, copy_count, extra_len)`.
- `src/patch_streams.rs`: exec `EquivalenceSource`, `ExtraDataSource`,
  `RawDeltaSource`, `ReferenceDeltaSource`, `TargetSource`. Each view is the
  spec state and `get_next` ensures `(r, final(self)@) == *_step(old(self)@)`, so
  M3 can drive apply with `*_run` as the loop invariant (see
  `validate_equivalences_and_extra_data` in `patch.rs` for the pattern).
- `src/patch.rs`: `parse_patch(bytes) -> Option<PatchReader<'_>>` with
  `r is Some == parse_spec(bytes@) is Some` and `r->0@ == parse_spec(bytes@)->0`;
  `PatchReader { header, elements: Vec<ElementReader> }`, `ElementReader` holds
  the `SElementMatch`, seven `&[u8]` slices and `Vec<Pool>`, with fresh-source
  accessors (`equivalence_source()`, `raw_delta_source()`, `target_source(i)` ...).
  Also `parse_element`, `parse_pools`, `parse_elements`,
  `validate_equivalences_and_extra_data` (each with an ensures against its spec).
- Tests: 13 unit tests in `patch.rs` (the C++ element/ensemble fixtures, stream
  fixtures, error cases) and `tests/parser_vs_unverified.rs` (accept/reject
  agreement; on accept all header fields, element fields, buffers, pool
  contents and every decoded stream incl. `done()` equal to the unverified
  `EnsemblePatchReader`): 500 synthetic valid patches, 150 `generate_raw_patch`
  patches with 20 mutations each, 12000 mutations of synthetic patches (byte
  flips, truncations, u32 perturbations, edits of real stream-length fields,
  varint-byte perturbations, header-field edits), 40000 garbage inputs.

Spec decisions and C++ quirks kept on purpose:

- A failed `GetNext` can have consumed bytes of the buffers it already parsed
  (`copy_count` before `src_skip` is read, and so on), and `Done()` after the
  loop observes that. So `*_step` returns the post-state exactly (every early
  exit), and `*_run` returns the state at the first `None`. `Done()` after a
  failure is therefore specified and tested against the unverified reader.
- `CheckedNumeric` poisoning is `Option<u32>` in the state (`prev_src`,
  `prev_dst`, `comp`): once poisoned every later `GetNext` fails, and a
  poisoning step itself returns `None` (`end > u32::MAX`).
- Termination of `*_run` rests on `lemma_*_step_shrinks`: a successful step
  consumes at least one varint byte (`varuint32_bounds`), so the measure is
  the length of the first-parsed buffer (`copy_count` / `skip` / `targets`).
- `RangeIsBounded` takes `bound` as `int`; `dst_end` is the wrapping `u32` sum
  as in C++ (unreachable after the bounds check that precedes it in the loop,
  but kept literally). `total_length` is the integer sum, valid iff
  `<= u32::MAX` (CheckedNumeric poisoning is monotone, so one final check is
  equivalent).
- `eq_ok_at` is per index with `prev_dst_end(eqs, 0) == 0`, stated as a
  `forall`; the C++ early `return false` order does not matter since every
  failure is `false`.
- The spec reads the 24-byte and 22-byte headers field by field with the
  cursor primitives rather than as one packed struct; failure consumption is
  irrelevant because any failure rejects the patch.
- Exe types: `exe_known` lists the nine packed 4-byte values and
  `disassembler_version_of_type` is the constant 1; these are tested against
  `ExecutableType::from_u32`.
- `p_element` is `#[verifier::opaque]`; without that `parse_elements` ran out
  of rlimit because Z3 unfolded the ten-deep match on every `p_elements` unfold.
  `parse_element` reveals it locally.
- Plain-Rust note: spec-only items imported across modules need
  `#[cfg(verus_keep_ghost)] use ...` (the `use` would otherwise be unresolved
  in a normal build); `Cargo.toml` declares that cfg for `unexpected_cfgs`.
  Facts about pre-loop locals (including ghost `let`s) are not available inside
  a loop unless stated as invariants; the loops in `patch.rs` carry them.
- The `Pool`/`ElementReader`/`PatchReader` views are `open`; the source views
  (`EquivalenceSource` etc.) are `closed` and used through `get_next`/`done`/`new`
  contracts only.

### M3 + M4 (done)

`cargo verus verify -p zucchini-verified` reports `136 verified, 0 errors`
(about 3 s of Verus time, 5 s wall). No `assume`/`admit`/`external_body`/
`no_decreases`/`rlimit` in src. `cargo test` and `cargo clippy --all-targets`
are clean.

Files: `src/apply_spec.rs` (spec), `src/apply.rs` (exec + unit tests),
`tests/apply_vs_unverified.rs`; `patch_spec.rs` gained `lemma_eq_step_len`
(a step never grows `copy_count`; used for termination of `eq_advance`).

Spec (`apply_spec.rs`, mirrors `zucchini_apply.cc`): `Status` (enum shared by
spec and exec; `code()` equals `zucchini::status::Status`), `copy_one`/
`copy_rec`/`copy_finish`/`apply_copy_spec` (ApplyEquivalenceAndExtraData),
`eq_advance`/`raw_one`/`raw_loop`/`apply_raw_delta_spec` (ApplyRawDelta, the
equivalence source is consumed lazily and fetched once before the loop),
`apply_refs_spec` (NoOp: reference-delta buffer empty; any other exe type:
false), `apply_element_spec`, `apply_elements` (prefix fold, concatenation),
`apply_spec(old, patch) -> Result<Seq<u8>, Status>`.

Exec (`apply.rs`): `apply_copy`, `advance_equivalence`, `apply_raw_delta`,
`apply_refs`, `apply_element`, `apply_verified`. Output is built by pushing
(`append_range`) and patched in place (`Vec::set`), so everything is O(n).

#### Final statement of T1, T2, T3 (all proven)

```
pub fn apply_verified(old: &[u8], patch: &[u8]) -> (r: Result<Vec<u8>, Status>)
    ensures
        match apply_spec(old@, patch@) {
            Ok(v) => r is Ok && r->Ok_0@ == v,
            Err(s) => r is Err && r->Err_0 == s,
        },
        r is Ok ==> {
            &&& parse_spec(patch@) is Some
            &&& r->Ok_0@.len() == parse_spec(patch@)->0.header.new_size
            &&& crc32_spec(r->Ok_0@) == parse_spec(patch@)->0.header.new_crc
        },
```

- T1 (totality): `apply_verified` and everything it calls verify with no
  escapes; every loop has `decreases`. Verus therefore proves no overflow, no
  out-of-bounds access, no panic, termination, for all inputs.
- T2 (integrity): the second `ensures` above (also `lemma_apply_spec_integrity`
  for the spec).
- T3 (functional correctness): the first `ensures`: Ok bytes AND the failure
  status equal `apply_spec`. Status granularity is full: PatchReadError,
  InvalidOldImage, Fatal, InvalidNewImage (the other `Status` codes are not
  reachable from `apply`). Exe types other than NoOp are Fatal.

Trusted base is as listed above, plus the human review of `apply_spec.rs`
against the C++.

#### Spec decisions and gaps

- Guards proven unreachable (`apply_guards.rs`). The spec returns `None`
  (= Fatal) at places where the C++ has a `CHECK` or relies on
  `validate_spec`/`fits_in`: `copy_one` (`dst_offset < out.len()`, source range
  beyond the old region), `copy_finish` (`out.len() > new_len`), `eq_advance`
  (`base + length > u32::MAX`, where C++ would wrap `offset_t`), `raw_one`
  (index outside the image), `apply_elements` (old region beyond the old
  image). `apply_guards.rs` defines a guard-free twin of every such function
  (`copy_one_ng`, `copy_rec_ng`, `copy_finish_ng`, `eq_advance_ng`,
  `raw_one_ng`, `raw_loop_ng`, `apply_elements_ng`, `apply_spec_ng`, ...) and
  proves, with no assumptions,
  `lemma_guards_unreachable(old, patch): apply_spec(old, patch) ==
  apply_spec_ng(old, patch)` for ALL `old` and `patch`. Per guard:
  `lemma_copy_rec_guards` (first two copy guards, under `eqs_chain`),
  `lemma_copy_finish_guards`, `lemma_eq_advance_guards`,
  `lemma_raw_one_guards`/`lemma_raw_loop_guards`, composed in
  `lemma_apply_copy_guards`, `lemma_apply_raw_delta_guards`,
  `lemma_apply_element_guards`, and for `apply_elements` via
  `lemma_p_elements_valid` (`parse_spec` => `fits_in` and `validate_spec` for
  every element). Facts used: `eq_step` emits `dst_offset >=` the previous
  destination end (unsigned `dst_skip` added to a running end), validated
  equivalences are bounded by both regions, their lengths sum to at most
  `u32::MAX`, and `raw_step` offsets strictly increase (so `base <= copy_offset`).
  No guard is reachable, so the C++ never hits the corresponding `CHECK` or
  wraparound on a parse-valid patch. The guards stay in `apply_spec` only to
  keep the spec total over arbitrary `Seq`s.
- The copy loop is a recursion over `equivalences_spec` (consumed prefix
  tracked in the exec loop by `eq_run`); the raw-delta loop is state-based over
  `raw_step` and `eq_step` so the lazy consumption of the equivalence stream
  is literal. `Done()` after the copy loop uses `equivalences_rest`.
- Elements are concatenated (they tile the new file in order, which
  `parse_spec` enforces) rather than written at `new_offset` into a zeroed
  buffer; the final length check is explicit in `apply_spec`.
- The CRC table is rebuilt on every `calculate_crc32` call (two calls per
  apply); the cost is constant, not proportional to input.

#### Tests

- `apply.rs` unit tests (11): copy, extra data, raw deltas (incl. negative
  diff wraparound), wrong old (InvalidOldImage), bad new CRC
  (InvalidNewImage), garbage (PatchReadError), trailing reference delta,
  non-NoOp exe type, raw delta without equivalence (Fatal), ignored extra
  targets, status codes.
- `tests/apply_vs_unverified.rs`: 300 random generated raw patches roundtrip;
  30000 mutated patches (byte flips, +-1, continuation-bit flips, truncation,
  small values, biased towards element bodies; 3/4 of them with `new_crc`
  rewritten from `apply_buffer_unchecked`) agree exactly with `zucchini::apply`
  on Ok bytes and status code. Outcome mix: 2983 Ok, 221 Fatal, 868
  InvalidNewImage, 267 InvalidOldImage, 25661 PatchReadError.
- `crates/zucchini-oracle/tests/differential.rs`: the verified apply is a
  third party in `rust_gen_cpp_apply`, `cpp_gen_rust_apply`,
  `hostile_patches_agree` and `hostile_patches_agree_crc_fixed` (agrees with
  the unverified Rust apply on bytes and status, hence with C++ wherever those
  two agree). The ignored Phase-3 test is unchanged.

### M5 (done)

`zucchini::apply` / `apply_buffer` (hence the CLI `-apply`) call
`zucchini_verified::apply::apply_verified` whenever every element is `NoOp`,
with `Status` mapped to `zucchini::Status` (same numeric codes). Patches with
non-`NoOp` elements still use the unverified port (`apply_buffer_unverified`).
`zucchini::apply_unverified` is the always-unverified entry point used by the
differential tests as the reference. The old "zero dependencies" rule of the
core crate is replaced by "only `zucchini-verified` (and vstd)".
Performance is unchanged on `setup1.exe -> setup2.exe` raw patch (about 15 ms
per `-apply` process before and after, dominated by process start and I/O).
