# Phase 2: every shipped patch reproduces the new file (T4)

Phase 1 proved that `apply_verified` implements the specification
`apply_spec`. Phase 2 closes the loop on the generator side: whatever the
(unverified, complex) generator produces, the patch that is actually shipped is
guaranteed to apply to exactly the new file.

## Theorem T4

```
pub fn literal_patch(old: &[u8], new: &[u8]) -> (r: Vec<u8>)
    requires
        0 < old@.len() <= 0xFFFF_FFFF,
        0 < new@.len() <= 0xFFFF_FFFF,
    ensures
        r@ == literal_bytes(old@, new@),
        apply_spec(old@, r@) == Ok::<Seq<u8>, Status>(new@),

pub fn certify<D: Disasm>(old: &[u8], new: &[u8], candidate: Vec<u8>) -> (r: Vec<u8>)
    requires
        0 < old@.len() <= 0xFFFF_FFFF,
        0 < new@.len() <= 0xFFFF_FFFF,
    ensures
        apply_spec(old@, r@) == Ok::<Seq<u8>, Status>(new@),
```

`apply_spec` is the Phase 1 specification (`apply_spec.rs`), reviewed against
`zucchini_apply.cc`; `Status` is its failure enum. Together with T3
(`apply_verified` agrees with `apply_spec`), this means: for the output `r` of
`certify`, `apply_verified(old, &r) == Ok(new)`, with no assumption about the
candidate.

Files: `crates/zucchini-verified/src/literal.rs`, `certify.rs`.

## How it is proved

- `literal_bytes(old, new)` is a spec serializer: header (magic `Zucc`, major 2,
  minor 0, `old_size`, `crc32(old)`, `new_size`, `crc32(new)`), element count 1,
  one element header (`old_offset 0`, `old_length`, `new_offset 0`,
  `new_length`, exe type `NoOp` = 0x704F6F4E, version 1), then the buffers
  `src_skip`, `dst_skip`, `copy_count` (empty), `extra_data` = `new`,
  `raw_delta_skip`, `raw_delta_diff`, `reference_delta` (empty), and pool count 0.
  Integers are little-endian, a buffer is `u32` length + bytes.
- `lemma_parse_literal`: `parse_spec(literal_bytes(old, new))` is exactly the
  expected `SPatch` (cursor lemmas `p_u32/p_u16/p_buffer` on the serialized
  chunks; `validate_spec` holds with no equivalences and
  `extra_len == new_length`; the element tiles the new file).
- `lemma_apply_literal`: `apply_spec(old, literal_bytes(old, new)) == Ok(new)`
  (no equivalences, no raw deltas, empty reference deltas: the copy step returns
  the extra data, the other steps are the identity; size and CRC checks pass).
- `literal_patch` builds the bytes by pushing chunks while tracking the
  invariant `written + remaining == literal_bytes`, so its output provably
  equals the spec bytes.
- `certify` runs `apply_verified(old, &candidate)`. If it returns `Ok(v)` and
  `bytes_equal(&v, new)` (verified loop), then by T3 `apply_spec(old, candidate)
  == Ok(new)` and the candidate is returned unchanged. Otherwise it returns
  `literal_patch(old, new)`.

## Trust story

The generator (suffix arrays, equivalence maps, ...) is **untrusted**: it is
never specified or verified, and `certify` makes no assumption about its output
(it may be garbage, truncated or wrong; the tests feed it all of those). The
trusted base is: Verus, Z3, rustc, the `vstd` specs for `Vec`/slices, and the
hand-reviewed specifications (`crc32_spec`, `parse_spec`, `apply_spec`,
`literal_bytes` is *not* trusted: it only appears in the proof, and the
postcondition is stated purely through `apply_spec`). Nothing in
`crates/zucchini-verified/src` uses `assume`, `admit`, `external_body`,
`no_decreases` or `rlimit`.

Format compatibility with the C++ implementation is a separate property from
T4: it is evidence, not a theorem. `crates/zucchini-oracle/tests/literal_cpp.rs`
applies `literal_patch` outputs with the stock C++ applier and compares with the
new file; `tests/phase2.rs` checks the same with the unverified Rust applier.

## Limitation: empty files

`literal_patch` and `certify` require both files to be non-empty (and
<= `u32::MAX` bytes). The C++ reader (`ParseElementMatch`) rejects an element
with `old_length == 0` or `new_length == 0` ("Empty patch element found"), and
`parse_spec` encodes the same rule, so no one-element patch can describe an
empty file. Callers must handle an empty `old` or `new` outside this guarantee;
this is a property of the format, not of the code. (A patch with zero elements
parses only when `new_size == 0`; this code does not produce it and T4 does not
cover it.)

## Wiring (done)

`zucchini::generate_raw_patch` (and therefore `zucchini -gen`) calls `certify`
on the raw generator's output whenever both files are non-empty and at most
`u32::MAX` bytes; otherwise it returns the uncertified candidate (outside T4,
see above). `zucchini::generate_raw_patch_uncertified` exposes the generator's
own output for differential tests.

The oracle test `raw_patches_byte_identical` asserts that certification keeps
the generator's patch unchanged on all its pairs, i.e. the literal fallback
never fires for the current generator, and that this patch is byte-identical
to stock C++ output.

Cost: one extra `apply_verified` (O(n)) per generated patch, plus a literal
patch (O(n)) only when the candidate is rejected. A rejected candidate means a
generator bug.

## Update (Phase 5b): T4 over all patches

`certify` is now generic over the trusted disassembler boundary,
`certify::<D: Disasm>(old, new, candidate)` (statement above, `apply_spec` now covers
reference correction, see `docs/PHASE5.md`). `literal_patch` still yields a `NoOp` patch, so
`apply_spec(old, literal_bytes) == Ok(new)` does not depend on any disassembler function (the
literal lemma goes through the native `NoOp` branch of `apply_refs_spec`). `generate_patch`
(default pipeline, PE and ELF) calls `certify::<Disassembler>` instead of the old apply-and-compare
safety net; `generate_raw_patch` is unchanged in meaning. In the proofs `lit_gen` is
`#[verifier::opaque]` and the parse lemmas of `literal.rs` were split (`lemma_lit_header`,
`lemma_lit_buffers`, `lemma_lit_validate`, `lemma_lit_pheader`, `lemma_lit_elements`) because
the monolithic ones became unstable (rlimit) as the crate grew.
