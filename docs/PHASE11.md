# Phase 11: total, proven generation

## Goal

Before this phase the unverified generator ran first. If it returned `Err` (or panicked), no patch was
produced, even for inputs the verified code can always handle. Now generation is total: for non-empty inputs
of at most 4 GiB, `generate_raw_patch` and `generate_patch_with` (hence `zucchini -gen`) always return a patch
proven to apply to exactly `new`, falling back to the literal patch on generator error or panic. The size
check moved from unverified glue into verified code.

## Theorems (`crates/zucchini-verified/src/certify.rs`)

```rust
pub fn certified_patch(old: &[u8], new: &[u8], candidate: Option<Vec<u8>>) -> (r: Option<Vec<u8>>)
    ensures
        r is Some <==> (0 < old@.len() <= 0xFFFF_FFFF && 0 < new@.len() <= 0xFFFF_FFFF),
        r is Some ==> apply_spec(old@, r->Some_0@) == Ok::<Seq<u8>, Status>(new@),

pub fn roundtrip(old: &[u8], new: &[u8], candidate: Option<Vec<u8>>) -> (r: Result<Vec<u8>, Status>)
    requires
        0 < old@.len() <= 0xFFFF_FFFF,
        0 < new@.len() <= 0xFFFF_FFFF,
    ensures
        r is Ok && r->Ok_0@ == new@,
```

`roundtrip`: for all `old`, `new` (non-empty, at most 4 GiB) and any untrusted `candidate`,
`apply(old, certified patch) == Ok(new)`. Its body is `certified_patch` followed by the verified exec
`apply`. `None` as candidate yields the literal patch. The size comparisons assume 64-bit `usize`, as
elsewhere in the crate.

## Control flow (`crates/zucchini/src/lib.rs`)

`generate_total(old, new, primary, fallback)` (doc-hidden, closures for testability):

1. Run `primary` (the unverified generator) under `catch_unwind`. Panic means no outcome.
2. If it did not return `Ok`, and a fallback exists (non-raw or imposed matches: the raw generator), run
   that under `catch_unwind` too and prefer its outcome if it did not panic.
3. An `Ok` candidate is passed to `certified_patch`; `Err`/panic passes `None`. `Some(p)` is returned.
4. Only if `certified_patch` returns `None` (an empty file or a file over `u32::MAX` bytes) is the
   uncertified outcome returned: the candidate, or its error.

A cheap unverified size test only decides whether the candidate is moved into the verified call or kept; the
verified function makes the authoritative decision. `generate_patch_with_uncertified`,
`generate_raw_patch_uncertified` and `generate_patch_unchecked` are unchanged.

CLI note: `-gen` now exits 0 on certifiable inputs where the generator would have failed with a fatal
error. This deliberately diverges from C++. (The imposed-size-mismatch case, where C++ generation emits a patch its own apply rejects and the wrapper used to substitute the literal patch, is now fixed in the generator itself; see docs/PORTING.md.) Tests: `crates/zucchini/tests/total_generation.rs`.

## Not proven

- Termination and memory use of the unverified generator: a non-terminating generator hangs, and an
  out-of-memory abort is not caught.
- The trusted base is unchanged (see README): `disasm_link.rs`, the Verus toolchain, the specification
  `apply_spec` as a faithful transliteration of C++, and the unverified glue (I/O, CLI).
