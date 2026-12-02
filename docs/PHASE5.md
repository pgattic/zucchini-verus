# Phase 5: verified apply for executable (disassembler) patches

Goal: extend T1-T3 (Phase 1) and T4 (Phase 2) from raw (`NoOp`) patches to all patches,
with the disassemblers as an explicitly trusted component behind a small contract.

## Trust boundary

The verified crate (`crates/zucchini-verified`) cannot depend on the disassemblers (they
live in the unverified `crates/zucchini`). It declares a trait instead:

```rust
// crates/zucchini-verified/src/disasm_model.rs (sketch; exact shape decided in 5b)
pub struct RefTraits { pub width: u32, pub type_tag: u8, pub pool_tag: u8 }
pub struct Reference { pub location: u32, pub target: u32 }

// Uninterpreted spec functions: "what the disassembler for exe type `exe` does on `img`".
pub uninterp spec fn dm_parse(exe: u32, img: Seq<u8>) -> Option<nat /* size */>;
pub uninterp spec fn dm_groups(exe: u32, img: Seq<u8>) -> Seq<RefTraits>;
pub uninterp spec fn dm_read(exe: u32, img: Seq<u8>, tag: u8, lo: u32, hi: u32) -> Option<Seq<Reference>>;
// Writer created on a disassembler parsed from `parsed`, applied to the current image
// `cur`, writing `refs` in order (C++ writers may keep state across PutNext calls).
pub uninterp spec fn dm_write(exe: u32, parsed: Seq<u8>, tag: u8, cur: Seq<u8>, refs: Seq<Reference>) -> Option<Seq<u8>>;

pub trait Disasm: Sized {
    spec fn exe(&self) -> u32;
    spec fn img(&self) -> Seq<u8>;
    fn make(exe: u32, img: &[u8]) -> (r: Option<(Self, u32 /* size */)>)
        ensures match dm_parse(exe, img@) { None => r is None, Some(n) => r is Some && r->0.1 == n && r->0.0.exe() == exe && r->0.0.img() == img@ };
    fn groups(&self) -> (r: Vec<RefTraits>) ensures r@ == dm_groups(self.exe(), self.img());
    fn read(&self, tag: u8, lo: u32, hi: u32) -> (r: Option<Vec<Reference>>)
        ensures /* r matches dm_read(self.exe(), self.img(), tag, lo, hi) */;
    fn write(&self, tag: u8, cur: &mut Vec<u8>, refs: &[Reference]) -> (ok: bool)
        ensures /* ok/cur match dm_write(self.exe(), self.img(), tag, old(cur)@, refs@) */;
}
```

The `zucchini` crate implements `Disasm` for its `Disassembler` enum (unverified). Because
the spec functions are uninterpreted, the contract the implementation must meet is only:
**each method is a deterministic function of its arguments and the image the disassembler
was parsed from** (no hidden global state, no dependence on call history across calls),
and it does not panic. Nothing about *which* references are found is trusted: any
deterministic disassembler yields a well-defined `apply_spec`.

What the theorems then say:
- T1: apply is total, no panic / overflow / nontermination in verified code.
- T2: any `Ok` output has the header's size and CRC (needs no disassembler assumption).
- T3: apply == `apply_spec`, where `apply_spec` now covers reference correction
  (`ApplyReferencesCorrection` in `zucchini_apply.cc`) in terms of the `dm_*` functions.
- T4: `certify` (generic over `D: Disasm`) returns a patch with
  `apply_spec(old, patch) == Ok(new)`. Combined with determinism, every user who applies
  the patch with the same disassembler code gets `new`.

`NoOp` stays native to the verified crate (no groups; parse always succeeds with size =
len), so raw patches keep their current, assumption-free guarantees.

## Stages

### 5a. Verified building blocks (pure, no disassembler)
In `crates/zucchini-verified/src/`:
- `sort.rs`: verified O(n log n) sort for `Vec<u32>` and for `Vec<Equivalence>` under the
  C++ key `(src_offset, length.wrapping_neg(), dst_offset)`; spec = the unique sorted
  permutation (prove uniqueness for these total orders). `sort_and_uniquify` for u32.
- `offset_mapper.rs`: `OffsetMapper` (constructor with `PruneEquivalencesAndSortBySource`,
  `ExtendedForwardProject`, `ForwardProjectAll`), each with a spec function that
  transliterates `equivalence_map.cc` and an exec function proven equal to it.
- `target_pool.rs`: `TargetPool` (`InsertTargets` = append + sort-unique,
  `FilterAndProject` = forward-project-all + sort **without** dedup, `KeyForNearestOffset`,
  `KeyIsValid`, `OffsetForKey`) with specs.
Differential tests against the unverified `crates/zucchini` versions.

### 5b. Reference correction, trait, wiring
`disasm_model.rs` (above), `apply_refs_spec` / exec reference correction in the verified
apply, generic `apply_verified<D: Disasm>` and `certify<D: Disasm>`, `impl Disasm for
Disassembler` in `crates/zucchini`, `zucchini::apply` using the verified apply for every
patch, `generate_patch` using `certify` instead of the test-only safety net.

## Status

### 5a (done): verified building blocks

`cargo verus verify -p zucchini-verified`: **259 verified, 0 errors** (was 180). No
`assume`/`admit`/`external_body`/`no_decreases`/rlimit in the new files. Tests:
`crates/zucchini-verified/tests/phase5a.rs` (8 differential/perf tests vs the unverified
`zucchini` crate; random inputs with empty, zero-length, overlapping, duplicate, `u32::MAX`-
adjacent and `kOffsetBound`-adjacent values). `[profile.dev.package.zucchini-verified]
opt-level = 3` added to the workspace `Cargo.toml` (1e6-element `sort_u32`: ~140 ms).

All three modules import spec names under `#[cfg(verus_keep_ghost)]`; in a `verus!` block use
`use crate::offset_mapper::{...}` for specs the same way.

**`sort.rs`** (top-down merge sort over a scratch buffer, recursion depth log2 n; generic over the
`SortKey` trait with `le` spec + `le_exec`; impls for `u32` and `Equivalence`)
- Spec: `sorted_spec::<T>(s) = s.sort_by(le)` (vstd), `sorted_u32_spec(s)`, `sorted_eq_spec(s)`.
  `lemma_sorted_spec` (sorted + same multiset), `lemma_sorted_unique` / `lemma_sorted_eq_spec`
  (a sorted permutation equals `sorted_spec`; Equivalence key is injective so the order is total).
- `eq_lt(a, b)` is the literal `std::tuple(src, -length, dst) <` with `neg32` = unsigned `-x`
  (length 0 sorts first); `SortKey::le(a, b) = !eq_lt(b, a)`.
- Exec: `sort_u32(&mut Vec<u32>)` ensures `final(v)@ == sorted_u32_spec(old(v)@)`;
  `sort_eqs(&mut Vec<Equivalence>)` ensures `== sorted_eq_spec(old@)`;
  `sort_and_uniquify_u32(&mut Vec<u32>)` ensures `== sort_uniq_spec(old@)` where
  `sort_uniq_spec(s) = unique_spec(sorted_u32_spec(s))` (`unique_spec` keeps `s[i]` iff
  `i == 0 || s[i-1] != s[i]`, i.e. `std::unique`). `unique_u32`, `eq_lt_exec`, `neg32_exec`.

**`offset_mapper.rs`**
- Spec state `SOm { eqs: Seq<Equivalence>, old_size, new_size }`; `OffsetMapper` (pub fields
  `equivalences`, `old_image_size`, `new_image_size`) has `View<V = SOm>`.
- Spec fns: `wadd`/`wsub` (u32 wrap), `src_end`, `naive_project_spec(new_size, unit, off)`,
  `upper_bound_spec(eqs, x)` (first index with `src_offset > x`), `efp_pos`,
  `extended_project_spec(om: SOm, off)`, `forward_project_all_spec(eqs, offs)`
  (`fp_state`/`fp_val` track `current` per offset, then `erase_invalid`),
  `prune_outer`/`find_next`/`zero_range`/`shrink_range`/`shrink_one` (the C++ loops),
  `drop_zero`, `prune_spec(eqs) = drop_zero(prune_outer(sorted_eq_spec(eqs), 0))`,
  `om_new_spec(eqs, old, new) = SOm { eqs: prune_spec(eqs), old, new }`.
- Exec (all `ensures r == spec`):
  - `OffsetMapper::new(eqs: Vec<Equivalence>, old: u32, new: u32) -> r` : `r@ == om_new_spec(eqs@, old, new)`
    and `sorted_src(r@.eqs)` (collect the `EquivalenceSource` stream into a Vec, then call this).
  - `OffsetMapper::from_sorted(eqs, old, new)` (C++ test constructor; `r@.eqs == eqs@`, no sortedness
    promised: call `extended_forward_project` only if you can show `sorted_src`).
  - `extended_forward_project(&self, off) -> u32`, **requires `sorted_src(self@.eqs)`**, ensures
    `== extended_project_spec(self@, off)`.
  - `forward_project_all(&self, offsets: &mut Vec<u32>)` ensures
    `final(offsets)@ == forward_project_all_spec(self@.eqs, old(offsets)@)` (no sortedness needed).
  - `naive_extended_forward_project(&self, unit: &Equivalence, off)`, `size()`.
  - `prune_equivalences_and_sort_by_source(&mut Vec<Equivalence>)` ensures `== prune_spec(old@)`.
  - `lemma_prune_sorted(eqs)`: `sorted_src(prune_spec(eqs))` (pruning preserves `src_offset` order;
    this is what makes the binary search sound).
- Quirks: empty mapper projects with the zero equivalence (C++ is UB / DCHECK, same as the
  unverified port). `naive_project_spec` computes `new_size - 1` in u32 like C++, so with
  `new_size == 0` it differs from the unverified port (which clamps to 0); callers have
  `new_size > 0` (constructors DCHECK it) and the differential tests use `new_size >= 1`.
  The ForwardProjectAll sentinel and wraparound `src_end` are exactly as in C++.

**`target_pool.rs`**
- `TargetPool { pub targets: Vec<u32> }` with `View<V = Seq<u32>>`.
- Spec fns on `Seq<u32>`: `lower_bound_spec` (first index with `t[i] >= x`),
  `key_for_nearest_offset_spec(t, x)` (empty pool gives 0, an invalid key), `key_is_valid_spec`,
  `offset_for_key_spec`, `insert_targets_spec(t, ts) = sort_uniq_spec(t + ts)`,
  `filter_and_project_spec(t, eqs) = sorted_u32_spec(forward_project_all_spec(eqs, t))` (no dedup).
- Exec: `new()`, `from_sorted(v)` (requires sorted), `insert_targets(&mut self, &[u32])`,
  `filter_and_project(&mut self, om: &OffsetMapper)`, `key_for_nearest_offset(&self, x)`
  (requires `sorted::<u32>(self@)`), `key_is_valid(key)`, `offset_for_key(key)` (requires valid).
  Mutators ensure `sorted::<u32>(final(self)@)` so a pool built through them always meets the
  precondition (`lemma_unique_sorted`, `lemma_sorted_u32` in `target_pool.rs`).
- Not ported (bookkeeping only, no effect on any result): `types`, `InsertTargets(source/references)`
  (5b can call `insert_targets` after collecting the stream/refs into a slice).

Not done in 5a: nothing from the task list. Notes for 5b: `OffsetMapper::new` /
`insert_targets` take owned/borrowed Vecs rather than the sources; the caller loops
`EquivalenceSource::get_next` / `TargetSource::get_next` (specs `eqs_spec`/`targets_spec`) and
passes the collected Vec, so `om_new_spec(eqs_spec(..), old, new)` is the mapper spec.

### 5b (done): trait, reference correction, wiring

`cargo verus verify -p zucchini-verified`: **302 verified, 0 errors**. No `assume`/`admit`/
`external_body`/`no_decreases`/`rlimit` in src (three `spinoff_prover` attributes in `literal.rs`
only). `nix develop -c cargo test` (workspace incl. C++ oracle and ELF fixtures) and
`cargo clippy --all-targets` are clean.

Files: `disasm_model.rs` (trait + uninterpreted fns), `refs_spec.rs` (spec of
`ApplyReferencesCorrection`), `refs.rs` (exec, generic over `D: Disasm`), `apply_spec.rs`
(`apply_element_spec` now calls `refs_spec::apply_refs_spec(old_region, img, e)`),
`apply.rs`, `apply_guards.rs`, `certify.rs`, `literal.rs`; in `crates/zucchini`: `impl Disasm
for Disassembler` (`disasm/mod.rs`), `apply.rs`, `lib.rs`; tests `crates/zucchini/tests/verified_exec.rs`.

#### The trusted contract (`disasm_model.rs`, verbatim signatures)

```rust
pub struct RefTraits { pub type_tag: u8, pub pool_tag: u8 }      // width dropped: unused by apply
pub struct Reference { pub location: u32, pub target: u32 }      // re-exported as zucchini::types::Reference

pub uninterp spec fn dm_parse(exe: u32, img: Seq<u8>) -> Option<nat>;        // MakeDisassemblerOfType + size()
pub uninterp spec fn dm_groups(exe: u32, img: Seq<u8>) -> Seq<RefTraits>;    // MakeReferenceGroups()
pub uninterp spec fn dm_read(exe: u32, img: Seq<u8>, tag: u8, lo: u32, hi: u32) -> Option<Seq<Reference>>;
pub uninterp spec fn dm_write_raw(exe: u32, parsed: Seq<u8>, tag: u8, cur: Seq<u8>, refs: Seq<Reference>) -> Option<Seq<u8>>;
pub open spec fn dm_write(..) = dm_write_raw(..) if its result has the length of `cur`, else None

pub trait Disasm: Sized {
    spec fn exe(&self) -> u32;  spec fn img(&self) -> Seq<u8>;
    fn make(exe: u32, img: &[u8]) -> (r: Option<(Self, usize)>)
        ensures r is Some <==> dm_parse(exe, img@) is Some,
                r is Some ==> (r->0).1 as nat == dm_parse(exe, img@)->0 && (r->0).0.exe() == exe && (r->0).0.img() == img@;
    fn groups(&self) -> (r: Vec<RefTraits>) ensures r@ == dm_groups(self.exe(), self.img());
    fn read(&mut self, tag: u8, lo: u32, hi: u32) -> (r: Option<Vec<Reference>>)
        ensures exe()/img() unchanged, match dm_read(exe, img, tag, lo, hi) { Some(s) => r is Some && r->0@ == s, None => r is None };
    fn write(&mut self, tag: u8, cur: &mut [u8], refs: &[Reference]) -> (ok: bool)
        ensures exe()/img() unchanged, ok == (dm_write(exe, img, tag, old(cur)@, refs@) is Some),
                ok ==> final(cur)@ == dm_write(exe, img, tag, old(cur)@, refs@)->0;
}
```

Because the `dm_*` functions have no definition, there is no axiom about them: the contract an
implementation must meet is exactly "each method is a deterministic function of its arguments
and of the `(exe, image)` the object was parsed from (no dependence on call history or global
state) and never panics". In particular the `Disassembler` enum's `try_read_references(...)
.ok()` (reader `CHECK`s become `None` = `Fatal`), `make_writer` + one `put_next` per reference
(writer errors = `false` = `Fatal`) and `make(..)` + `size()` (unported/unknown types give `None`)
must not consult anything but those inputs. (The writer's "snapshot" is the image the object
was parsed from, i.e. `self.img()`; the current image is the explicit `cur`.)

**Update (Phase 6, `docs/PHASE6.md`)**: for the PE types `Win32X86` / `Win32X64` the "does not panic"
half of this contract is no longer an assumption: `Disassembler::Win32X86 / Win32X64` are backed by the
Verus-verified `zucchini_verified::pe::win32::DisassemblerWin32`, proven total (no panic, no overflow,
in-bounds, terminating) for every input. Only determinism (true by construction) and the 64-bit platform
assumption (`global size_of usize == 8`, enforced at compile time by a `const` assertion) remain trusted for
PE elements. **Update (Phase 7, `docs/PHASE7.md`)**: the same now holds for all four ELF kinds (x86, x64, AArch32, AArch64); the no-panic assumption remains only for the glue listed in the Phase 7 final trust statement.

#### Modelling decisions

- NoOp is native: `apply_refs_spec` returns `Some(img)` iff the reference-delta buffer is empty;
  it uses no `dm_*`, so raw patches' theorems have the same meaning as before 5b.
- Whole-image reader is `GetReader(0, size)` with `size = old.len() as u32` (`disassembler.cc`).
- Pools iterate in ascending tag order (`do_pools` over 0..=255, `groups_of_pool` keeps group
  order); targets: `InsertTargets` per group, `FilterAndProject`, then the extra targets of the
  pool (absent pool = empty; trailing bytes = Fatal); per group a writer of
  `new_groups[type_tag].type_tag` (index out of range = Fatal, *not* provably unreachable:
  it depends on `dm_groups`), refs of all equivalences collected and written in ONE `dm_write`
  call on the current image. Equivalent to C++ because nothing reads the new image between
  `PutNext` calls (readers run on the old disassembler; projection, keys and deltas never look
  at the new image) and failures are all `Fatal`, so partial writes are unobservable.
- Key arithmetic `expected_key + delta` is `u32` wrapping (`key_t = uint32_t`, `int32_t` delta
  converted), location relocation `loc - src + dst` wraps in `u32`, `src_end` wraps.
- New guard (unreachable, proved): `base::checked_cast<offset_t>` of the image sizes (`apply_refs_dis`),
  with guard-free twin `apply_refs_ng` and `lemma_refs_guards` / `lemma_copy_len` /
  `lemma_raw_loop_len` in `apply_guards.rs`; `lemma_guards_unreachable` still holds.

#### Final statements

```
pub fn apply_verified<D: Disasm>(old: &[u8], patch: &[u8]) -> (r: Result<Vec<u8>, Status>)
    ensures match apply_spec(old@, patch@) { Ok(v) => r is Ok && r->Ok_0@ == v, Err(s) => r is Err && r->Err_0 == s },   // T3 (+T1: it verifies)
            r is Ok ==> parse_spec(patch@) is Some && r->Ok_0@.len() == ...new_size && crc32_spec(r->Ok_0@) == ...new_crc   // T2
pub fn certify<D: Disasm>(old: &[u8], new: &[u8], candidate: Vec<u8>) -> (r: Vec<u8>)
    requires 0 < old@.len() <= u32::MAX, 0 < new@.len() <= u32::MAX
    ensures apply_spec(old@, r@) == Ok::<Seq<u8>, Status>(new@)                                                         // T4
```
`apply_spec` is still a single function of `(old, patch)`; it now mentions `dm_*` through
`refs_spec` for non-NoOp elements. T4 is therefore relative to the trusted contract: with any
deterministic disassembler, applying with the same code yields `new`.

#### Tests and perf

- `crates/zucchini/tests/verified_exec.rs`: verified vs unverified apply on PE (`setup1<->setup2`)
  and ELF (i686 sed->grep, x86_64 hello->coreutils) patches, intact, ~300-400 mutations each
  (4/5 with the new CRC fixed so they reach the success path; mutations biased to the
  equivalence/reference-delta/extra-target regions) and corrupted old images; e.g. setup1->setup2:
  183 Ok, 138 Fatal, 32 InvalidNewImage, 148 PatchReadError, all agreeing. Also checks that
  `generate_patch` keeps the generator's candidate (certify never fell back).
- Oracle tests (`crates/zucchini-oracle`): `zucchini::apply` is now the verified path, so
  every existing PE/ELF test that applies (incl. hostile patches vs C++) exercises it; the
  verified-vs-unverified-vs-C++ agreement tests were updated to `apply_verified::<Disassembler>`.
- Perf (release, in-process, apply only): setup1->setup2 patch: unverified 8.8 ms, verified 13.5 ms
  (1.5x); chrome64_1->chrome64_2: 8.6 ms vs 12.3 ms (1.4x).

#### Notes

- `Verus` instability: the Phase 2 literal proofs went over rlimit when the crate grew; fixed by
  splitting lemmas and making `lit_gen` opaque (see `docs/PHASE2.md`), no rlimit raised.
- Not done: DEX/ZTF (not ported; `Disassembler::make` returns `None` so such elements are Fatal,
  as with the oracle build).
