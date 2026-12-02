//! The trusted disassembler boundary (Phase 5b, see `docs/PHASE5.md`).
//!
//! The verified crate cannot depend on the disassemblers (they live in the
//! unverified `crates/zucchini`). It states what it needs from them as
//! *uninterpreted* spec functions `dm_*` plus a trait [`Disasm`] whose methods
//! are specified to compute exactly those functions. Because the `dm_*`
//! functions have no definition, the only thing an implementation must provide
//! is **determinism**: every method is a function of its arguments and of the
//! `(exe type, image)` the object was parsed from, with no dependence on call
//! history or global state, and it never panics. Nothing about *which*
//! references a disassembler finds is trusted; any deterministic disassembler
//! gives a well-defined `apply_spec`.
//!
//! What C++ does (`zucchini_apply.cc`, `disassembler.cc`) and how it is
//! modelled:
//!
//! - `MakeDisassemblerOfType(image, exe_type)` and the check
//!   `disasm->size() != image.size()`: [`dm_parse`] (`None` = null disassembler,
//!   `Some(n)` = `size()`); `Disasm::make` returns the object and `n`.
//! - `old_disasm->MakeReferenceGroups()` / `new_disasm->MakeReferenceGroups()`:
//!   [`dm_groups`].
//! - `ReferenceGroup::GetReader(lo, hi, disasm)` (the whole-image variant is
//!   `GetReader(0, size)`; see `disassembler.cc`): [`dm_read`], all references
//!   of group `tag` in `[lo, hi)` in reader order. A reader failure (the Rust
//!   port's `try_read_references` returns `Err` where C++ would `CHECK`) is
//!   `None`, which the apply spec turns into `Fatal`.
//! - `ReferenceGroup::GetWriter(new_image, new_disasm)` + one `PutNext` per
//!   reference: [`dm_write`]. C++ creates a writer per (pool, group) on the
//!   current new image (the disassembler having been parsed from the image
//!   after the raw delta step), and some writers keep state across `PutNext`
//!   (ARM mixers) or read from the parse-time snapshot (reloc writers). So the
//!   model of a writer is a function of
//!   `(exe, parsed image, tag, current image, whole reference sequence)`.
//!   Collecting all references of a group across all equivalences and writing
//!   them in one call is equivalent to the interleaved C++ order because
//!   nothing reads the new image between two `PutNext` calls (readers run on the
//!   *old* disassembler; the delta, target and projection computations never
//!   look at the new image). A writer failure is `None` (`Fatal`).
//!
//! `NoOp` is *not* routed through this module: the apply spec handles it
//! natively (no groups, no parse), so a raw patch's spec depends on no
//! uninterpreted function.

use vstd::prelude::*;

verus! {

/// `ReferenceTypeTraits`, without `width` (not used by apply).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RefTraits {
    pub type_tag: u8,
    pub pool_tag: u8,
}

/// `Reference`: a location and the target it points to (`offset_t` = u32).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Reference {
    pub location: u32,
    pub target: u32,
}

// ---------------------------------------------------------------------------
// Uninterpreted functions: "what the disassembler for `exe` does on `img`".
// ---------------------------------------------------------------------------

/// `MakeDisassemblerOfType(img, exe)`: `None` on failure, else `size()`.
pub uninterp spec fn dm_parse(exe: u32, img: Seq<u8>) -> Option<nat>;

/// `MakeReferenceGroups()` of the disassembler parsed from `img`.
pub uninterp spec fn dm_groups(exe: u32, img: Seq<u8>) -> Seq<RefTraits>;

/// `GetReader(lo, hi, disasm)` for group `tag`, drained: all references.
/// `None` where C++ aborts (reader `CHECK`).
pub uninterp spec fn dm_read(exe: u32, img: Seq<u8>, tag: u8, lo: u32, hi: u32) -> Option<
    Seq<Reference>,
>;

/// Raw writer result: the image after `GetWriter(cur, disasm)` (disasm parsed
/// from `parsed`) received `PutNext(r)` for each `r` of `refs` in order.
pub uninterp spec fn dm_write_raw(
    exe: u32,
    parsed: Seq<u8>,
    tag: u8,
    cur: Seq<u8>,
    refs: Seq<Reference>,
) -> Option<Seq<u8>>;

/// A writer never changes the image length (it writes in place); a result of a
/// different length counts as failure. This keeps the contract satisfiable by
/// any in-place writer.
pub open spec fn dm_write(
    exe: u32,
    parsed: Seq<u8>,
    tag: u8,
    cur: Seq<u8>,
    refs: Seq<Reference>,
) -> Option<Seq<u8>> {
    match dm_write_raw(exe, parsed, tag, cur, refs) {
        Some(s) => if s.len() == cur.len() {
            Some(s)
        } else {
            None
        },
        None => None,
    }
}

/// The trusted contract. An implementation must be a deterministic function of
/// (exe type, image parsed from, arguments), must not panic, and must satisfy
/// the `ensures` below; `exe()`/`img()` are the ghost identity of the object.
pub trait Disasm: Sized {
    spec fn exe(&self) -> u32;

    spec fn img(&self) -> Seq<u8>;

    /// `MakeDisassemblerOfType` and `size()`.
    fn make(exe: u32, img: &[u8]) -> (r: Option<(Self, usize)>)
        ensures
            r is Some <==> dm_parse(exe, img@) is Some,
            r is Some ==> {
                &&& (r->0).1 as nat == dm_parse(exe, img@)->0
                &&& (r->0).0.exe() == exe
                &&& (r->0).0.img() == img@
            },
    ;

    /// `MakeReferenceGroups()`.
    fn groups(&self) -> (r: Vec<RefTraits>)
        ensures
            r@ == dm_groups(self.exe(), self.img()),
    ;

    /// Drained `GetReader(lo, hi)` of group `tag`.
    fn read(&mut self, tag: u8, lo: u32, hi: u32) -> (r: Option<Vec<Reference>>)
        ensures
            final(self).exe() == old(self).exe(),
            final(self).img() == old(self).img(),
            match dm_read(old(self).exe(), old(self).img(), tag, lo, hi) {
                Some(s) => r is Some && r->0@ == s,
                None => r is None,
            },
    ;

    /// `GetWriter(cur)` + `PutNext` for every reference; `self` was parsed
    /// from the image the writer's snapshot semantics refer to.
    fn write(&mut self, tag: u8, cur: &mut [u8], refs: &[Reference]) -> (ok: bool)
        ensures
            final(self).exe() == old(self).exe(),
            final(self).img() == old(self).img(),
            ok == (dm_write(old(self).exe(), old(self).img(), tag, old(cur)@, refs@) is Some),
            ok ==> final(cur)@ == dm_write(
                old(self).exe(),
                old(self).img(),
                tag,
                old(cur)@,
                refs@,
            )->0,
    ;
}

} // verus!
