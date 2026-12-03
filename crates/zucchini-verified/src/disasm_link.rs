//! THE trust boundary of the verified applier (Phase 8, `docs/PHASE8.md`).
//!
//! This is the only file of `zucchini-verified/src` that contains
//! `#[verifier::external_body]` (the escape grep in `docs/PHASE1.md` must list
//! only this file). Each method below is one call into the verified dispatcher
//! `dispatch.rs`; the dispatcher itself is fully verified (T1: total, no panic).
//!
//! ASSUMED, exactly: the verified exec code is *deterministic*. Its results
//! (`make`'s success and size, `groups`, `read`, `write`) are a function of
//! `(exe code, the image it was parsed from, the call arguments)` and nothing
//! else (no call history, no globals), which is what the uninterpreted spec
//! functions `dm_parse`, `dm_groups`, `dm_read`, `dm_write_raw` of
//! `disasm_model.rs` express: the same `(exe, image, args)` always give the
//! same result. The model's `ensures` clauses are exactly this statement, with
//! `exe()`/`img()` the ghost identity stored in `make` (proved in `dispatch.rs`
//! for the identity, not taken on trust).
//!
//! Why it cannot be proven: `dm_*` are uninterpreted by design. Linking them to
//! the exec code would need a functional specification of what a disassembler
//! returns (which references, which writes), i.e. a spec of PE/ELF/ARM parsing
//! as large as the code. We deliberately do not trust *what* is found, only
//! that the answer is a function of the inputs, which makes `apply_spec` a
//! well-defined function. Safe Rust without interior mutability or globals is
//! deterministic by construction. The contract also requires that results do
//! not depend on call history: the only state carried across calls is lazy
//! memoization (reloc blocks, abs32 / rel32 locations parsed on first use),
//! which is itself a function of the parse-time image, so it cannot change any
//! later answer. Writer state (e.g. abs32 writers) lives inside one `write`
//! call (a fresh writer per call), and mixers are not used by apply.

use vstd::prelude::*;

use crate::disasm_model::{Disasm, Reference, RefTraits};
use crate::dispatch::VerifiedDisassembler;

verus! {

impl Disasm for VerifiedDisassembler {
    open spec fn exe(&self) -> u32 {
        self.exe
    }

    open spec fn img(&self) -> Seq<u8> {
        self.img@
    }

    #[verifier::external_body]
    fn make(exe: u32, img: &[u8]) -> (r: Option<(Self, usize)>) {
        VerifiedDisassembler::make(exe, img)
    }

    #[verifier::external_body]
    fn groups(&self) -> (r: Vec<RefTraits>) {
        VerifiedDisassembler::groups(self)
    }

    #[verifier::external_body]
    fn read(&mut self, tag: u8, lo: u32, hi: u32) -> (r: Option<Vec<Reference>>) {
        VerifiedDisassembler::read(self, tag, lo, hi)
    }

    #[verifier::external_body]
    fn write(&mut self, tag: u8, cur: &mut [u8], refs: &[Reference]) -> (ok: bool) {
        VerifiedDisassembler::write(self, tag, cur, refs)
    }
}

} // verus!
