//! Verus-verified Win32 PE disassembler (Phases 6a/6b, see `docs/PHASE6.md`):
//! address translation, header readers, reloc / abs32 / rel32 reference
//! readers and writers, the rel32 finder and `DisassemblerWin32`. Proven:
//! total (no panic, no overflow, in-bounds, terminating).

#![allow(
    clippy::ptr_arg,
    clippy::new_without_default,
    clippy::manual_map,
    clippy::len_zero,
    clippy::manual_is_multiple_of,
    clippy::needless_return,
    clippy::collapsible_if,
    clippy::collapsible_else_if,
    clippy::vec_init_then_push,
    clippy::single_match,
    unused_braces
)]

use vstd::prelude::*;

pub mod abs32_utils;
pub mod address_translator;
pub mod rel32_finder;
pub mod rel32_utils;
pub mod reloc_win32;
pub mod type_win_pe;
pub mod win32;

verus! {

// TRUSTED PLATFORM ASSUMPTION: a 64-bit target (`usize` is 8 bytes). The port and
// C++ presume a 64-bit `size_t` for the offset arithmetic, and the proofs use it
// (`u32 as usize` additions cannot overflow). rustc does not check this
// declaration, so the `const _` assertion after this block makes a 32-bit build
// fail at compile time. See `docs/PHASE6.md`.
global size_of usize == 8;

/// Failure where the unverified port returns `Err(Status::Fatal)` (C++ `CHECK`
/// aborts or out-of-bounds writes).
#[derive(Clone, Copy)]
#[derive(Debug)]
pub struct Fatal {}

/// libstdc++ `std::upper_bound` (bits/stl_algo.h, the `len`/`half` loop) with
/// the predicate `x < v[i]`. An exact transliteration, so the result is well
/// defined (and equals C++) even when `v` is not sorted. Result `<= v.len()`.
pub fn upper_bound(v: &[u32], x: usize) -> (r: usize)
    ensures
        r <= v.len(),
{
    let mut first: usize = 0;
    let mut len: usize = v.len();
    while len > 0
        invariant
            first + len <= v.len(),
        decreases len,
    {
        let half = len / 2;
        let middle = first + half;
        if x < (v[middle] as usize) {
            len = half;
        } else {
            first = middle + 1;
            len = len - half - 1;
        }
    }
    first
}

/// libstdc++ `std::lower_bound` (bits/stl_algobase.h, the `len`/`half` loop)
/// with the predicate `v[i] < x`. Exact transliteration, well defined on
/// unsorted input. Result `<= v.len()`.
pub fn lower_bound(v: &[u32], x: usize) -> (r: usize)
    ensures
        r <= v.len(),
{
    let mut first: usize = 0;
    let mut len: usize = v.len();
    while len > 0
        invariant
            first + len <= v.len(),
        decreases len,
    {
        let half = len / 2;
        let middle = first + half;
        if (v[middle] as usize) < x {
            first = middle + 1;
            len = len - half - 1;
        } else {
            len = half;
        }
    }
    first
}

} // verus!

// Fail loudly on non-64-bit targets: `global size_of usize == 8` is only an
// assumption for the verifier, rustc would happily build it for 32 bits.
const _: () = assert!(usize::BITS == 64);
