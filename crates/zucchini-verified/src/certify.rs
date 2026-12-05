//! Phase 2: certification of untrusted patch candidates. See
//! `docs/PHASE2.md`.

use vstd::prelude::*;

use crate::apply::{apply, apply_verified};
use crate::disasm_model::Disasm;
use crate::literal::literal_patch;
use crate::apply_spec::Status;
#[cfg(verus_keep_ghost)]
use crate::apply_spec::apply_spec;

verus! {

/// Byte equality of two slices, with a verified loop.
pub fn bytes_equal(a: &[u8], b: &[u8]) -> (r: bool)
    ensures
        r == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            a@.len() == b@.len(),
            0 <= i <= a@.len(),
            forall|j: int| 0 <= j < i ==> a@[j] == b@[j],
        decreases a@.len() - i,
    {
        if a[i] != b[i] {
            proof {
                assert(a@[i as int] != b@[i as int]);
            }
            return false;
        }
        i += 1;
    }
    proof {
        assert(a@ =~= b@);
    }
    true
}

/// Returns `candidate` if it provably (by running the verified applier)
/// reproduces `new` from `old`, otherwise the literal fallback patch. Either
/// way the result applies to exactly `new` (theorem T4). The candidate is
/// untrusted: nothing is relied on.
pub fn certify<D: Disasm>(old: &[u8], new: &[u8], candidate: Vec<u8>) -> (r: Vec<u8>)
    requires
        0 < old@.len() <= 0xFFFF_FFFF,
        0 < new@.len() <= 0xFFFF_FFFF,
    ensures
        apply_spec(old@, r@) == Ok::<Seq<u8>, Status>(new@),
{
    match apply_verified::<D>(old, &candidate) {
        Ok(v) => {
            if bytes_equal(&v, new) {
                candidate
            } else {
                literal_patch(old, new)
            }
        },
        Err(_) => literal_patch(old, new),
    }
}

/// Non-generic [`certify`] with the verified dispatcher (`dispatch.rs`; the
/// only assumption is `disasm_link.rs`).
pub fn certify_patch(old: &[u8], new: &[u8], candidate: Vec<u8>) -> (r: Vec<u8>)
    requires
        0 < old@.len() <= 0xFFFF_FFFF,
        0 < new@.len() <= 0xFFFF_FFFF,
    ensures
        apply_spec(old@, r@) == Ok::<Seq<u8>, Status>(new@),
{
    certify::<crate::dispatch::VerifiedDisassembler>(old, new, candidate)
}

/// Verified entry point with the size check inside verified code. Returns
/// `Some` exactly when both files are non-empty and at most `u32::MAX` bytes;
/// the patch then applies to exactly `new` (T4). `candidate` is untrusted;
/// `None` yields the literal patch.
#[allow(clippy::len_zero)]
pub fn certified_patch(old: &[u8], new: &[u8], candidate: Option<Vec<u8>>) -> (r: Option<Vec<u8>>)
    ensures
        r is Some <==> (0 < old@.len() <= 0xFFFF_FFFF && 0 < new@.len() <= 0xFFFF_FFFF),
        r is Some ==> apply_spec(old@, r->Some_0@) == Ok::<Seq<u8>, Status>(new@),
{
    if old.len() == 0 || new.len() == 0 || old.len() > 0xFFFF_FFFF || new.len() > 0xFFFF_FFFF {
        return None;
    }
    match candidate {
        Some(c) => Some(certify_patch(old, new, c)),
        None => Some(literal_patch(old, new)),
    }
}

/// Round trip: for all `old`, `new` (non-empty, at most 4 GiB) and any
/// untrusted `candidate`, `apply(old, certified patch) == Ok(new)`.
pub fn roundtrip(old: &[u8], new: &[u8], candidate: Option<Vec<u8>>) -> (r: Result<Vec<u8>, Status>)
    requires
        0 < old@.len() <= 0xFFFF_FFFF,
        0 < new@.len() <= 0xFFFF_FFFF,
    ensures
        r is Ok && r->Ok_0@ == new@,
{
    let p = certified_patch(old, new, candidate);
    match p {
        Some(patch) => apply(old, &patch),
        None => Err(Status::Fatal),
    }
}

} // verus!
