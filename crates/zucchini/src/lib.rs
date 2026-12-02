//! Rust port of Chromium's Zucchini binary patcher.
//!
//! The public entry points (`apply_buffer`, `generate_buffer_raw`,
//! `generate_buffer`) are added in later stages.

#![forbid(unsafe_code)]

pub mod apply;
pub mod buffer_source;
pub mod crc32;
pub mod disasm;
pub mod element_detection;
pub mod r#gen;
pub mod offset_mapper;
pub mod patch;
pub mod status;
pub mod target_pool;
pub mod types;
pub mod varint;

pub use apply::apply_buffer;
pub use r#gen::{generate_buffer, generate_buffer_raw};
pub use status::{Error, Status};

/// Applies the serialized `patch` to `old`, returning the new image, through the
/// formally verified applier for every patch; see `apply`.
/// Patch parse failures are reported as `PatchReadError`. The patch bytes go
/// straight to the verified parser; the unverified `EnsemblePatchReader` is not
/// run on this path.
pub fn apply(old: &[u8], patch: &[u8]) -> Result<Vec<u8>, Error> {
    apply::apply_verified(old, patch)
}

/// Generates a serialized raw (no disassembler) patch from `old` to `new`.
///
/// The output is certified (Phase 2, theorem T4 in `docs/PHASE2.md`): when
/// both files are non-empty and at most `u32::MAX` bytes, the returned patch
/// is proven to make the verified applier reproduce `new` exactly. The
/// generator's candidate is kept when the verified apply reproduces `new`;
/// otherwise a proven literal patch (the whole new file as extra data) is
/// returned. Empty files cannot be expressed in patch format 2.0 (a C++
/// limitation), so for them the uncertified candidate is returned as is.
pub fn generate_raw_patch(old: &[u8], new: &[u8]) -> Result<Vec<u8>, Error> {
    let candidate = generate_raw_patch_uncertified(old, new)?;
    let certifiable = !old.is_empty()
        && !new.is_empty()
        && u32::try_from(old.len()).is_ok()
        && u32::try_from(new.len()).is_ok();
    if certifiable {
        Ok(zucchini_verified::certify::certify::<disasm::Disassembler>(old, new, candidate))
    } else {
        Ok(candidate)
    }
}

/// The raw generator's output without the Phase 2 certification step.
/// Used by differential tests that compare generator output with C++.
#[doc(hidden)]
pub fn generate_raw_patch_uncertified(old: &[u8], new: &[u8]) -> Result<Vec<u8>, Error> {
    let writer = generate_buffer_raw(old, new)?;
    let mut out = Vec::with_capacity(writer.serialized_size());
    writer.serialize_into(&mut out)?;
    Ok(out)
}

/// Like `apply` but always uses the unverified port of `zucchini_apply.cc`.
/// Reference implementation for the differential tests of the verified apply.
#[doc(hidden)]
pub fn apply_unverified(old: &[u8], patch: &[u8]) -> Result<Vec<u8>, Error> {
    let reader = patch::reader::EnsemblePatchReader::new(patch)?;
    apply::apply_buffer_unverified(old, &reader)
}

/// Generates a serialized default (non-raw) patch from `old` to `new`: PE
/// (Win32 x86/x64) and ELF images found in either file are patched with
/// reference awareness, everything else as raw data, like stock Zucchini.
///
/// Certified (theorem T4 over all patches, `docs/PHASE5.md`): when both files
/// are non-empty and at most `u32::MAX` bytes, the returned patch satisfies
/// `apply_spec(old, patch) == Ok(new)`. The generator's candidate is kept when
/// the verified apply (with this crate's disassemblers) reproduces `new`;
/// otherwise the literal patch is returned. Otherwise (empty or huge inputs)
/// the uncertified generator output is returned, falling back to the raw patch
/// if the candidate fails to generate.
pub fn generate_patch(old: &[u8], new: &[u8]) -> Result<Vec<u8>, Error> {
    let certifiable = !old.is_empty()
        && !new.is_empty()
        && u32::try_from(old.len()).is_ok()
        && u32::try_from(new.len()).is_ok();
    match generate_patch_unchecked(old, new) {
        Ok(candidate) if certifiable => Ok(zucchini_verified::certify::certify::<
            disasm::Disassembler,
        >(old, new, candidate)),
        Ok(candidate) => Ok(candidate),
        Err(_) => generate_raw_patch(old, new),
    }
}

/// [`generate_patch`] without the apply-and-compare safety net. Used by
/// differential tests that compare generator output with C++.
#[doc(hidden)]
pub fn generate_patch_unchecked(old: &[u8], new: &[u8]) -> Result<Vec<u8>, Error> {
    let writer = generate_buffer(old, new)?;
    let mut out = Vec::with_capacity(writer.serialized_size());
    writer.serialize_into(&mut out)?;
    Ok(out)
}
