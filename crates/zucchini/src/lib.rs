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
pub mod integration;
pub mod io_utils;
pub mod r#gen;
pub mod offset_mapper;
pub mod patch;
pub mod status;
pub mod target_pool;
pub mod tools;
pub mod types;
pub mod varint;

pub use apply::apply_buffer;
pub use r#gen::{generate_buffer, generate_buffer_raw};
pub use element_detection::Formats;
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
    generate_total(old, new, || generate_raw_patch_uncertified(old, new), None::<fn() -> Result<Vec<u8>, Error>>)
}

/// Runs a candidate generator; a panic yields `None`.
fn run_guarded<F: FnOnce() -> Result<Vec<u8>, Error>>(f: F) -> Option<Result<Vec<u8>, Error>> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).ok()
}

/// Total generation (Phase 11, `docs/PHASE11.md`). `primary` is the untrusted
/// generator, `fallback` (if any) the raw generator tried when `primary`
/// fails. An `Err` or panic yields no candidate; the verified
/// `certified_patch` then returns a proven patch whenever both files are
/// non-empty and at most `u32::MAX` bytes. Otherwise the uncertified
/// outcome (candidate or error) is returned as is.
#[doc(hidden)]
pub fn generate_total<P, Q>(old: &[u8], new: &[u8], primary: P, fallback: Option<Q>) -> Result<Vec<u8>, Error>
where
    P: FnOnce() -> Result<Vec<u8>, Error>,
    Q: FnOnce() -> Result<Vec<u8>, Error>,
{
    let mut outcome = run_guarded(primary);
    if let (false, Some(fb)) = (matches!(outcome, Some(Ok(_))), fallback) {
        let second = run_guarded(fb);
        if second.is_some() {
            outcome = second;
        }
    }
    // This size test only decides whether the (possibly huge) candidate is
    // moved into the verified function or kept for the uncertified return;
    // `certified_patch` makes the authoritative decision.
    let likely = !old.is_empty()
        && !new.is_empty()
        && u32::try_from(old.len()).is_ok()
        && u32::try_from(new.len()).is_ok();
    let (candidate, kept) = match outcome {
        Some(Ok(c)) if likely => (Some(c), None),
        other => (None, other),
    };
    match zucchini_verified::certify::certified_patch(old, new, candidate) {
        Some(p) => Ok(p),
        None => match kept {
            Some(r) => r,
            None => Err(Error::new(Status::Fatal, "patch generation failed")),
        },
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
    generate_patch_with(old, new, &GenerateOptions::default())
}

/// Options of patch generation (C++ `GenerateOptions`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GenerateOptions {
    /// Generate a raw patch (`-raw`): no element scanning.
    pub raw: bool,
    /// Imposed matches (`-impose=`), format `"#+#=#+#,..."`; see
    /// `gen::imposed_ensemble_matcher`. `None` or empty means default detection.
    /// Takes precedence over `raw`. Invalid specs fall back to a raw patch, as in C++.
    pub imposed_matches: Option<String>,
    /// File offset at which to start element detection (`-start-scan-at=`).
    /// Meaningless (ignored) with `raw` or imposed matches, as in C++.
    pub start_scan_at: Option<u32>,
    /// Optional executable formats considered by element detection (Rust-specific; C++ fixes
    /// this at compile time). Default: WIN + ELF only, as the stock oracle.
    pub formats: Formats,
}

/// Generates a serialized patch with `opts`, certified like [`generate_patch`]
/// (and [`generate_raw_patch`] for `raw` without imposed matches): when both
/// files are non-empty and at most `u32::MAX` bytes the result is proven to
/// reproduce `new`, otherwise the uncertified candidate is returned. A
/// non-raw candidate that fails to generate falls back to the raw patch.
pub fn generate_patch_with(old: &[u8], new: &[u8], opts: &GenerateOptions) -> Result<Vec<u8>, Error> {
    let imposed = opts.imposed_matches.as_deref().is_some_and(|s| !s.is_empty());
    let fallback = if !opts.raw || imposed { Some(|| generate_raw_patch_uncertified(old, new)) } else { None };
    generate_total(old, new, || generate_patch_with_uncertified(old, new, opts), fallback)
}

/// [`generate_patch_with`] without certification. Used by differential tests.
#[doc(hidden)]
pub fn generate_patch_with_uncertified(old: &[u8], new: &[u8], opts: &GenerateOptions) -> Result<Vec<u8>, Error> {
    let writer = r#gen::generate_buffer_with_formats(
        old,
        new,
        opts.raw,
        opts.imposed_matches.as_deref().unwrap_or(""),
        opts.start_scan_at.unwrap_or(0),
        opts.formats,
    )?;
    let mut out = Vec::with_capacity(writer.serialized_size());
    writer.serialize_into(&mut out)?;
    Ok(out)
}

/// [`generate_patch`] without the apply-and-compare safety net. Used by
/// differential tests that compare generator output with C++.
#[doc(hidden)]
pub fn generate_patch_unchecked(old: &[u8], new: &[u8]) -> Result<Vec<u8>, Error> {
    generate_patch_with_uncertified(old, new, &GenerateOptions::default())
}
