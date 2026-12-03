//! Oracle for differential testing: stock Chromium Zucchini (C++), reached through the C API of
//! the `zucchini-sys` crate (built from source with none of its patching features).
//!
//! The declarations below are hand-written from `shim/zucchini_c.h`. The C API has a raw switch:
//! `zucc_generate_options::raw` ("diffs both files as raw bytes"), equal to the CLI's `-raw`.

use std::ffi::{CStr, c_char, c_int};

// Make sure the static library is linked.
use zucchini_sys as _;

pub const ZUCC_OK: c_int = 0;
pub const ZUCC_BUFFER_SIZE: c_int = 101;
pub const ZUCC_CHECK_FAILED: c_int = 103;

#[repr(C)]
struct ZuccPatch {
    _private: [u8; 0],
}

#[repr(C)]
struct GenerateOptions {
    start_scan_at: u32,
    raw: c_int,
    imposed_matches: *const c_char,
}

#[repr(C)]
#[derive(Default)]
struct PatchHeader {
    major_version: u16,
    minor_version: u16,
    old_size: u32,
    old_crc: u32,
    new_size: u32,
    new_crc: u32,
}

unsafe extern "C" {
    fn zucc_generate(
        old_data: *const u8,
        old_len: usize,
        new_data: *const u8,
        new_len: usize,
        options: *const GenerateOptions,
        patch_out: *mut *mut ZuccPatch,
    ) -> c_int;
    fn zucc_patch_size(patch: *const ZuccPatch) -> usize;
    fn zucc_patch_write(patch: *const ZuccPatch, out: *mut u8, out_len: usize) -> c_int;
    fn zucc_patch_free(patch: *mut ZuccPatch);
    fn zucc_read_header(patch: *const u8, patch_len: usize, header_out: *mut PatchHeader) -> c_int;
    fn zucc_apply(
        old_data: *const u8,
        old_len: usize,
        patch: *const u8,
        patch_len: usize,
        new_out: *mut u8,
        new_len: usize,
    ) -> c_int;
    fn zucc_last_error() -> *const c_char;
}

/// Message of the last failed CHECK / fatal error on this thread.
pub fn last_error() -> String {
    // SAFETY: returns a valid NUL-terminated string valid until the next API call.
    unsafe { CStr::from_ptr(zucc_last_error()).to_string_lossy().into_owned() }
}

/// Generates a patch with the C++ implementation. `raw` selects `-raw` mode. Err holds the
/// C API result code (Zucchini status or 100+ API code).
pub fn cpp_generate(old: &[u8], new: &[u8], raw: bool) -> Result<Vec<u8>, i32> {
    cpp_generate_with(old, new, raw, None, 0)
}

/// [`cpp_generate`] with `zucc_generate_options::start_scan_at` and `imposed_matches`
/// (`-start-scan-at`, `-impose`). A spec containing a NUL byte cannot be passed (`Err(-2)`).
pub fn cpp_generate_with(
    old: &[u8],
    new: &[u8],
    raw: bool,
    imposed_matches: Option<&str>,
    start_scan_at: u32,
) -> Result<Vec<u8>, i32> {
    let imposed = match imposed_matches.map(std::ffi::CString::new) {
        Some(Ok(c)) => Some(c),
        Some(Err(_)) => return Err(-2),
        None => None,
    };
    let options = GenerateOptions {
        start_scan_at,
        raw: raw as c_int,
        imposed_matches: imposed.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
    };
    let mut patch: *mut ZuccPatch = std::ptr::null_mut();
    // SAFETY: pointers/lengths come from valid slices; options outlives the call.
    let rc = unsafe { zucc_generate(old.as_ptr(), old.len(), new.as_ptr(), new.len(), &options, &mut patch) };
    if rc != ZUCC_OK {
        return Err(rc);
    }
    // SAFETY: patch is a valid handle on success; the buffer has exactly zucc_patch_size bytes.
    unsafe {
        let mut out = vec![0u8; zucc_patch_size(patch)];
        let rc = zucc_patch_write(patch, out.as_mut_ptr(), out.len());
        zucc_patch_free(patch);
        if rc != ZUCC_OK { Err(rc) } else { Ok(out) }
    }
}

/// Applies `patch` to `old` with the C++ implementation (checks both CRCs). Patches claiming a
/// result larger than `max_new_size` are refused with `Err(-1)` before allocating.
pub fn cpp_apply_limited(old: &[u8], patch: &[u8], max_new_size: usize) -> Result<Vec<u8>, i32> {
    let mut header = PatchHeader::default();
    // SAFETY: valid slice and header pointers.
    let rc = unsafe { zucc_read_header(patch.as_ptr(), patch.len(), &mut header) };
    if rc != ZUCC_OK {
        return Err(rc);
    }
    if header.new_size as usize > max_new_size {
        return Err(-1);
    }
    let mut out = vec![0u8; header.new_size as usize];
    // SAFETY: out has exactly new_size bytes, as required.
    let rc = unsafe { zucc_apply(old.as_ptr(), old.len(), patch.as_ptr(), patch.len(), out.as_mut_ptr(), out.len()) };
    if rc == ZUCC_OK { Ok(out) } else { Err(rc) }
}

/// Applies `patch` to `old` with the C++ implementation.
pub fn cpp_apply(old: &[u8], patch: &[u8]) -> Result<Vec<u8>, i32> {
    cpp_apply_limited(old, patch, usize::MAX)
}
