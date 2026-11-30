//! Rust port of Chromium's Zucchini binary patcher.
//!
//! The public entry points (`apply_buffer`, `generate_buffer_raw`,
//! `generate_buffer`) are added in later stages.

#![forbid(unsafe_code)]

pub mod apply;
pub mod buffer_source;
pub mod crc32;
pub mod disasm;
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

/// Applies the serialized `patch` to `old`, returning the new image.
/// Patch parse failures are reported as `PatchReadError`.
pub fn apply(old: &[u8], patch: &[u8]) -> Result<Vec<u8>, Error> {
    let reader = patch::reader::EnsemblePatchReader::new(patch)?;
    apply_buffer(old, &reader)
}

/// Generates a serialized raw (no disassembler) patch from `old` to `new`.
pub fn generate_raw_patch(old: &[u8], new: &[u8]) -> Result<Vec<u8>, Error> {
    let writer = generate_buffer_raw(old, new)?;
    let mut out = Vec::with_capacity(writer.serialized_size());
    writer.serialize_into(&mut out)?;
    Ok(out)
}
