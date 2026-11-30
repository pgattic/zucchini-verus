//! Port of `patch_writer.{h,cc}`. Sinks append to in-memory vectors and
//! serialize by appending to a `Vec<u8>`.

use std::collections::BTreeMap;

use crate::crc32::calculate_crc32;
use crate::patch::header::{
    MAGIC, PATCH_ELEMENT_HEADER_SIZE, PATCH_HEADER_SIZE, PatchElementHeader, PatchHeader,
    RawDeltaUnit,
};
use crate::status::{Error, Status};
use crate::types::{
    ElementMatch, Equivalence, MAJOR_VERSION, MINOR_VERSION, NO_POOL_TAG, Offset, PoolTag,
    disassembler_version_of_type,
};
use crate::varint::{encode_var_int32, encode_var_uint32};

fn write_err(reason: &'static str) -> Error {
    Error::new(Status::PatchWriteError, reason)
}

/// Appends the serialization of `element_match` (22-byte header). Fails if the
/// old and new executable types differ or a field does not fit in `u32`.
pub fn serialize_element_match(
    element_match: &ElementMatch,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    if !element_match.is_valid() {
        return Err(write_err("ElementMatch has mismatched executable types."));
    }
    let cast = |v: usize| u32::try_from(v).map_err(|_| write_err("Element field exceeds u32."));
    let header = PatchElementHeader {
        old_offset: cast(element_match.old_element.offset)?,
        old_length: cast(element_match.old_element.size)?,
        new_offset: cast(element_match.new_element.offset)?,
        new_length: cast(element_match.new_element.size)?,
        exe_type: element_match.exe_type().to_u32(),
        version: disassembler_version_of_type(element_match.exe_type()),
    };
    header.write(out);
    Ok(())
}

/// Size in bytes of a serialized element match.
pub fn serialized_element_match_size(_element_match: &ElementMatch) -> usize {
    PATCH_ELEMENT_HEADER_SIZE
}

/// Appends `buffer` as a `u32` length followed by its content.
pub fn serialize_buffer(buffer: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    let size = u32::try_from(buffer.len()).map_err(|_| write_err("Buffer exceeds u32 size."))?;
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(buffer);
    Ok(())
}

/// Size in bytes of a serialized buffer.
pub fn serialized_buffer_size(buffer: &[u8]) -> usize {
    4 + buffer.len()
}

/// Sink for equivalences; they must be given by increasing `dst_offset`.
#[derive(Debug, Clone, Default)]
pub struct EquivalenceSink {
    src_skip: Vec<u8>,
    dst_skip: Vec<u8>,
    copy_count: Vec<u8>,
    src_offset: Offset,
    dst_offset: Offset,
}

impl EquivalenceSink {
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a sink from already-encoded streams.
    pub fn from_parts(src_skip: Vec<u8>, dst_skip: Vec<u8>, copy_count: Vec<u8>) -> Self {
        EquivalenceSink { src_skip, dst_skip, copy_count, src_offset: 0, dst_offset: 0 }
    }

    pub fn put_next(&mut self, equivalence: Equivalence) {
        debug_assert!(equivalence.dst_offset >= self.dst_offset);
        // Wrapping u32 difference, reinterpreted as i32 (zigzag-encoded).
        let src_diff = equivalence.src_offset.wrapping_sub(self.src_offset);
        encode_var_int32(src_diff as i32, &mut self.src_skip);
        encode_var_uint32(equivalence.dst_offset.wrapping_sub(self.dst_offset), &mut self.dst_skip);
        encode_var_uint32(equivalence.length, &mut self.copy_count);
        self.src_offset = equivalence.src_offset.wrapping_add(equivalence.length);
        self.dst_offset = equivalence.dst_offset.wrapping_add(equivalence.length);
    }

    pub fn serialized_size(&self) -> usize {
        serialized_buffer_size(&self.src_skip)
            + serialized_buffer_size(&self.dst_skip)
            + serialized_buffer_size(&self.copy_count)
    }

    pub fn serialize_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        serialize_buffer(&self.src_skip, out)?;
        serialize_buffer(&self.dst_skip, out)?;
        serialize_buffer(&self.copy_count, out)
    }
}

/// Sink for extra data.
#[derive(Debug, Clone, Default)]
pub struct ExtraDataSink {
    extra_data: Vec<u8>,
}

impl ExtraDataSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_parts(extra_data: Vec<u8>) -> Self {
        ExtraDataSink { extra_data }
    }

    pub fn put_next(&mut self, region: &[u8]) {
        self.extra_data.extend_from_slice(region);
    }

    pub fn serialized_size(&self) -> usize {
        serialized_buffer_size(&self.extra_data)
    }

    pub fn serialize_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        serialize_buffer(&self.extra_data, out)
    }
}

/// Sink for raw delta; deltas must be given by increasing `copy_offset`.
#[derive(Debug, Clone, Default)]
pub struct RawDeltaSink {
    raw_delta_skip: Vec<u8>,
    raw_delta_diff: Vec<u8>,
    copy_offset_compensation: Offset,
}

impl RawDeltaSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_parts(raw_delta_skip: Vec<u8>, raw_delta_diff: Vec<u8>) -> Self {
        RawDeltaSink { raw_delta_skip, raw_delta_diff, copy_offset_compensation: 0 }
    }

    pub fn put_next(&mut self, delta: RawDeltaUnit) {
        debug_assert!(delta.copy_offset >= self.copy_offset_compensation);
        encode_var_uint32(
            delta.copy_offset.wrapping_sub(self.copy_offset_compensation),
            &mut self.raw_delta_skip,
        );
        self.copy_offset_compensation = delta.copy_offset.wrapping_add(1);
        self.raw_delta_diff.push(delta.diff as u8);
    }

    pub fn serialized_size(&self) -> usize {
        serialized_buffer_size(&self.raw_delta_skip) + serialized_buffer_size(&self.raw_delta_diff)
    }

    pub fn serialize_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        serialize_buffer(&self.raw_delta_skip, out)?;
        serialize_buffer(&self.raw_delta_diff, out)
    }
}

/// Sink for reference deltas.
#[derive(Debug, Clone, Default)]
pub struct ReferenceDeltaSink {
    reference_delta: Vec<u8>,
}

impl ReferenceDeltaSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_parts(reference_delta: Vec<u8>) -> Self {
        ReferenceDeltaSink { reference_delta }
    }

    pub fn put_next(&mut self, diff: i32) {
        encode_var_int32(diff, &mut self.reference_delta);
    }

    pub fn serialized_size(&self) -> usize {
        serialized_buffer_size(&self.reference_delta)
    }

    pub fn serialize_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        serialize_buffer(&self.reference_delta, out)
    }
}

/// Sink for additional targets; targets must be given in increasing order.
#[derive(Debug, Clone, Default)]
pub struct TargetSink {
    extra_targets: Vec<u8>,
    target_compensation: Offset,
}

impl TargetSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_parts(extra_targets: Vec<u8>) -> Self {
        TargetSink { extra_targets, target_compensation: 0 }
    }

    pub fn put_next(&mut self, target: u32) {
        debug_assert!(target >= self.target_compensation);
        encode_var_uint32(target.wrapping_sub(self.target_compensation), &mut self.extra_targets);
        self.target_compensation = target.wrapping_add(1);
    }

    pub fn serialized_size(&self) -> usize {
        serialized_buffer_size(&self.extra_targets)
    }

    pub fn serialize_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        serialize_buffer(&self.extra_targets, out)
    }
}

/// Writer for one patch element. Unset streams are empty.
#[derive(Debug, Clone, Default)]
pub struct PatchElementWriter {
    pub element_match: ElementMatch,
    pub equivalences: EquivalenceSink,
    pub extra_data: ExtraDataSink,
    pub raw_delta: RawDeltaSink,
    pub reference_delta: ReferenceDeltaSink,
    pub extra_targets: BTreeMap<PoolTag, TargetSink>,
}

impl PatchElementWriter {
    pub fn new(element_match: ElementMatch) -> Self {
        PatchElementWriter { element_match, ..Default::default() }
    }

    pub fn element_match(&self) -> &ElementMatch {
        &self.element_match
    }

    pub fn set_equivalence_sink(&mut self, s: EquivalenceSink) {
        self.equivalences = s;
    }
    pub fn set_extra_data_sink(&mut self, s: ExtraDataSink) {
        self.extra_data = s;
    }
    pub fn set_raw_delta_sink(&mut self, s: RawDeltaSink) {
        self.raw_delta = s;
    }
    pub fn set_reference_delta_sink(&mut self, s: ReferenceDeltaSink) {
        self.reference_delta = s;
    }
    /// Sets additional targets for `pool_tag`. Like C++ `map::emplace`, an
    /// existing entry for the tag is kept.
    pub fn set_target_sink(&mut self, pool_tag: PoolTag, s: TargetSink) {
        debug_assert!(pool_tag != NO_POOL_TAG);
        self.extra_targets.entry(pool_tag).or_insert(s);
    }

    pub fn serialized_size(&self) -> usize {
        let mut size = serialized_element_match_size(&self.element_match)
            + self.equivalences.serialized_size()
            + self.extra_data.serialized_size()
            + self.raw_delta.serialized_size()
            + self.reference_delta.serialized_size();
        size += 4;
        for sink in self.extra_targets.values() {
            size += sink.serialized_size() + 1;
        }
        size
    }

    pub fn serialize_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        serialize_element_match(&self.element_match, out)?;
        self.equivalences.serialize_into(out)?;
        self.extra_data.serialize_into(out)?;
        self.raw_delta.serialize_into(out)?;
        self.reference_delta.serialize_into(out)?;
        let count = u32::try_from(self.extra_targets.len())
            .map_err(|_| write_err("Too many extra target pools."))?;
        out.extend_from_slice(&count.to_le_bytes());
        for (tag, sink) in &self.extra_targets {
            out.push(tag.value());
            sink.serialize_into(out)?;
        }
        Ok(())
    }
}

/// Writer for an ensemble patch: header plus elements ordered by new offset.
#[derive(Debug, Clone)]
pub struct EnsemblePatchWriter {
    header: PatchHeader,
    elements: Vec<PatchElementWriter>,
    current_dst_offset: Offset,
    /// Set if an image size did not fit in `u32`; reported on serialization.
    size_overflow: bool,
}

impl EnsemblePatchWriter {
    /// Uses an existing header (must carry the current magic and versions).
    pub fn from_header(header: PatchHeader) -> Self {
        debug_assert_eq!(header.magic, MAGIC);
        debug_assert_eq!(header.major_version, MAJOR_VERSION);
        debug_assert_eq!(header.minor_version, MINOR_VERSION);
        EnsemblePatchWriter {
            header,
            elements: Vec::new(),
            current_dst_offset: 0,
            size_overflow: false,
        }
    }

    /// Computes sizes and CRC32s of `old` and `new` for the header. Images
    /// larger than 4GB are unsupported: `serialize_into` then returns `Err`.
    pub fn new(old: &[u8], new: &[u8]) -> Self {
        let old_size = u32::try_from(old.len());
        let new_size = u32::try_from(new.len());
        let header = PatchHeader {
            magic: MAGIC,
            major_version: MAJOR_VERSION,
            minor_version: MINOR_VERSION,
            old_size: old_size.unwrap_or(0),
            old_crc: calculate_crc32(old),
            new_size: new_size.unwrap_or(0),
            new_crc: calculate_crc32(new),
        };
        let mut w = Self::from_header(header);
        w.size_overflow = old_size.is_err() || new_size.is_err();
        w
    }

    pub fn header(&self) -> &PatchHeader {
        &self.header
    }

    /// Adds an element. Elements must be ordered by their location in new.
    pub fn add_element(&mut self, patch_element: PatchElementWriter) {
        debug_assert!(
            patch_element.element_match.new_element.offset == self.current_dst_offset as usize
        );
        self.current_dst_offset = patch_element.element_match.new_element.end_offset();
        self.elements.push(patch_element);
    }

    pub fn serialized_size(&self) -> usize {
        let mut size = PATCH_HEADER_SIZE + 4;
        for e in &self.elements {
            size += e.serialized_size();
        }
        size
    }

    /// Appends the serialized patch to `out`.
    pub fn serialize_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        if self.size_overflow {
            return Err(write_err("Image size exceeds u32."));
        }
        debug_assert_eq!(self.current_dst_offset, self.header.new_size);
        let count = u32::try_from(self.elements.len())
            .map_err(|_| write_err("Too many patch elements."))?;
        self.header.write(out);
        out.extend_from_slice(&count.to_le_bytes());
        for e in &self.elements {
            e.serialize_into(out)?;
        }
        Ok(())
    }
}
