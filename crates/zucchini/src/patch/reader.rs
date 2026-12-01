//! Port of `patch_reader.{h,cc}`.

use std::collections::BTreeMap;

use crate::buffer_source::BufferSource;
use crate::crc32::calculate_crc32;
use crate::patch::header::{MAGIC, PatchElementHeader, PatchHeader, RawDeltaUnit};
use crate::status::{Error, Status};
use crate::types::{
    Element, ElementMatch, ExecutableType, MAJOR_VERSION, NO_POOL_TAG, Offset, PoolTag,
    disassembler_version_of_type, range_is_bounded,
};
use crate::varint::{decode_var_int32, decode_var_uint32};

fn read_err(reason: &'static str) -> Error {
    Error::new(Status::PatchReadError, reason)
}

/// Parses the next [`ElementMatch`] from `source`. Consumes nothing if the
/// header cannot be read at all; otherwise the header bytes are consumed.
pub fn parse_element_match(source: &mut BufferSource<'_>) -> Result<ElementMatch, Error> {
    let h = PatchElementHeader::read(source)
        .ok_or(read_err("Impossible to read ElementMatch from source."))?;
    let exe_type = ExecutableType::from_u32(h.exe_type);
    if exe_type == ExecutableType::Unknown {
        return Err(read_err("Invalid ExecutableType found."));
    }
    if disassembler_version_of_type(exe_type) != h.version {
        return Err(read_err("Element version doesn't match."));
    }
    if h.old_length == 0 || h.new_length == 0 {
        return Err(read_err("Empty patch element found."));
    }
    // Offsets and lengths may still exceed image bounds; checked by the caller.
    Ok(ElementMatch {
        old_element: Element::new(h.old_offset as usize, h.old_length as usize, exe_type),
        new_element: Element::new(h.new_offset as usize, h.new_length as usize, exe_type),
    })
}

/// Parses the next length-prefixed buffer (`u32` size, then content).
pub fn parse_buffer<'a>(source: &mut BufferSource<'a>) -> Result<BufferSource<'a>, Error> {
    let size = source
        .get_u32()
        .ok_or(read_err("Impossible to read buffer size from source."))?;
    let region = source
        .get_region(size as usize)
        .ok_or(read_err("Impossible to read buffer content from source."))?;
    Ok(BufferSource::new(region))
}

/// Parses a `u32` varint, advancing `source` beyond it.
pub fn parse_var_uint32(source: &mut BufferSource<'_>) -> Option<u32> {
    let (v, n) = decode_var_uint32(source.as_slice())?;
    if !source.skip(n) {
        return None;
    }
    Some(v)
}

/// Parses an `i32` varint, advancing `source` beyond it.
pub fn parse_var_int32(source: &mut BufferSource<'_>) -> Option<i32> {
    let (v, n) = decode_var_int32(source.as_slice())?;
    if !source.skip(n) {
        return None;
    }
    Some(v)
}

/// Source for [`Equivalence`](crate::types::Equivalence)s.
#[derive(Debug, Clone)]
pub struct EquivalenceSource<'a> {
    src_skip: BufferSource<'a>,
    dst_skip: BufferSource<'a>,
    copy_count: BufferSource<'a>,
    // `None` mirrors an invalid (poisoned) `CheckedNumeric`.
    previous_src_offset: Option<u32>,
    previous_dst_offset: Option<u32>,
}

impl Default for EquivalenceSource<'_> {
    fn default() -> Self {
        EquivalenceSource {
            src_skip: BufferSource::default(),
            dst_skip: BufferSource::default(),
            copy_count: BufferSource::default(),
            previous_src_offset: Some(0),
            previous_dst_offset: Some(0),
        }
    }
}

impl<'a> EquivalenceSource<'a> {
    pub fn parse(source: &mut BufferSource<'a>) -> Result<Self, Error> {
        let src_skip = parse_buffer(source)?;
        let dst_skip = parse_buffer(source)?;
        let copy_count = parse_buffer(source)?;
        Ok(EquivalenceSource { src_skip, dst_skip, copy_count, ..Default::default() })
    }

    pub fn get_next(&mut self) -> Option<crate::types::Equivalence> {
        if self.src_skip.is_empty() || self.dst_skip.is_empty() || self.copy_count.is_empty() {
            return None;
        }
        let length = parse_var_uint32(&mut self.copy_count)?;

        let src_diff = parse_var_int32(&mut self.src_skip)?;
        let prev_src = self.previous_src_offset?;
        let src_offset = u32::try_from(prev_src as i64 + src_diff as i64).ok()?;
        self.previous_src_offset = src_offset.checked_add(length);
        self.previous_src_offset?;

        let dst_diff = parse_var_uint32(&mut self.dst_skip)?;
        let prev_dst = self.previous_dst_offset?;
        let dst_offset = prev_dst.checked_add(dst_diff)?;
        self.previous_dst_offset = dst_offset.checked_add(length);
        self.previous_dst_offset?;

        Some(crate::types::Equivalence { src_offset, dst_offset, length })
    }

    pub fn done(&self) -> bool {
        self.src_skip.is_empty() && self.dst_skip.is_empty() && self.copy_count.is_empty()
    }

    pub fn src_skip(&self) -> &'a [u8] {
        self.src_skip.as_slice()
    }
    pub fn dst_skip(&self) -> &'a [u8] {
        self.dst_skip.as_slice()
    }
    pub fn copy_count(&self) -> &'a [u8] {
        self.copy_count.as_slice()
    }
}

/// Source for extra data.
#[derive(Debug, Clone, Default)]
pub struct ExtraDataSource<'a> {
    extra_data: BufferSource<'a>,
}

impl<'a> ExtraDataSource<'a> {
    pub fn parse(source: &mut BufferSource<'a>) -> Result<Self, Error> {
        Ok(ExtraDataSource { extra_data: parse_buffer(source)? })
    }

    /// Returns the next `size` bytes of extra data.
    pub fn get_next(&mut self, size: Offset) -> Option<&'a [u8]> {
        self.extra_data.get_region(size as usize)
    }

    pub fn done(&self) -> bool {
        self.extra_data.is_empty()
    }

    pub fn extra_data(&self) -> &'a [u8] {
        self.extra_data.as_slice()
    }
}

/// Source for raw delta.
#[derive(Debug, Clone)]
pub struct RawDeltaSource<'a> {
    raw_delta_skip: BufferSource<'a>,
    raw_delta_diff: BufferSource<'a>,
    copy_offset_compensation: Option<u32>,
}

impl Default for RawDeltaSource<'_> {
    fn default() -> Self {
        RawDeltaSource {
            raw_delta_skip: BufferSource::default(),
            raw_delta_diff: BufferSource::default(),
            copy_offset_compensation: Some(0),
        }
    }
}

impl<'a> RawDeltaSource<'a> {
    pub fn parse(source: &mut BufferSource<'a>) -> Result<Self, Error> {
        let raw_delta_skip = parse_buffer(source)?;
        let raw_delta_diff = parse_buffer(source)?;
        Ok(RawDeltaSource { raw_delta_skip, raw_delta_diff, ..Default::default() })
    }

    pub fn get_next(&mut self) -> Option<RawDeltaUnit> {
        if self.raw_delta_skip.is_empty() || self.raw_delta_diff.is_empty() {
            return None;
        }
        let diff_off = parse_var_uint32(&mut self.raw_delta_skip)?;
        let copy_offset = diff_off.checked_add(self.copy_offset_compensation?)?;
        let diff = self.raw_delta_diff.get_i8()?;
        // A zero diff has no meaning and is invalid.
        if diff == 0 {
            return None;
        }
        // Delta encoding with a bias of -1.
        self.copy_offset_compensation = copy_offset.checked_add(1);
        self.copy_offset_compensation?;
        Some(RawDeltaUnit { copy_offset, diff })
    }

    pub fn done(&self) -> bool {
        self.raw_delta_skip.is_empty() && self.raw_delta_diff.is_empty()
    }

    pub fn raw_delta_skip(&self) -> &'a [u8] {
        self.raw_delta_skip.as_slice()
    }
    pub fn raw_delta_diff(&self) -> &'a [u8] {
        self.raw_delta_diff.as_slice()
    }
}

/// Source for reference deltas.
#[derive(Debug, Clone, Default)]
pub struct ReferenceDeltaSource<'a> {
    source: BufferSource<'a>,
}

impl<'a> ReferenceDeltaSource<'a> {
    pub fn parse(source: &mut BufferSource<'a>) -> Result<Self, Error> {
        Ok(ReferenceDeltaSource { source: parse_buffer(source)? })
    }

    pub fn get_next(&mut self) -> Option<i32> {
        if self.source.is_empty() {
            return None;
        }
        parse_var_int32(&mut self.source)
    }

    pub fn done(&self) -> bool {
        self.source.is_empty()
    }

    pub fn reference_delta(&self) -> &'a [u8] {
        self.source.as_slice()
    }
}

/// Source for additional targets.
#[derive(Debug, Clone)]
pub struct TargetSource<'a> {
    extra_targets: BufferSource<'a>,
    target_compensation: Option<u32>,
}

impl Default for TargetSource<'_> {
    fn default() -> Self {
        TargetSource { extra_targets: BufferSource::default(), target_compensation: Some(0) }
    }
}

impl<'a> TargetSource<'a> {
    pub fn parse(source: &mut BufferSource<'a>) -> Result<Self, Error> {
        Ok(TargetSource { extra_targets: parse_buffer(source)?, ..Default::default() })
    }

    pub fn get_next(&mut self) -> Option<Offset> {
        if self.extra_targets.is_empty() {
            return None;
        }
        let diff = parse_var_uint32(&mut self.extra_targets)?;
        let target = diff.checked_add(self.target_compensation?)?;
        self.target_compensation = target.checked_add(1);
        self.target_compensation?;
        Some(target)
    }

    pub fn done(&self) -> bool {
        self.extra_targets.is_empty()
    }

    pub fn extra_targets(&self) -> &'a [u8] {
        self.extra_targets.as_slice()
    }
}

/// Reader for one patch element.
#[derive(Debug, Clone)]
pub struct PatchElementReader<'a> {
    element_match: ElementMatch,
    equivalences: EquivalenceSource<'a>,
    extra_data: ExtraDataSource<'a>,
    raw_delta: RawDeltaSource<'a>,
    reference_delta: ReferenceDeltaSource<'a>,
    extra_targets: BTreeMap<PoolTag, TargetSource<'a>>,
}

impl<'a> PatchElementReader<'a> {
    /// Parses and validates an element from `source`.
    pub fn parse(source: &mut BufferSource<'a>) -> Result<Self, Error> {
        let element_match = parse_element_match(source)?;
        let equivalences = EquivalenceSource::parse(source)?;
        let extra_data = ExtraDataSource::parse(source)?;
        Self::validate_equivalences_and_extra_data(&element_match, &equivalences, &extra_data)?;
        let raw_delta = RawDeltaSource::parse(source)?;
        let reference_delta = ReferenceDeltaSource::parse(source)?;

        let pool_count = source
            .get_u32()
            .ok_or(read_err("Impossible to read pool_count from source."))?;
        let mut extra_targets = BTreeMap::new();
        let mut i = 0u32;
        while i < pool_count {
            let tag_value = source
                .get_u8()
                .ok_or(read_err("Impossible to read pool_tag from source."))?;
            let pool_tag = PoolTag(tag_value);
            if pool_tag == NO_POOL_TAG {
                return Err(read_err("Invalid pool_tag encountered in ExtraTargetList."));
            }
            if extra_targets.contains_key(&pool_tag) {
                return Err(read_err("Multiple ExtraTargetList found for the same pool_tag."));
            }
            extra_targets.insert(pool_tag, TargetSource::parse(source)?);
            i += 1;
        }
        Ok(PatchElementReader {
            element_match,
            equivalences,
            extra_data,
            raw_delta,
            reference_delta,
            extra_targets,
        })
    }

    /// Checks that equivalences lie within the element bounds and are ordered,
    /// and that the amount of extra data is exactly what is left over.
    fn validate_equivalences_and_extra_data(
        element_match: &ElementMatch,
        equivalences: &EquivalenceSource<'a>,
        extra_data: &ExtraDataSource<'a>,
    ) -> Result<(), Error> {
        let mut eqs = equivalences.clone();
        let old_region_size = element_match.old_element.size;
        let new_region_size = element_match.new_element.size;

        let mut total_length: Option<u32> = Some(0);
        let mut prev_dst_end: u32 = 0;
        // Like C++, the loop ends on the first `None` (exhaustion or error).
        while let Some(eq) = eqs.get_next() {
            if !range_is_bounded(eq.src_offset, eq.length, old_region_size)
                || !range_is_bounded(eq.dst_offset, eq.length, new_region_size)
            {
                return Err(read_err("Out of bounds equivalence detected."));
            }
            if prev_dst_end > eq.dst_end() {
                return Err(read_err("Out of order equivalence detected."));
            }
            prev_dst_end = eq.dst_end();
            total_length = total_length.and_then(|t| t.checked_add(eq.length));
        }
        let bad = || read_err("Incorrect amount of extra_data.");
        let total = total_length.ok_or_else(bad)? as usize;
        if new_region_size < total || extra_data.extra_data().len() != new_region_size - total {
            return Err(bad());
        }
        Ok(())
    }

    pub fn element_match(&self) -> &ElementMatch {
        &self.element_match
    }
    pub fn old_element(&self) -> &Element {
        &self.element_match.old_element
    }
    pub fn new_element(&self) -> &Element {
        &self.element_match.new_element
    }

    /// Fresh copy of the equivalence source.
    pub fn equivalence_source(&self) -> EquivalenceSource<'a> {
        self.equivalences.clone()
    }
    pub fn extra_data_source(&self) -> ExtraDataSource<'a> {
        self.extra_data.clone()
    }
    pub fn raw_delta_source(&self) -> RawDeltaSource<'a> {
        self.raw_delta.clone()
    }
    pub fn reference_delta_source(&self) -> ReferenceDeltaSource<'a> {
        self.reference_delta.clone()
    }
    /// Extra targets for `tag`; empty if absent.
    pub fn extra_target_source(&self, tag: PoolTag) -> TargetSource<'a> {
        self.extra_targets.get(&tag).cloned().unwrap_or_default()
    }
}

/// Reader for an ensemble patch: a header plus a list of elements.
#[derive(Debug, Clone)]
pub struct EnsemblePatchReader<'a> {
    buffer: &'a [u8],
    header: PatchHeader,
    elements: Vec<PatchElementReader<'a>>,
}

impl<'a> EnsemblePatchReader<'a> {
    /// Parses and validates the whole patch in `buffer`.
    pub fn new(buffer: &'a [u8]) -> Result<Self, Error> {
        let mut source = BufferSource::new(buffer);
        let header = PatchHeader::read(&mut source)
            .ok_or(read_err("Impossible to read header from source."))?;
        if header.magic != MAGIC {
            return Err(read_err("Patch contains invalid magic."));
        }
        if header.major_version != MAJOR_VERSION {
            return Err(read_err("Patch major version doesn't match."));
        }
        let element_count = source
            .get_u32()
            .ok_or(read_err("Impossible to read element_count from source."))?;

        let mut elements = Vec::new();
        let mut current_dst_offset: Offset = 0;
        let mut i = 0u32;
        while i < element_count {
            let element = PatchElementReader::parse(&mut source)?;
            if !element.old_element().fits_in(header.old_size as usize)
                || !element.new_element().fits_in(header.new_size as usize)
            {
                return Err(read_err("Invalid element encountered."));
            }
            if element.new_element().offset != current_dst_offset as usize {
                return Err(read_err("Invalid element encountered."));
            }
            current_dst_offset = element.new_element().end_offset();
            elements.push(element);
            i += 1;
        }
        if current_dst_offset != header.new_size {
            return Err(read_err("Patch elements don't fully cover new image file."));
        }
        if !source.is_empty() {
            return Err(read_err("Patch was not fully consumed."));
        }
        Ok(EnsemblePatchReader { buffer, header, elements })
    }

    /// Checks the old image's size and CRC32 against the header.
    pub fn check_old_file(&self, old_image: &[u8]) -> bool {
        old_image.len() == self.header.old_size as usize
            && calculate_crc32(old_image) == self.header.old_crc
    }

    /// Checks the new image's size and CRC32 against the header.
    pub fn check_new_file(&self, new_image: &[u8]) -> bool {
        new_image.len() == self.header.new_size as usize
            && calculate_crc32(new_image) == self.header.new_crc
    }

    /// The serialized patch this reader was parsed from.
    pub fn patch_bytes(&self) -> &'a [u8] {
        self.buffer
    }

    pub fn header(&self) -> &PatchHeader {
        &self.header
    }

    pub fn elements(&self) -> &[PatchElementReader<'a>] {
        &self.elements
    }
}
