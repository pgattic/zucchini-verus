//! Port of `disassembler_dex.{h,cc}`: the DEX (Dalvik executable) disassembler.
//!
//! The C++ readers are lazy iterators; here every reader runs eagerly and
//! returns the same sequence as a `Vec<Reference>`. Writers are small owned
//! values ([`DexWriter`]) that receive the image on each `put_next`.
//!
//! Quirks preserved (see `docs/PHASE10.md`): the image is shrunk to the
//! header's `file_size`; a DEX needs at least one parsable code item; the
//! `Instruction::opcode` used by the reference filters is the *table entry's*
//! first opcode (e.g. `0x52` stands for the whole `iget/iput` family);
//! `kDexSentinelOffset` (0) and `0xFFFFFFFF` targets are skipped by
//! `ItemReferenceReader` but only 0 is skipped by `CachedItemListReferenceReader`
//! (so `0xFFFFFFFF` is emitted for annotation field/method indices); an invalid
//! target stops the item readers but only skips a reference in the code reader;
//! `WriteTargetIndex` silently ignores out-of-range indices (and C++ crashes in
//! `checked_cast` when the index does not fit the field, here `Err`).

use std::collections::BTreeMap;

use crate::status::{Error, Status};
use crate::types::{ExecutableType, Offset, PoolTag, Reference, TypeTag, INVALID_OFFSET, OFFSET_BOUND};

use super::type_dex::*;
use super::{std_partition_point, ReferenceTypeTraits};

fn fatal(reason: &'static str) -> Error {
    Error::new(Status::Fatal, reason)
}

/// `kDexSentinelOffset`: absent item referenced by offset.
const DEX_SENTINEL_OFFSET: Offset = 0;
/// `kDexSentinelIndexAsOffset`: absent item referenced by index (`NO_INDEX`).
const DEX_SENTINEL_INDEX_AS_OFFSET: Offset = 0xFFFF_FFFF;
/// `kInstrUnitSize`.
const INSTR_UNIT_SIZE: i32 = 2;

/// `DisassemblerDex::ReferencePool`.
pub mod pool {
    pub const STRING_ID: u8 = 0;
    pub const TYPE_ID: u8 = 1;
    pub const PROTO_ID: u8 = 2;
    pub const FIELD_ID: u8 = 3;
    pub const METHOD_ID: u8 = 4;
    pub const CALL_SITE_ID: u8 = 5;
    pub const METHOD_HANDLE: u8 = 6;
    pub const TYPE_LIST: u8 = 7;
    pub const ANNOTATION_SET_REF_LIST: u8 = 8;
    pub const ANNOTATION_SET: u8 = 9;
    pub const CLASS_DATA: u8 = 10;
    pub const CODE: u8 = 11;
    pub const STRING_DATA: u8 = 12;
    pub const ANNOTATION: u8 = 13;
    pub const ENCODED_ARRAY: u8 = 14;
    pub const ANNOTATIONS_DIRECTORY: u8 = 15;
    pub const CALL_SITE: u8 = 16;
    pub const NUM_POOLS: u8 = 17;
}

/// `DisassemblerDex::ReferenceType`.
pub mod ref_type {
    pub const TYPE_ID_TO_DESCRIPTOR_STRING_ID: u8 = 0;
    pub const PROTO_ID_TO_SHORTY_STRING_ID: u8 = 1;
    pub const FIELD_ID_TO_NAME_STRING_ID: u8 = 2;
    pub const METHOD_ID_TO_NAME_STRING_ID: u8 = 3;
    pub const CLASS_DEF_TO_SOURCE_FILE_STRING_ID: u8 = 4;
    pub const CODE_TO_STRING_ID16: u8 = 5;
    pub const CODE_TO_STRING_ID32: u8 = 6;
    pub const PROTO_ID_TO_RETURN_TYPE_ID: u8 = 7;
    pub const FIELD_ID_TO_CLASS_TYPE_ID: u8 = 8;
    pub const FIELD_ID_TO_TYPE_ID: u8 = 9;
    pub const METHOD_ID_TO_CLASS_TYPE_ID: u8 = 10;
    pub const CLASS_DEF_TO_CLASS_TYPE_ID: u8 = 11;
    pub const CLASS_DEF_TO_SUPER_CLASS_TYPE_ID: u8 = 12;
    pub const TYPE_LIST_TO_TYPE_ID: u8 = 13;
    pub const CODE_TO_TYPE_ID: u8 = 14;
    pub const CODE_TO_PROTO_ID: u8 = 15;
    pub const METHOD_ID_TO_PROTO_ID: u8 = 16;
    pub const CODE_TO_FIELD_ID: u8 = 17;
    pub const METHOD_HANDLE_TO_FIELD_ID: u8 = 18;
    pub const ANNOTATIONS_DIRECTORY_TO_FIELD_ID: u8 = 19;
    pub const CODE_TO_METHOD_ID: u8 = 20;
    pub const METHOD_HANDLE_TO_METHOD_ID: u8 = 21;
    pub const ANNOTATIONS_DIRECTORY_TO_METHOD_ID: u8 = 22;
    pub const ANNOTATIONS_DIRECTORY_TO_PARAMETER_METHOD_ID: u8 = 23;
    pub const CODE_TO_CALL_SITE_ID: u8 = 24;
    pub const CODE_TO_METHOD_HANDLE: u8 = 25;
    pub const PROTO_ID_TO_PARAMETERS_TYPE_LIST: u8 = 26;
    pub const CLASS_DEF_TO_INTERFACES_TYPE_LIST: u8 = 27;
    pub const ANNOTATIONS_DIRECTORY_TO_PARAMETER_ANNOTATION_SET_REF: u8 = 28;
    pub const ANNOTATION_SET_REF_LIST_TO_ANNOTATION_SET: u8 = 29;
    pub const ANNOTATIONS_DIRECTORY_TO_CLASS_ANNOTATION_SET: u8 = 30;
    pub const ANNOTATIONS_DIRECTORY_TO_FIELD_ANNOTATION_SET: u8 = 31;
    pub const ANNOTATIONS_DIRECTORY_TO_METHOD_ANNOTATION_SET: u8 = 32;
    pub const CLASS_DEF_TO_CLASS_DATA: u8 = 33;
    pub const CODE_TO_REL_CODE8: u8 = 34;
    pub const CODE_TO_REL_CODE16: u8 = 35;
    pub const CODE_TO_REL_CODE32: u8 = 36;
    pub const STRING_ID_TO_STRING_DATA: u8 = 37;
    pub const ANNOTATION_SET_TO_ANNOTATION: u8 = 38;
    pub const CLASS_DEF_TO_STATIC_VALUES_ENCODED_ARRAY: u8 = 39;
    pub const CLASS_DEF_TO_ANNOTATION_DIRECTORY: u8 = 40;
    pub const CALL_SITE_ID_TO_CALL_SITE: u8 = 41;
    pub const NUM_TYPES: u8 = 42;
}

use pool as P;
use ref_type as R;

/// `(width, type, pool)` in `MakeReferenceGroups` order.
const GROUPS: [(u32, u8, u8); R::NUM_TYPES as usize] = [
    (4, R::TYPE_ID_TO_DESCRIPTOR_STRING_ID, P::STRING_ID),
    (4, R::PROTO_ID_TO_SHORTY_STRING_ID, P::STRING_ID),
    (4, R::FIELD_ID_TO_NAME_STRING_ID, P::STRING_ID),
    (4, R::METHOD_ID_TO_NAME_STRING_ID, P::STRING_ID),
    (4, R::CLASS_DEF_TO_SOURCE_FILE_STRING_ID, P::STRING_ID),
    (2, R::CODE_TO_STRING_ID16, P::STRING_ID),
    (4, R::CODE_TO_STRING_ID32, P::STRING_ID),
    (4, R::PROTO_ID_TO_RETURN_TYPE_ID, P::TYPE_ID),
    (2, R::FIELD_ID_TO_CLASS_TYPE_ID, P::TYPE_ID),
    (2, R::FIELD_ID_TO_TYPE_ID, P::TYPE_ID),
    (2, R::METHOD_ID_TO_CLASS_TYPE_ID, P::TYPE_ID),
    (4, R::CLASS_DEF_TO_CLASS_TYPE_ID, P::TYPE_ID),
    (4, R::CLASS_DEF_TO_SUPER_CLASS_TYPE_ID, P::TYPE_ID),
    (2, R::TYPE_LIST_TO_TYPE_ID, P::TYPE_ID),
    (2, R::CODE_TO_TYPE_ID, P::TYPE_ID),
    (2, R::CODE_TO_PROTO_ID, P::PROTO_ID),
    (2, R::METHOD_ID_TO_PROTO_ID, P::PROTO_ID),
    (2, R::CODE_TO_FIELD_ID, P::FIELD_ID),
    (2, R::METHOD_HANDLE_TO_FIELD_ID, P::FIELD_ID),
    (4, R::ANNOTATIONS_DIRECTORY_TO_FIELD_ID, P::FIELD_ID),
    (2, R::CODE_TO_METHOD_ID, P::METHOD_ID),
    (2, R::METHOD_HANDLE_TO_METHOD_ID, P::METHOD_ID),
    (4, R::ANNOTATIONS_DIRECTORY_TO_METHOD_ID, P::METHOD_ID),
    (4, R::ANNOTATIONS_DIRECTORY_TO_PARAMETER_METHOD_ID, P::METHOD_ID),
    (2, R::CODE_TO_CALL_SITE_ID, P::CALL_SITE_ID),
    (2, R::CODE_TO_METHOD_HANDLE, P::METHOD_HANDLE),
    (4, R::PROTO_ID_TO_PARAMETERS_TYPE_LIST, P::TYPE_LIST),
    (4, R::CLASS_DEF_TO_INTERFACES_TYPE_LIST, P::TYPE_LIST),
    (4, R::ANNOTATIONS_DIRECTORY_TO_PARAMETER_ANNOTATION_SET_REF, P::ANNOTATION_SET_REF_LIST),
    (4, R::ANNOTATION_SET_REF_LIST_TO_ANNOTATION_SET, P::ANNOTATION_SET),
    (4, R::ANNOTATIONS_DIRECTORY_TO_CLASS_ANNOTATION_SET, P::ANNOTATION_SET),
    (4, R::ANNOTATIONS_DIRECTORY_TO_FIELD_ANNOTATION_SET, P::ANNOTATION_SET),
    (4, R::ANNOTATIONS_DIRECTORY_TO_METHOD_ANNOTATION_SET, P::ANNOTATION_SET),
    (4, R::CLASS_DEF_TO_CLASS_DATA, P::CLASS_DATA),
    (1, R::CODE_TO_REL_CODE8, P::CODE),
    (2, R::CODE_TO_REL_CODE16, P::CODE),
    (4, R::CODE_TO_REL_CODE32, P::CODE),
    (4, R::STRING_ID_TO_STRING_DATA, P::STRING_DATA),
    (4, R::ANNOTATION_SET_TO_ANNOTATION, P::ANNOTATION),
    (4, R::CLASS_DEF_TO_STATIC_VALUES_ENCODED_ARRAY, P::ENCODED_ARRAY),
    (4, R::CLASS_DEF_TO_ANNOTATION_DIRECTORY, P::ANNOTATIONS_DIRECTORY),
    (4, R::CALL_SITE_ID_TO_CALL_SITE, P::CALL_SITE),
];

// ---------------------------------------------------------------------------
// Raw reads (bounds-checked; C++ would read out of bounds only on a bug).
// ---------------------------------------------------------------------------

fn rd_u8(b: &[u8], off: usize) -> Option<u8> {
    b.get(off).copied()
}
fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}
fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// `covers_array`: `offset <= size && (size - offset) / elt_size >= num`.
fn covers_array(size: usize, offset: usize, num: usize, elt_size: usize) -> bool {
    offset <= size && (size - offset) / elt_size >= num
}

/// `GetItemBaseSize`.
fn get_item_base_size(type_item_code: u16) -> usize {
    match type_item_code {
        TYPE_STRING_ID_ITEM => STRING_ID_ITEM_SIZE,
        TYPE_TYPE_ID_ITEM => TYPE_ID_ITEM_SIZE,
        TYPE_PROTO_ID_ITEM => PROTO_ID_ITEM_SIZE,
        TYPE_FIELD_ID_ITEM => FIELD_ID_ITEM_SIZE,
        TYPE_METHOD_ID_ITEM => METHOD_ID_ITEM_SIZE,
        TYPE_CLASS_DEF_ITEM => CLASS_DEF_ITEM_SIZE,
        TYPE_CALL_SITE_ID_ITEM => CALL_SITE_ID_ITEM_SIZE,
        TYPE_METHOD_HANDLE_ITEM => METHOD_HANDLE_ITEM_SIZE,
        TYPE_TYPE_LIST => 4,
        TYPE_ANNOTATION_SET_REF_LIST => 4,
        TYPE_ANNOTATION_SET_ITEM => 4,
        TYPE_CODE_ITEM => CODE_ITEM_SIZE,
        TYPE_ANNOTATIONS_DIRECTORY_ITEM => ANNOTATIONS_DIRECTORY_ITEM_SIZE,
        _ => 1,
    }
}

// ---------------------------------------------------------------------------
// BufferSource subset (cursor over `image`, `pos` is the absolute offset).
// ---------------------------------------------------------------------------

struct Src<'a> {
    img: &'a [u8],
    pos: usize,
}

impl<'a> Src<'a> {
    /// `BufferSource(image, offset)`: truncated if `offset` exceeds the size.
    fn new(img: &'a [u8], offset: usize) -> Self {
        Src { img, pos: offset.min(img.len()) }
    }
    fn remaining(&self) -> usize {
        self.img.len() - self.pos
    }
    fn skip(&mut self, n: usize) -> bool {
        if n > self.remaining() {
            self.pos = self.img.len();
            return false;
        }
        self.pos += n;
        true
    }
    /// `AlignOn(image, alignment)`.
    fn align_on(&mut self, alignment: usize) -> bool {
        let aligned = self.pos.div_ceil(alignment) * alignment;
        if aligned - self.pos > self.remaining() {
            return false;
        }
        self.pos = aligned;
        true
    }
    fn get_u32(&mut self) -> Option<u32> {
        let v = rd_u32(self.img, self.pos)?;
        self.pos += 4;
        Some(v)
    }
    /// `GetUleb128`: at most 5 bytes; the high bits of the 5th are discarded.
    fn get_uleb128(&mut self) -> Option<u32> {
        let lim = self.remaining().min(5) as u32 * 7;
        let mut shift = 0u32;
        let mut value = 0u32;
        let mut cur = self.pos;
        while shift < lim {
            let b = self.img[cur] as u32;
            value |= (b & 0x7F) << shift;
            if b & 0x80 == 0 {
                self.pos = cur + 1;
                return Some(value);
            }
            shift += 7;
            cur += 1;
        }
        None
    }
    /// `GetSleb128`.
    fn get_sleb128(&mut self) -> Option<i32> {
        let lim = self.remaining().min(5) as u32 * 7;
        let mut shift = 0u32;
        let mut value = 0i32;
        let mut cur = self.pos;
        while shift < lim {
            let b = self.img[cur] as u32;
            value |= ((b & 0x7F) << shift) as i32;
            if b & 0x80 == 0 {
                self.pos = cur + 1;
                return Some(if shift == 28 {
                    value
                } else {
                    // SignExtend(shift + 6, value) for int32.
                    let k = 31 - (shift + 6);
                    (((value as u32) << k) as i32) >> k
                });
            }
            shift += 7;
            cur += 1;
        }
        None
    }
    fn skip_leb128(&mut self) -> bool {
        let lim = self.remaining().min(5);
        for i in 0..lim {
            if self.img[self.pos + i] & 0x80 == 0 {
                self.pos += i + 1;
                return true;
            }
        }
        false
    }
}

// ---------------------------------------------------------------------------
// Code item / instruction parsing.
// ---------------------------------------------------------------------------

/// `CodeItemParser`.
struct CodeItemParser<'a> {
    image: &'a [u8],
    source: Src<'a>,
}

impl<'a> CodeItemParser<'a> {
    fn init(image: &'a [u8], code_map_item: &MapItem) -> Option<Self> {
        if !covers_array(image.len(), code_map_item.offset as usize, code_map_item.size as usize, CODE_ITEM_SIZE) {
            return None;
        }
        Some(CodeItemParser { image, source: Src::new(image, code_map_item.offset as usize) })
    }

    /// Returns the offset of the next code item, skipping its variable-length
    /// data, or `None` on error.
    fn get_next(&mut self) -> Option<Offset> {
        let s = &mut self.source;
        if !s.align_on(4) {
            return None;
        }
        let code_item_offset = s.pos;
        if s.remaining() < CODE_ITEM_SIZE {
            return None;
        }
        let tries_size = rd_u16(self.image, s.pos + 6)? as usize;
        let insns_size = rd_u32(self.image, s.pos + 12)? as usize;
        s.pos += CODE_ITEM_SIZE;
        // TODO in C++: fail if insns_size == 0.
        if !s.skip(insns_size * 2) {
            return None;
        }
        if tries_size > 0 && !s.align_on(4) {
            return None;
        }
        if tries_size > 0 {
            if !s.skip(tries_size * TRY_ITEM_SIZE) {
                return None;
            }
            let handlers_size = s.get_uleb128()?;
            if s.remaining() < handlers_size as usize {
                return None;
            }
            for _ in 0..handlers_size {
                let size = s.get_sleb128()?;
                // std::abs(INT_MIN) stays INT_MIN, then converts to a huge size_t.
                let abs_size = size.wrapping_abs() as i64 as usize;
                if s.remaining() < abs_size {
                    return None;
                }
                for _ in 0..abs_size {
                    if !s.skip_leb128() || !s.skip_leb128() {
                        return None;
                    }
                }
                if size <= 0 && !s.skip_leb128() {
                    return None;
                }
            }
        }
        Some(code_item_offset as Offset)
    }
}

/// `InstructionParser::Value`.
#[derive(Clone, Copy)]
struct InstrValue {
    instr_offset: Offset,
    instr: &'static Instruction,
}

/// `InstructionParser`: reads Dalvik instructions of one code item.
struct InstructionParser<'a> {
    image: &'a [u8],
    pos: usize,
    end: usize,
    payload_boundary: usize,
}

impl<'a> InstructionParser<'a> {
    /// `InstructionParser(image, base_offset)` with `GetCodeItemInsns`.
    fn new(image: &'a [u8], code_item_offset: usize) -> Self {
        let insns_size = rd_u32(image, code_item_offset + 12).unwrap_or(0);
        let start = (code_item_offset + CODE_ITEM_SIZE).min(image.len());
        // `insns_size * kInstrUnitSize` is a 32-bit unsigned product in C++.
        let bytes = insns_size.wrapping_mul(INSTR_UNIT_SIZE as u32) as usize;
        let end = start.saturating_add(bytes).min(image.len());
        InstructionParser { image, pos: start, end, payload_boundary: end }
    }

    fn read_next(&mut self) -> Option<InstrValue> {
        if self.pos >= self.payload_boundary {
            return None;
        }
        let instr_offset = self.pos;
        let op = rd_u8(self.image, instr_offset)?;
        // Unknown instructions (e.g. ODEX) stop the parse.
        let instr = find_dalvik_instruction(op)?;
        let units = instr.layout as usize;
        let len_bytes = units * INSTR_UNIT_SIZE as usize;
        let size = self.end - self.pos;
        if size < len_bytes {
            return None;
        }
        // Instructions with variable-length payload (31t).
        if instr.opcode == 0x26 || instr.opcode == 0x2B || instr.opcode == 0x2C {
            let rel = rd_u32(self.image, instr_offset + 2)? as i32;
            if rel < units as i32 || (rel as u32 as usize) >= size / INSTR_UNIT_SIZE as usize {
                return None;
            }
            let payload = instr_offset + rel as usize * INSTR_UNIT_SIZE as usize;
            self.payload_boundary = self.payload_boundary.min(payload);
        }
        self.pos += len_bytes;
        Some(InstrValue { instr_offset: instr_offset as Offset, instr })
    }
}

// ---------------------------------------------------------------------------
// Readers.
// ---------------------------------------------------------------------------

/// `InstructionReferenceReader` (run eagerly).
fn read_instruction_refs(
    image: &[u8],
    lo: Offset,
    hi: Offset,
    code_item_offsets: &[Offset],
    filter: &dyn Fn(&InstrValue) -> Offset,
    mapper: &dyn Fn(Offset) -> Offset,
) -> Vec<Reference> {
    let mut out = Vec::new();
    if code_item_offsets.is_empty() {
        // C++ dereferences end(); cannot happen for a parsed DEX.
        return out;
    }
    // upper_bound(lo), then step back one.
    let mut cur = std_partition_point(code_item_offsets, |&e| e <= lo);
    cur = cur.saturating_sub(1);
    let mut parser = InstructionParser::new(image, code_item_offsets[cur] as usize);
    loop {
        while let Some(v) = parser.read_next() {
            if v.instr_offset >= hi {
                return out;
            }
            let location = filter(&v);
            if location == INVALID_OFFSET || location < lo {
                continue;
            }
            if location >= hi {
                return out;
            }
            let target = mapper(location);
            if target != INVALID_OFFSET {
                out.push(Reference { location, target });
            }
        }
        cur += 1;
        if cur == code_item_offsets.len() {
            return out;
        }
        parser = InstructionParser::new(image, code_item_offsets[cur] as usize);
    }
}

/// `ItemReferenceReader` (run eagerly).
#[allow(clippy::too_many_arguments)]
fn read_item_refs(
    lo: Offset,
    hi: Offset,
    map_item: &MapItem,
    item_size: u32,
    rel_location: u32,
    mapper: &dyn Fn(Offset) -> Offset,
    mapper_wants_item: bool,
) -> Vec<Reference> {
    let base = map_item.offset;
    let num_items = map_item.size;
    let mapper_input_delta = if mapper_wants_item { 0 } else { rel_location };
    let offset_of_index = |idx: u32| base.wrapping_add(idx.wrapping_mul(item_size));
    let mut cur_idx: u32;
    if base == 0 {
        cur_idx = num_items;
    } else if lo < base {
        cur_idx = 0;
    } else if lo < offset_of_index(num_items) {
        cur_idx = (lo - base) / item_size;
        if lo > offset_of_index(cur_idx).wrapping_add(rel_location) {
            cur_idx += 1;
        }
    } else {
        cur_idx = num_items;
    }
    let mut out = Vec::new();
    while cur_idx < num_items {
        let item_offset = offset_of_index(cur_idx);
        let location = item_offset.wrapping_add(rel_location);
        if location >= hi {
            break;
        }
        let target = mapper(item_offset.wrapping_add(mapper_input_delta));
        if target == DEX_SENTINEL_OFFSET || target == DEX_SENTINEL_INDEX_AS_OFFSET {
            cur_idx += 1;
            continue;
        }
        if target == INVALID_OFFSET {
            break;
        }
        cur_idx += 1;
        out.push(Reference { location, target });
    }
    out
}

/// `CachedItemListReferenceReader` (run eagerly). `item_offsets` is expected
/// sorted; `upper_bound` is the exact libstdc++ loop.
fn read_cached_refs(
    lo: Offset,
    hi: Offset,
    rel_location: u32,
    item_offsets: &[Offset],
    mapper: &dyn Fn(Offset) -> Offset,
) -> Vec<Reference> {
    let mut cur = std_partition_point(item_offsets, |&e| e <= lo);
    if cur != 0 && item_offsets[cur - 1].wrapping_add(rel_location) >= lo {
        cur -= 1;
    }
    let mut out = Vec::new();
    while cur < item_offsets.len() {
        let location = item_offsets[cur].wrapping_add(rel_location);
        if location >= hi {
            break;
        }
        let target = mapper(location);
        if target == INVALID_OFFSET {
            break;
        }
        cur += 1;
        if target == DEX_SENTINEL_OFFSET {
            continue;
        }
        out.push(Reference { location, target });
    }
    out
}

/// `ReadTargetIndex<INT>` (`width` is 2 or 4).
fn read_target_index(image: &[u8], map_item: &MapItem, target_item_size: usize, width: u8, location: Offset) -> Offset {
    let idx = if width == 2 {
        rd_u16(image, location as usize).map(|v| v as u32)
    } else {
        rd_u32(image, location as usize)
    };
    let Some(unsafe_idx) = idx else { return INVALID_OFFSET };
    if unsafe_idx == DEX_SENTINEL_INDEX_AS_OFFSET {
        return unsafe_idx;
    }
    if unsafe_idx >= map_item.size {
        return INVALID_OFFSET;
    }
    match u32::try_from(unsafe_idx as u64 * target_item_size as u64) {
        Ok(d) => map_item.offset.wrapping_add(d),
        Err(_) => INVALID_OFFSET,
    }
}

/// `ReadMethodHandleFieldOrMethodId`.
fn read_method_handle_field_or_method_id(
    image: &[u8],
    map_item: &MapItem,
    target_item_size: usize,
    min_type: u16,
    max_type: u16,
    location: Offset,
) -> Offset {
    let Some(mh_type) = rd_u16(image, location as usize) else { return INVALID_OFFSET };
    if mh_type >= METHOD_HANDLE_MAX {
        return INVALID_OFFSET;
    }
    if mh_type < min_type || mh_type > max_type {
        return DEX_SENTINEL_INDEX_AS_OFFSET;
    }
    read_target_index(image, map_item, target_item_size, 2, location.wrapping_add(4))
}

/// `ReadTargetOffset32`.
fn read_target_offset32(image: &[u8], location: Offset) -> Offset {
    let Some(unsafe_target) = rd_u32(image, location as usize) else { return INVALID_OFFSET };
    if unsafe_target == DEX_SENTINEL_OFFSET {
        return unsafe_target;
    }
    if unsafe_target as usize >= image.len() {
        return INVALID_OFFSET;
    }
    unsafe_target
}

// ---------------------------------------------------------------------------
// Writers.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriterKind {
    /// Index of a target item written as u16 / u32 (`WriteTargetIndex`).
    Index16,
    Index32,
    Abs32,
    Rel8,
    Rel16,
    Rel32,
    /// Unknown type tag: every write fails.
    Invalid,
}

/// A DEX `ReferenceWriter` (`ReferenceWriterAdaptor`). Stateless.
#[derive(Debug, Clone)]
pub struct DexWriter {
    kind: WriterKind,
    map_item: MapItem,
    item_size: usize,
}

impl DexWriter {
    /// `PutNext`. `Err` where C++ would abort (`checked_cast` failure or a write
    /// outside `image`); silently ignored writes (out-of-range index, relative
    /// delta that does not fit) return `Ok`.
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> Result<(), Error> {
        match self.kind {
            WriterKind::Index16 | WriterKind::Index32 => {
                let idx = (r.target.wrapping_sub(self.map_item.offset) as usize) / self.item_size;
                if idx >= self.map_item.size as usize {
                    // "Target index out of bounds": logged, nothing written.
                    return Ok(());
                }
                if self.kind == WriterKind::Index16 {
                    let v = u16::try_from(idx).map_err(|_| fatal("dex writer: index does not fit u16"))?;
                    write_bytes(image, r.location, &v.to_le_bytes())
                } else {
                    let v = u32::try_from(idx).map_err(|_| fatal("dex writer: index does not fit u32"))?;
                    write_bytes(image, r.location, &v.to_le_bytes())
                }
            }
            WriterKind::Abs32 => write_bytes(image, r.location, &r.target.to_le_bytes()),
            WriterKind::Rel8 | WriterKind::Rel16 | WriterKind::Rel32 => {
                let byte_diff = r.target as i64 - r.location as i64;
                // DCHECK_EQ(0, byte_diff % kInstrUnitSize) only in C++ debug builds.
                let delta = byte_diff / INSTR_UNIT_SIZE as i64 + 1;
                match self.kind {
                    WriterKind::Rel8 => match i8::try_from(delta) {
                        Ok(d) => write_bytes(image, r.location, &d.to_le_bytes()),
                        Err(_) => Ok(()),
                    },
                    WriterKind::Rel16 => match i16::try_from(delta) {
                        Ok(d) => write_bytes(image, r.location, &d.to_le_bytes()),
                        Err(_) => Ok(()),
                    },
                    _ => match i32::try_from(delta) {
                        Ok(d) => write_bytes(image, r.location, &d.to_le_bytes()),
                        Err(_) => Ok(()),
                    },
                }
            }
            WriterKind::Invalid => Err(fatal("dex writer: unknown type tag")),
        }
    }
}

fn write_bytes(image: &mut [u8], location: Offset, bytes: &[u8]) -> Result<(), Error> {
    let start = location as usize;
    let end = start.checked_add(bytes.len()).ok_or(fatal("dex writer: out of bounds"))?;
    let dst = image.get_mut(start..end).ok_or(fatal("dex writer: out of bounds"))?;
    dst.copy_from_slice(bytes);
    Ok(())
}

// ---------------------------------------------------------------------------
// Header.
// ---------------------------------------------------------------------------

/// `ReadDexHeader` result: DEX version (35, 37, 38 or 39).
fn read_dex_header(image: &[u8]) -> Option<i32> {
    if image.len() < HEADER_ITEM_SIZE {
        return None;
    }
    if image[0] != b'd' || image[1] != b'e' || image[2] != b'x' || image[3] != b'\n' || image[7] != 0 {
        return None;
    }
    let mut dex_version = 0i32;
    for &c in &image[4..7] {
        if !c.is_ascii_digit() {
            return None;
        }
        dex_version = dex_version * 10 + (c - b'0') as i32;
    }
    if !matches!(dex_version, 35 | 37 | 38 | 39) {
        return None;
    }
    let file_size = rd_u32(image, HEADER_FILE_SIZE)?;
    let map_off = rd_u32(image, HEADER_MAP_OFF)?;
    if file_size as usize > image.len() || (file_size as usize) < HEADER_ITEM_SIZE || (map_off as usize) < HEADER_ITEM_SIZE {
        return None;
    }
    Some(dex_version)
}

/// `ParseItemOffsets`: a flattened jagged list `NTTT|NTT|...`.
fn parse_item_offsets(image: &[u8], map_item: &MapItem, item_width: usize) -> Option<Vec<Offset>> {
    if !covers_array(image.len(), map_item.offset as usize, map_item.size as usize, 4) {
        return None;
    }
    let mut source = Src::new(image, map_item.offset as usize);
    let mut offsets = Vec::new();
    for _ in 0..map_item.size {
        if !source.align_on(4) {
            return None;
        }
        let unsafe_size = source.get_u32()?;
        if !covers_array(source.remaining(), 0, unsafe_size as usize, item_width) {
            return None;
        }
        for _ in 0..unsafe_size {
            offsets.push(source.pos as Offset);
            if !source.skip(item_width) {
                return None;
            }
        }
    }
    Some(offsets)
}

/// Offsets from `ParseAnnotationsDirectoryItems`.
#[derive(Debug, Clone, Default)]
struct AnnotationsDirectoryOffsets {
    items: Vec<Offset>,
    fields: Vec<Offset>,
    methods: Vec<Offset>,
    parameters: Vec<Offset>,
}

fn parse_annotations_directory_items(image: &[u8], map_item: &MapItem) -> Option<AnnotationsDirectoryOffsets> {
    if !covers_array(image.len(), map_item.offset as usize, map_item.size as usize, ANNOTATIONS_DIRECTORY_ITEM_SIZE) {
        return None;
    }
    let mut source = Src::new(image, map_item.offset as usize);
    let mut out = AnnotationsDirectoryOffsets::default();
    fn parse_list(source: &mut Src, unsafe_size: u32, item_width: usize, offsets: &mut Vec<Offset>) -> bool {
        if !covers_array(source.remaining(), 0, unsafe_size as usize, item_width) {
            return false;
        }
        for _ in 0..unsafe_size {
            offsets.push(source.pos as Offset);
            if !source.skip(item_width) {
                return false;
            }
        }
        true
    }
    for _ in 0..map_item.size {
        if !source.align_on(4) {
            return None;
        }
        out.items.push(source.pos as Offset);
        // Header: class_annotations_off, fields_size, annotated_methods_size,
        // annotated_parameters_size.
        let _class_annotations_off = source.get_u32()?;
        let fields_size = source.get_u32()?;
        let methods_size = source.get_u32()?;
        let parameters_size = source.get_u32()?;
        if !(parse_list(&mut source, fields_size, FIELD_ANNOTATION_SIZE, &mut out.fields)
            && parse_list(&mut source, methods_size, METHOD_ANNOTATION_SIZE, &mut out.methods)
            && parse_list(&mut source, parameters_size, PARAMETER_ANNOTATION_SIZE, &mut out.parameters))
        {
            return None;
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// DisassemblerDex.
// ---------------------------------------------------------------------------

/// The DEX disassembler.
#[derive(Debug, Clone)]
pub struct DisassemblerDex {
    /// The image shrunk to the header's `file_size`.
    image: Vec<u8>,
    dex_version: i32,
    string_map_item: MapItem,
    type_map_item: MapItem,
    proto_map_item: MapItem,
    field_map_item: MapItem,
    method_map_item: MapItem,
    class_def_map_item: MapItem,
    call_site_map_item: MapItem,
    method_handle_map_item: MapItem,
    type_list_map_item: MapItem,
    annotation_set_ref_list_map_item: MapItem,
    annotation_set_map_item: MapItem,
    code_map_item: MapItem,
    annotations_directory_map_item: MapItem,
    code_item_offsets: Vec<Offset>,
    type_list_offsets: Vec<Offset>,
    annotation_set_ref_list_offsets: Vec<Offset>,
    annotation_set_offsets: Vec<Offset>,
    annotations_directory_item_offsets: Vec<Offset>,
    annotations_directory_item_field_annotation_offsets: Vec<Offset>,
    annotations_directory_item_method_annotation_offsets: Vec<Offset>,
    annotations_directory_item_parameter_annotation_offsets: Vec<Offset>,
}

impl Default for DisassemblerDex {
    /// An unparsed disassembler (C++ `DisassemblerDex()`); only
    /// `reference_groups()` is meaningful.
    fn default() -> Self {
        DisassemblerDex {
            image: Vec::new(),
            dex_version: 0,
            string_map_item: MapItem::default(),
            type_map_item: MapItem::default(),
            proto_map_item: MapItem::default(),
            field_map_item: MapItem::default(),
            method_map_item: MapItem::default(),
            class_def_map_item: MapItem::default(),
            call_site_map_item: MapItem::default(),
            method_handle_map_item: MapItem::default(),
            type_list_map_item: MapItem::default(),
            annotation_set_ref_list_map_item: MapItem::default(),
            annotation_set_map_item: MapItem::default(),
            code_map_item: MapItem::default(),
            annotations_directory_map_item: MapItem::default(),
            code_item_offsets: Vec::new(),
            type_list_offsets: Vec::new(),
            annotation_set_ref_list_offsets: Vec::new(),
            annotation_set_offsets: Vec::new(),
            annotations_directory_item_offsets: Vec::new(),
            annotations_directory_item_field_annotation_offsets: Vec::new(),
            annotations_directory_item_method_annotation_offsets: Vec::new(),
            annotations_directory_item_parameter_annotation_offsets: Vec::new(),
        }
    }
}

impl DisassemblerDex {
    /// `DisassemblerDex::kVersion`.
    pub const VERSION: u16 = 1;

    /// `QuickDetect`: `ReadDexHeader` without further parsing.
    pub fn quick_detect(image: &[u8]) -> bool {
        read_dex_header(image).is_some()
    }

    /// `Parse` (via `MakeDisassemblerOfType`). `None` on any failure.
    pub fn parse(image: &[u8]) -> Option<Self> {
        let dex_version = read_dex_header(image)?;
        let file_size = rd_u32(image, HEADER_FILE_SIZE)? as usize;
        let map_off = rd_u32(image, HEADER_MAP_OFF)? as usize;
        let image = &image[..file_size];

        // Map list: `size` followed by `size` map items (at most 21).
        let mut source = Src::new(image, map_off);
        let list_size = source.get_u32()?;
        if list_size > MAX_ITEM_LIST_SIZE {
            return None;
        }
        // GetArray: empty (failure) if insufficient data; `list_size == 0` is
        // empty too.
        if source.remaining() / MAP_ITEM_SIZE < list_size as usize || list_size == 0 {
            return None;
        }
        let mut map_item_map: BTreeMap<u16, MapItem> = BTreeMap::new();
        for i in 0..list_size as usize {
            let item = MapItem::read(&image[source.pos + i * MAP_ITEM_SIZE..])?;
            let item_size = get_item_base_size(item.type_code);
            // `item.size` is the number of items.
            if !covers_array(image.len(), item.offset as usize, item.size as usize, item_size) {
                return None;
            }
            if map_item_map.insert(item.type_code, item).is_some() {
                return None; // A type must appear at most once.
            }
        }
        let get = |t: u16| map_item_map.get(&t).copied().unwrap_or_default();

        let mut d = DisassemblerDex {
            image: image.to_vec(),
            dex_version,
            string_map_item: get(TYPE_STRING_ID_ITEM),
            type_map_item: get(TYPE_TYPE_ID_ITEM),
            proto_map_item: get(TYPE_PROTO_ID_ITEM),
            field_map_item: get(TYPE_FIELD_ID_ITEM),
            method_map_item: get(TYPE_METHOD_ID_ITEM),
            class_def_map_item: get(TYPE_CLASS_DEF_ITEM),
            call_site_map_item: get(TYPE_CALL_SITE_ID_ITEM),
            method_handle_map_item: get(TYPE_METHOD_HANDLE_ITEM),
            type_list_map_item: get(TYPE_TYPE_LIST),
            annotation_set_ref_list_map_item: get(TYPE_ANNOTATION_SET_REF_LIST),
            annotation_set_map_item: get(TYPE_ANNOTATION_SET_ITEM),
            code_map_item: get(TYPE_CODE_ITEM),
            annotations_directory_map_item: get(TYPE_ANNOTATIONS_DIRECTORY_ITEM),
            ..Default::default()
        };

        // Structural parse of variable-length lists, directories and code items.
        d.type_list_offsets = parse_item_offsets(image, &d.type_list_map_item, TYPE_ITEM_SIZE)?;
        d.annotation_set_ref_list_offsets =
            parse_item_offsets(image, &d.annotation_set_ref_list_map_item, ANNOTATION_SET_REF_ITEM_SIZE)?;
        d.annotation_set_offsets = parse_item_offsets(image, &d.annotation_set_map_item, ANNOTATION_OFF_ITEM_SIZE)?;
        let ad = parse_annotations_directory_items(image, &d.annotations_directory_map_item)?;
        d.annotations_directory_item_offsets = ad.items;
        d.annotations_directory_item_field_annotation_offsets = ad.fields;
        d.annotations_directory_item_method_annotation_offsets = ad.methods;
        d.annotations_directory_item_parameter_annotation_offsets = ad.parameters;

        let mut cip = CodeItemParser::init(image, &d.code_map_item)?;
        let mut code_item_offsets = Vec::with_capacity(d.code_map_item.size as usize);
        for _ in 0..d.code_map_item.size {
            code_item_offsets.push(cip.get_next()?);
        }
        // DEX files are required to have parsable code items.
        if code_item_offsets.is_empty() {
            return None;
        }
        d.code_item_offsets = code_item_offsets;
        Some(d)
    }

    /// `size()`: the header's `file_size`.
    pub fn size(&self) -> usize {
        self.image.len()
    }

    pub fn exe_type(&self) -> ExecutableType {
        ExecutableType::Dex
    }

    /// `GetExeTypeString`.
    pub fn exe_type_string(&self) -> String {
        format!("DEX (version {})", self.dex_version)
    }

    /// `Disassembler(4)`.
    pub fn num_equivalence_iterations(&self) -> i32 {
        4
    }

    /// `MakeReferenceGroups`: element `i` has `type_tag == i`.
    pub fn reference_groups(&self) -> Vec<ReferenceTypeTraits> {
        GROUPS
            .iter()
            .map(|&(width, ty, pool)| ReferenceTypeTraits { width, type_tag: TypeTag(ty), pool_tag: PoolTag(pool) })
            .collect()
    }

    /// References of `type_tag` in `[lo, hi)`. `lo` / `hi` must not straddle a
    /// reference body. `Err` for an unknown tag (C++ indexes out of range).
    pub fn try_read_references(&mut self, type_tag: TypeTag, lo: Offset, hi: Offset) -> Result<Vec<Reference>, Error> {
        let img: &[u8] = &self.image;
        let idx = |map: &MapItem, size: usize, w: u8| {
            let map = *map;
            move |loc: Offset| read_target_index(img, &map, size, w, loc)
        };
        let off32 = |loc: Offset| read_target_offset32(img, loc);
        // Item reader helpers: (map, item_size, rel_location, mapper).
        let item = |map: &MapItem, item_size: usize, rel: usize, mapper: &dyn Fn(Offset) -> Offset| {
            read_item_refs(lo, hi, map, item_size as u32, rel as u32, mapper, false)
        };
        let cached = |rel: u32, offs: &[Offset], mapper: &dyn Fn(Offset) -> Offset| read_cached_refs(lo, hi, rel, offs, mapper);
        let code = |filter: &dyn Fn(&InstrValue) -> Offset, mapper: &dyn Fn(Offset) -> Offset| {
            read_instruction_refs(img, lo, hi, &self.code_item_offsets, filter, mapper)
        };
        // Filters. `instr.opcode` is the table entry's first opcode.
        let fmt_c = |v: &InstrValue, ops: &[u8]| v.instr.format == FormatId::C && ops.contains(&v.instr.opcode);
        let c_plus2 = |ops: &'static [u8]| move |v: &InstrValue| if fmt_c(v, ops) { v.instr_offset.wrapping_add(2) } else { INVALID_OFFSET };
        let fmt_t_plus = |ops: &'static [u8], plus: u32| {
            move |v: &InstrValue| {
                if v.instr.format == FormatId::T && ops.contains(&v.instr.opcode) {
                    v.instr_offset.wrapping_add(plus)
                } else {
                    INVALID_OFFSET
                }
            }
        };
        let (string, ty, proto, field, method) =
            (&self.string_map_item, &self.type_map_item, &self.proto_map_item, &self.field_map_item, &self.method_map_item);
        let (sid, tid, pid, fid, mid) = (STRING_ID_ITEM_SIZE, TYPE_ID_ITEM_SIZE, PROTO_ID_ITEM_SIZE, FIELD_ID_ITEM_SIZE, METHOD_ID_ITEM_SIZE);

        let out = match type_tag.0 {
            R::TYPE_ID_TO_DESCRIPTOR_STRING_ID => item(&self.type_map_item, TYPE_ID_ITEM_SIZE, 0, &idx(string, sid, 4)),
            R::PROTO_ID_TO_SHORTY_STRING_ID => item(proto, PROTO_ID_ITEM_SIZE, 0, &idx(string, sid, 4)),
            R::FIELD_ID_TO_NAME_STRING_ID => item(field, FIELD_ID_ITEM_SIZE, 4, &idx(string, sid, 4)),
            R::METHOD_ID_TO_NAME_STRING_ID => item(method, METHOD_ID_ITEM_SIZE, 4, &idx(string, sid, 4)),
            R::CLASS_DEF_TO_SOURCE_FILE_STRING_ID => item(&self.class_def_map_item, CLASS_DEF_ITEM_SIZE, 16, &idx(string, sid, 4)),
            R::CODE_TO_STRING_ID16 => code(&c_plus2(&[0x1A]), &idx(string, sid, 2)),
            R::CODE_TO_STRING_ID32 => code(&c_plus2(&[0x1B]), &idx(string, sid, 4)),
            R::PROTO_ID_TO_RETURN_TYPE_ID => item(proto, PROTO_ID_ITEM_SIZE, 4, &idx(ty, tid, 4)),
            R::FIELD_ID_TO_CLASS_TYPE_ID => item(field, FIELD_ID_ITEM_SIZE, 0, &idx(ty, tid, 2)),
            R::FIELD_ID_TO_TYPE_ID => item(field, FIELD_ID_ITEM_SIZE, 2, &idx(ty, tid, 2)),
            R::METHOD_ID_TO_CLASS_TYPE_ID => item(method, METHOD_ID_ITEM_SIZE, 0, &idx(ty, tid, 2)),
            R::CLASS_DEF_TO_CLASS_TYPE_ID => item(&self.class_def_map_item, CLASS_DEF_ITEM_SIZE, 0, &idx(ty, tid, 4)),
            R::CLASS_DEF_TO_SUPER_CLASS_TYPE_ID => item(&self.class_def_map_item, CLASS_DEF_ITEM_SIZE, 8, &idx(ty, tid, 4)),
            R::TYPE_LIST_TO_TYPE_ID => cached(0, &self.type_list_offsets, &idx(ty, tid, 2)),
            R::CODE_TO_TYPE_ID => code(&c_plus2(&[0x1C, 0x1F, 0x20, 0x22, 0x23, 0x24, 0x25]), &idx(ty, tid, 2)),
            R::CODE_TO_PROTO_ID => {
                let filter = |v: &InstrValue| {
                    if v.instr.format == FormatId::C {
                        if v.instr.opcode == 0xFA || v.instr.opcode == 0xFB {
                            return v.instr_offset.wrapping_add(6);
                        }
                        if v.instr.opcode == 0xFF {
                            return v.instr_offset.wrapping_add(2);
                        }
                    }
                    INVALID_OFFSET
                };
                code(&filter, &idx(proto, pid, 2))
            }
            R::METHOD_ID_TO_PROTO_ID => item(method, METHOD_ID_ITEM_SIZE, 2, &idx(proto, pid, 2)),
            R::CODE_TO_FIELD_ID => code(&c_plus2(&[0x52, 0x60]), &idx(field, fid, 2)),
            R::METHOD_HANDLE_TO_FIELD_ID => {
                let m = |loc: Offset| {
                    read_method_handle_field_or_method_id(img, field, fid, METHOD_HANDLE_STATIC_PUT, METHOD_HANDLE_INSTANCE_GET, loc)
                };
                read_item_refs(lo, hi, &self.method_handle_map_item, METHOD_HANDLE_ITEM_SIZE as u32, 4, &m, true)
            }
            R::ANNOTATIONS_DIRECTORY_TO_FIELD_ID => {
                cached(0, &self.annotations_directory_item_field_annotation_offsets, &idx(field, fid, 4))
            }
            R::CODE_TO_METHOD_ID => code(&c_plus2(&[0x6E, 0x74, 0xFA, 0xFB]), &idx(method, mid, 2)),
            R::METHOD_HANDLE_TO_METHOD_ID => {
                let m = |loc: Offset| {
                    read_method_handle_field_or_method_id(
                        img,
                        method,
                        mid,
                        METHOD_HANDLE_INVOKE_STATIC,
                        METHOD_HANDLE_INVOKE_INTERFACE,
                        loc,
                    )
                };
                read_item_refs(lo, hi, &self.method_handle_map_item, METHOD_HANDLE_ITEM_SIZE as u32, 4, &m, true)
            }
            R::ANNOTATIONS_DIRECTORY_TO_METHOD_ID => {
                cached(0, &self.annotations_directory_item_method_annotation_offsets, &idx(method, mid, 4))
            }
            R::ANNOTATIONS_DIRECTORY_TO_PARAMETER_METHOD_ID => {
                cached(0, &self.annotations_directory_item_parameter_annotation_offsets, &idx(method, mid, 4))
            }
            R::CODE_TO_CALL_SITE_ID => {
                code(&c_plus2(&[0xFC, 0xFD]), &idx(&self.call_site_map_item, CALL_SITE_ID_ITEM_SIZE, 2))
            }
            R::CODE_TO_METHOD_HANDLE => {
                code(&c_plus2(&[0xFE]), &idx(&self.method_handle_map_item, METHOD_HANDLE_ITEM_SIZE, 2))
            }
            R::PROTO_ID_TO_PARAMETERS_TYPE_LIST => item(proto, PROTO_ID_ITEM_SIZE, 8, &off32),
            R::CLASS_DEF_TO_INTERFACES_TYPE_LIST => item(&self.class_def_map_item, CLASS_DEF_ITEM_SIZE, 12, &off32),
            R::ANNOTATIONS_DIRECTORY_TO_PARAMETER_ANNOTATION_SET_REF => {
                cached(4, &self.annotations_directory_item_parameter_annotation_offsets, &off32)
            }
            R::ANNOTATION_SET_REF_LIST_TO_ANNOTATION_SET => cached(0, &self.annotation_set_ref_list_offsets, &off32),
            R::ANNOTATIONS_DIRECTORY_TO_CLASS_ANNOTATION_SET => cached(0, &self.annotations_directory_item_offsets, &off32),
            R::ANNOTATIONS_DIRECTORY_TO_FIELD_ANNOTATION_SET => {
                cached(4, &self.annotations_directory_item_field_annotation_offsets, &off32)
            }
            R::ANNOTATIONS_DIRECTORY_TO_METHOD_ANNOTATION_SET => {
                cached(4, &self.annotations_directory_item_method_annotation_offsets, &off32)
            }
            R::CLASS_DEF_TO_CLASS_DATA => item(&self.class_def_map_item, CLASS_DEF_ITEM_SIZE, 24, &off32),
            R::CODE_TO_REL_CODE8 => {
                let mapper = |location: Offset| {
                    let delta = rd_u8(img, location as usize).map_or(0, |b| b as i8 as i32);
                    location.wrapping_add((delta.wrapping_sub(1).wrapping_mul(INSTR_UNIT_SIZE)) as u32)
                };
                code(&fmt_t_plus(&[0x28], 1), &mapper)
            }
            R::CODE_TO_REL_CODE16 => {
                let mapper = |location: Offset| {
                    let delta = rd_u16(img, location as usize).map_or(0, |b| b as i16 as i32);
                    location.wrapping_add((delta.wrapping_sub(1).wrapping_mul(INSTR_UNIT_SIZE)) as u32)
                };
                code(&fmt_t_plus(&[0x29, 0x32, 0x38], 2), &mapper)
            }
            R::CODE_TO_REL_CODE32 => {
                let mapper = |location: Offset| {
                    let delta = rd_u32(img, location as usize).map_or(0, |b| b as i32 as i64);
                    let target = location as i64 + (delta - 1) * INSTR_UNIT_SIZE as i64;
                    match u32::try_from(target) {
                        Ok(t) if t < OFFSET_BOUND => t,
                        _ => INVALID_OFFSET,
                    }
                };
                code(&fmt_t_plus(&[0x26, 0x2A, 0x2B, 0x2C], 2), &mapper)
            }
            R::STRING_ID_TO_STRING_DATA => item(string, STRING_ID_ITEM_SIZE, 0, &off32),
            R::ANNOTATION_SET_TO_ANNOTATION => cached(0, &self.annotation_set_offsets, &off32),
            R::CLASS_DEF_TO_STATIC_VALUES_ENCODED_ARRAY => item(&self.class_def_map_item, CLASS_DEF_ITEM_SIZE, 28, &off32),
            R::CLASS_DEF_TO_ANNOTATION_DIRECTORY => item(&self.class_def_map_item, CLASS_DEF_ITEM_SIZE, 20, &off32),
            R::CALL_SITE_ID_TO_CALL_SITE => item(&self.call_site_map_item, CALL_SITE_ID_ITEM_SIZE, 0, &off32),
            _ => return Err(fatal("dex: unknown reference type tag")),
        };
        Ok(out)
    }

    /// Lossy wrapper of [`try_read_references`](Self::try_read_references).
    pub fn read_references(&mut self, type_tag: TypeTag, lo: Offset, hi: Offset) -> Vec<Reference> {
        self.try_read_references(type_tag, lo, hi).unwrap_or_default()
    }

    /// `ReferenceGroup::GetWriter` (`MakeWrite*`).
    pub fn make_writer(&mut self, type_tag: TypeTag) -> DexWriter {
        use WriterKind::*;
        let w = |kind: WriterKind, map: &MapItem, item_size: usize| DexWriter { kind, map_item: *map, item_size };
        let none = MapItem::default();
        let (s, t, p, f, m) = (&self.string_map_item, &self.type_map_item, &self.proto_map_item, &self.field_map_item, &self.method_map_item);
        match type_tag.0 {
            0..=4 | 6 => w(Index32, s, STRING_ID_ITEM_SIZE),
            5 => w(Index16, s, STRING_ID_ITEM_SIZE),
            R::PROTO_ID_TO_RETURN_TYPE_ID | R::CLASS_DEF_TO_CLASS_TYPE_ID | R::CLASS_DEF_TO_SUPER_CLASS_TYPE_ID => {
                w(Index32, t, TYPE_ID_ITEM_SIZE)
            }
            R::FIELD_ID_TO_CLASS_TYPE_ID
            | R::FIELD_ID_TO_TYPE_ID
            | R::METHOD_ID_TO_CLASS_TYPE_ID
            | R::TYPE_LIST_TO_TYPE_ID
            | R::CODE_TO_TYPE_ID => w(Index16, t, TYPE_ID_ITEM_SIZE),
            R::CODE_TO_PROTO_ID | R::METHOD_ID_TO_PROTO_ID => w(Index16, p, PROTO_ID_ITEM_SIZE),
            R::CODE_TO_FIELD_ID | R::METHOD_HANDLE_TO_FIELD_ID => w(Index16, f, FIELD_ID_ITEM_SIZE),
            R::ANNOTATIONS_DIRECTORY_TO_FIELD_ID => w(Index32, f, FIELD_ID_ITEM_SIZE),
            R::CODE_TO_METHOD_ID | R::METHOD_HANDLE_TO_METHOD_ID => w(Index16, m, METHOD_ID_ITEM_SIZE),
            R::ANNOTATIONS_DIRECTORY_TO_METHOD_ID | R::ANNOTATIONS_DIRECTORY_TO_PARAMETER_METHOD_ID => {
                w(Index32, m, METHOD_ID_ITEM_SIZE)
            }
            R::CODE_TO_CALL_SITE_ID => w(Index16, &self.call_site_map_item, CALL_SITE_ID_ITEM_SIZE),
            R::CODE_TO_METHOD_HANDLE => w(Index16, &self.method_handle_map_item, METHOD_HANDLE_ITEM_SIZE),
            R::PROTO_ID_TO_PARAMETERS_TYPE_LIST..=R::CLASS_DEF_TO_CLASS_DATA => w(Abs32, &none, 1),
            R::CODE_TO_REL_CODE8 => w(Rel8, &none, 1),
            R::CODE_TO_REL_CODE16 => w(Rel16, &none, 1),
            R::CODE_TO_REL_CODE32 => w(Rel32, &none, 1),
            R::STRING_ID_TO_STRING_DATA..=R::CALL_SITE_ID_TO_CALL_SITE => w(Abs32, &none, 1),
            _ => w(Invalid, &none, 1),
        }
    }

    /// The (shrunk) image the disassembler was parsed from.
    pub fn image(&self) -> &[u8] {
        &self.image
    }

    /// Offsets of the parsed code items (test / debugging helper).
    pub fn code_item_offsets(&self) -> &[Offset] {
        &self.code_item_offsets
    }
}

#[cfg(test)]
mod tests;
