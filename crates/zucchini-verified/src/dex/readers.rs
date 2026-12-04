//! The three DEX reference reader shapes (run eagerly, producing the same
//! sequence as the lazy C++ readers): `ItemReferenceReader` (fixed-size items
//! in a map item), `CachedItemListReferenceReader` (sorted list of item
//! offsets, searched with the exact libstdc++ `upper_bound`) and
//! `InstructionReferenceReader` (Dalvik instructions of all code items), plus
//! the target mappers they use.

use vstd::prelude::*;

use super::instr::{Fmt, Instr, InstructionParser};
use super::{
    read_u16, read_u32, read_u8, MapItem, INVALID_OFFSET, METHOD_HANDLE_MAX, OFFSET_BOUND,
    SENTINEL_INDEX_AS_OFFSET, SENTINEL_OFFSET,
};
use crate::disasm_model::Reference;
use crate::pe::upper_bound;

verus! {

/// `ReadTargetIndex<INT>` (`width` is 2 or 4): the offset of the item the
/// index stored at `location` refers to.
pub fn read_target_index(
    image: &[u8],
    map_item: &MapItem,
    target_item_size: u32,
    width: u8,
    location: u32,
) -> (r: u32) {
    let idx: Option<u32> = if width == 2 {
        match read_u16(image, location as usize) {
            Some(v) => Some(v as u32),
            None => None,
        }
    } else {
        read_u32(image, location as usize)
    };
    let unsafe_idx = match idx {
        Some(v) => v,
        None => {
            return INVALID_OFFSET;
        },
    };
    if unsafe_idx == SENTINEL_INDEX_AS_OFFSET {
        return unsafe_idx;
    }
    if unsafe_idx >= map_item.size {
        return INVALID_OFFSET;
    }
    assert((unsafe_idx as u64) * (target_item_size as u64) <= 0xFFFF_FFFFu64 * 0xFFFF_FFFFu64) by (nonlinear_arith)
        requires
            unsafe_idx <= 0xFFFF_FFFFu32,
            target_item_size <= 0xFFFF_FFFFu32,
    ;
    let d: u64 = (unsafe_idx as u64) * (target_item_size as u64);
    if d > 0xFFFF_FFFF {
        return INVALID_OFFSET;
    }
    map_item.offset.wrapping_add(d as u32)
}

/// `ReadMethodHandleFieldOrMethodId`.
pub fn read_method_handle_field_or_method_id(
    image: &[u8],
    map_item: &MapItem,
    target_item_size: u32,
    min_type: u16,
    max_type: u16,
    location: u32,
) -> (r: u32) {
    let mh_type = match read_u16(image, location as usize) {
        Some(v) => v,
        None => {
            return INVALID_OFFSET;
        },
    };
    if mh_type >= METHOD_HANDLE_MAX {
        return INVALID_OFFSET;
    }
    if mh_type < min_type || mh_type > max_type {
        return SENTINEL_INDEX_AS_OFFSET;
    }
    read_target_index(image, map_item, target_item_size, 2, location.wrapping_add(4))
}

/// `ReadTargetOffset32`.
pub fn read_target_offset32(image: &[u8], location: u32) -> (r: u32) {
    let unsafe_target = match read_u32(image, location as usize) {
        Some(v) => v,
        None => {
            return INVALID_OFFSET;
        },
    };
    if unsafe_target == SENTINEL_OFFSET {
        return unsafe_target;
    }
    if unsafe_target as usize >= image.len() {
        return INVALID_OFFSET;
    }
    unsafe_target
}

/// A target mapper (location of a reference -> target offset).
pub enum Mapper {
    /// `ReadTargetIndex` with a 2 or 4 byte index.
    Idx { map: MapItem, target_size: u32, width: u8 },
    /// `ReadTargetOffset32`.
    Off32,
    /// `ReadMethodHandleFieldOrMethodId`.
    MhIdx { map: MapItem, target_size: u32, min_type: u16, max_type: u16 },
    /// `CODE_TO_REL_CODE8`: `location + (delta - 1) * 2` in wrapping u32.
    Rel8,
    Rel16,
    /// `CODE_TO_REL_CODE32`: checked, `< kOffsetBound`.
    Rel32,
}

impl Mapper {
    pub fn apply(&self, image: &[u8], loc: u32) -> (r: u32) {
        match self {
            Mapper::Idx { map, target_size, width } => read_target_index(
                image,
                map,
                *target_size,
                *width,
                loc,
            ),
            Mapper::Off32 => read_target_offset32(image, loc),
            Mapper::MhIdx { map, target_size, min_type, max_type } => {
                read_method_handle_field_or_method_id(
                    image,
                    map,
                    *target_size,
                    *min_type,
                    *max_type,
                    loc,
                )
            },
            Mapper::Rel8 => {
                let delta: i64 = match read_u8(image, loc as usize) {
                    Some(b) => (b as i8) as i64,
                    None => 0,
                };
                loc.wrapping_add(((delta - 1) * 2) as u32)
            },
            Mapper::Rel16 => {
                let delta: i64 = match read_u16(image, loc as usize) {
                    Some(b) => (b as i16) as i64,
                    None => 0,
                };
                loc.wrapping_add(((delta - 1) * 2) as u32)
            },
            Mapper::Rel32 => {
                let delta: i64 = match read_u32(image, loc as usize) {
                    Some(b) => (b as i32) as i64,
                    None => 0,
                };
                let target: i64 = (loc as i64) + (delta - 1) * 2;
                if 0 <= target && target <= 0xFFFF_FFFF && (target as u32) < OFFSET_BOUND {
                    target as u32
                } else {
                    INVALID_OFFSET
                }
            },
        }
    }
}

/// `ItemReferenceReader` (run eagerly). `mapper_wants_item`: the mapper gets
/// the item start instead of the reference location.
pub fn read_item_refs(
    lo: u32,
    hi: u32,
    map_item: &MapItem,
    item_size: u32,
    rel_location: u32,
    image: &[u8],
    mapper: &Mapper,
    mapper_wants_item: bool,
) -> (r: Vec<Reference>)
    requires
        2 <= item_size,
{
    let base = map_item.offset;
    let num_items = map_item.size;
    let mapper_input_delta = if mapper_wants_item {
        0
    } else {
        rel_location
    };
    let mut cur_idx: u32;
    if base == 0 {
        cur_idx = num_items;
    } else if lo < base {
        cur_idx = 0;
    } else if lo < base.wrapping_add(num_items.wrapping_mul(item_size)) {
        cur_idx = (lo - base) / item_size;
        if lo > base.wrapping_add(cur_idx.wrapping_mul(item_size)).wrapping_add(rel_location) {
            // `cur_idx <= u32::MAX / 2`, so this cannot wrap.
            cur_idx = cur_idx.wrapping_add(1);
        }
    } else {
        cur_idx = num_items;
    }
    // (A start past the end reads nothing; clamping keeps the loop measure.)
    if cur_idx > num_items {
        cur_idx = num_items;
    }
    let mut out: Vec<Reference> = Vec::new();
    while cur_idx < num_items
        invariant
            cur_idx <= num_items,
        decreases num_items - cur_idx,
    {
        let item_offset = base.wrapping_add(cur_idx.wrapping_mul(item_size));
        let location = item_offset.wrapping_add(rel_location);
        if location >= hi {
            break ;
        }
        let target = mapper.apply(image, item_offset.wrapping_add(mapper_input_delta));
        if target == SENTINEL_OFFSET || target == SENTINEL_INDEX_AS_OFFSET {
            cur_idx += 1;
            continue ;
        }
        if target == INVALID_OFFSET {
            break ;
        }
        cur_idx += 1;
        out.push(Reference { location, target });
    }
    out
}

/// `CachedItemListReferenceReader` (run eagerly). `item_offsets` is expected
/// sorted; `upper_bound` is the exact libstdc++ loop, so unsorted input
/// behaves as C++ too. Only target 0 is skipped (not `0xFFFFFFFF`).
pub fn read_cached_refs(
    lo: u32,
    hi: u32,
    rel_location: u32,
    item_offsets: &[u32],
    image: &[u8],
    mapper: &Mapper,
) -> (r: Vec<Reference>) {
    let mut cur = upper_bound(item_offsets, lo as usize);
    if cur != 0 && item_offsets[cur - 1].wrapping_add(rel_location) >= lo {
        cur -= 1;
    }
    let mut out: Vec<Reference> = Vec::new();
    while cur < item_offsets.len()
        invariant
            cur <= item_offsets.len(),
        decreases item_offsets.len() - cur,
    {
        let location = item_offsets[cur].wrapping_add(rel_location);
        if location >= hi {
            break ;
        }
        let target = mapper.apply(image, location);
        if target == INVALID_OFFSET {
            break ;
        }
        cur += 1;
        if target == SENTINEL_OFFSET {
            continue ;
        }
        out.push(Reference { location, target });
    }
    out
}

/// The reference location inside the instruction at `off` for reference type
/// `tag`, or `INVALID_OFFSET` (`instr.opcode` is the table entry's first opcode).
pub fn code_filter(tag: u8, ins: &Instr, off: u32) -> (r: u32) {
    let op = ins.opcode;
    let is_c = ins.format == Fmt::C;
    let is_t = ins.format == Fmt::T;
    if tag == 5 {
        // CodeToStringId16
        if is_c && op == 0x1A { off.wrapping_add(2) } else { INVALID_OFFSET }
    } else if tag == 6 {
        if is_c && op == 0x1B { off.wrapping_add(2) } else { INVALID_OFFSET }
    } else if tag == 14 {
        // CodeToTypeId
        if is_c && (op == 0x1C || op == 0x1F || op == 0x20 || op == 0x22 || op == 0x23 || op
            == 0x24 || op == 0x25) {
            off.wrapping_add(2)
        } else {
            INVALID_OFFSET
        }
    } else if tag == 15 {
        // CodeToProtoId
        if is_c && (op == 0xFA || op == 0xFB) {
            off.wrapping_add(6)
        } else if is_c && op == 0xFF {
            off.wrapping_add(2)
        } else {
            INVALID_OFFSET
        }
    } else if tag == 17 {
        // CodeToFieldId
        if is_c && (op == 0x52 || op == 0x60) { off.wrapping_add(2) } else { INVALID_OFFSET }
    } else if tag == 20 {
        // CodeToMethodId
        if is_c && (op == 0x6E || op == 0x74 || op == 0xFA || op == 0xFB) {
            off.wrapping_add(2)
        } else {
            INVALID_OFFSET
        }
    } else if tag == 24 {
        // CodeToCallSiteId
        if is_c && (op == 0xFC || op == 0xFD) { off.wrapping_add(2) } else { INVALID_OFFSET }
    } else if tag == 25 {
        // CodeToMethodHandle
        if is_c && op == 0xFE { off.wrapping_add(2) } else { INVALID_OFFSET }
    } else if tag == 34 {
        // CodeToRelCode8
        if is_t && op == 0x28 { off.wrapping_add(1) } else { INVALID_OFFSET }
    } else if tag == 35 {
        if is_t && (op == 0x29 || op == 0x32 || op == 0x38) { off.wrapping_add(2) } else { INVALID_OFFSET }
    } else if tag == 36 {
        if is_t && (op == 0x26 || op == 0x2A || op == 0x2B || op == 0x2C) {
            off.wrapping_add(2)
        } else {
            INVALID_OFFSET
        }
    } else {
        INVALID_OFFSET
    }
}

/// `InstructionReferenceReader` (run eagerly) for reference type `tag`.
pub fn read_instruction_refs(
    image: &[u8],
    lo: u32,
    hi: u32,
    code_item_offsets: &[u32],
    tag: u8,
    mapper: &Mapper,
) -> (r: Vec<Reference>) {
    let mut out: Vec<Reference> = Vec::new();
    let n = code_item_offsets.len();
    if n == 0 {
        // C++ dereferences end(); cannot happen for a parsed DEX.
        return out;
    }
    // upper_bound(lo), then step back one (saturating).
    let mut cur = upper_bound(code_item_offsets, lo as usize);
    if cur > 0 {
        cur -= 1;
    }
    // `upper_bound` returns at most `n`, so `cur < n` here.
    loop
        invariant
            cur < n,
            n == code_item_offsets.len(),
        decreases n - cur,
    {
        let mut parser = InstructionParser::new(image, code_item_offsets[cur]);
        loop
            invariant
                parser.wf(image.len() as int),
            decreases parser.end - parser.pos,
        {
            match parser.read_next(image) {
                None => {
                    break ;
                },
                Some((instr_offset, ins)) => {
                    if instr_offset >= hi {
                        return out;
                    }
                    let location = code_filter(tag, &ins, instr_offset);
                    if location == INVALID_OFFSET || location < lo {
                        continue ;
                    }
                    if location >= hi {
                        return out;
                    }
                    let target = mapper.apply(image, location);
                    if target != INVALID_OFFSET {
                        out.push(Reference { location, target });
                    }
                },
            }
        }
        cur += 1;
        if cur == n {
            return out;
        }
    }
}

} // verus!
