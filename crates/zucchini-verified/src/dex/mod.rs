//! Verus-verified DEX disassembler (Phase 10d, `docs/PHASE10.md`): header and
//! map list parsing, the Dalvik instruction table and parser, code item
//! parsing, the item / cached-list / instruction reference readers for the 42
//! reference types, the writers and `DisassemblerDex`. Proven: total (no
//! panic, no overflow, in-bounds, terminating). Behaviour is identical to the
//! unverified port (`crates/zucchini/src/disasm/dex.rs`), checked by
//! differential tests.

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
    clippy::manual_range_contains,
    clippy::too_many_arguments,
    clippy::nonminimal_bool,
    clippy::if_same_then_else,
    clippy::assign_op_pattern,
    clippy::manual_unwrap_or_default,
    clippy::manual_unwrap_or,
    clippy::implicit_saturating_sub,
    unused_braces
)]

use vstd::prelude::*;

pub mod cursor;
pub mod disassembler;
pub mod instr;
pub mod parse;
pub mod readers;
pub mod writer;

use crate::pe::type_win_pe::{read_u16, read_u32};

verus! {

/// `kDexSentinelOffset`: absent item referenced by offset.
pub const SENTINEL_OFFSET: u32 = 0;
/// `kDexSentinelIndexAsOffset`: absent item referenced by index (`NO_INDEX`).
pub const SENTINEL_INDEX_AS_OFFSET: u32 = 0xFFFF_FFFF;
/// `kInvalidOffset` (`offset_t` max minus one).
pub const INVALID_OFFSET: u32 = 0xFFFF_FFFE;
/// `kOffsetBound`.
pub const OFFSET_BOUND: u32 = 0x7FFF_FFFF;

// Sizes of the packed structs.
pub const HEADER_ITEM_SIZE: usize = 112;
pub const STRING_ID_ITEM_SIZE: usize = 4;
pub const TYPE_ID_ITEM_SIZE: usize = 4;
pub const PROTO_ID_ITEM_SIZE: usize = 12;
pub const FIELD_ID_ITEM_SIZE: usize = 8;
pub const METHOD_ID_ITEM_SIZE: usize = 8;
pub const CLASS_DEF_ITEM_SIZE: usize = 32;
pub const CALL_SITE_ID_ITEM_SIZE: usize = 4;
pub const METHOD_HANDLE_ITEM_SIZE: usize = 8;
pub const CODE_ITEM_SIZE: usize = 16;
pub const MAP_ITEM_SIZE: usize = 12;
pub const TYPE_ITEM_SIZE: usize = 2;
pub const ANNOTATION_SET_REF_ITEM_SIZE: usize = 4;
pub const ANNOTATION_OFF_ITEM_SIZE: usize = 4;
pub const FIELD_ANNOTATION_SIZE: usize = 8;
pub const METHOD_ANNOTATION_SIZE: usize = 8;
pub const PARAMETER_ANNOTATION_SIZE: usize = 8;
pub const ANNOTATIONS_DIRECTORY_ITEM_SIZE: usize = 16;
pub const TRY_ITEM_SIZE: usize = 8;

// `HeaderItem` field offsets.
pub const HEADER_FILE_SIZE: usize = 32;
pub const HEADER_MAP_OFF: usize = 52;

/// Number of valid type codes for `map_item` elements in `map_list`.
pub const MAX_ITEM_LIST_SIZE: u32 = 21;

pub const TYPE_STRING_ID_ITEM: u16 = 0x0001;
pub const TYPE_TYPE_ID_ITEM: u16 = 0x0002;
pub const TYPE_PROTO_ID_ITEM: u16 = 0x0003;
pub const TYPE_FIELD_ID_ITEM: u16 = 0x0004;
pub const TYPE_METHOD_ID_ITEM: u16 = 0x0005;
pub const TYPE_CLASS_DEF_ITEM: u16 = 0x0006;
pub const TYPE_CALL_SITE_ID_ITEM: u16 = 0x0007;
pub const TYPE_METHOD_HANDLE_ITEM: u16 = 0x0008;
pub const TYPE_TYPE_LIST: u16 = 0x1001;
pub const TYPE_ANNOTATION_SET_REF_LIST: u16 = 0x1002;
pub const TYPE_ANNOTATION_SET_ITEM: u16 = 0x1003;
pub const TYPE_CODE_ITEM: u16 = 0x2001;
pub const TYPE_ANNOTATIONS_DIRECTORY_ITEM: u16 = 0x2006;

/// `MethodHandleType` bounds (`kStaticPut`, `kInstanceGet`, `kInvokeStatic`,
/// `kInvokeInterface`, `kMaxMethodHandleType`).
pub const METHOD_HANDLE_STATIC_PUT: u16 = 0x00;
pub const METHOD_HANDLE_INSTANCE_GET: u16 = 0x03;
pub const METHOD_HANDLE_INVOKE_STATIC: u16 = 0x04;
pub const METHOD_HANDLE_INVOKE_INTERFACE: u16 = 0x08;
pub const METHOD_HANDLE_MAX: u16 = 0x09;

/// `dex::MapItem` (`size` is the number of items, `offset` their start).
#[derive(Clone, Copy)]
pub struct MapItem {
    pub type_code: u16,
    pub unused: u16,
    pub size: u32,
    pub offset: u32,
}

impl MapItem {
    /// The all-zero item of an absent map entry.
    pub fn zero() -> (r: MapItem) {
        MapItem { type_code: 0, unused: 0, size: 0, offset: 0 }
    }

    /// Decodes the 12-byte map item at `b[off..off + 12]`; `None` if out of bounds.
    pub fn read(b: &[u8], off: usize) -> (r: Option<MapItem>) {
        if off > b.len() || b.len() - off < 12 {
            return None;
        }
        let t = read_u16(b, off);
        let u = read_u16(b, off + 2);
        let s = read_u32(b, off + 4);
        let o = read_u32(b, off + 8);
        match (t, u, s, o) {
            (Some(t), Some(u), Some(s), Some(o)) => Some(
                MapItem { type_code: t, unused: u, size: s, offset: o },
            ),
            _ => None,
        }
    }
}

/// `b[off]`; `None` if out of bounds.
pub fn read_u8(b: &[u8], off: usize) -> (r: Option<u8>)
    ensures
        r is Some <==> off < b.len(),
{
    if off < b.len() {
        Some(b[off])
    } else {
        None
    }
}

/// `covers_array`: `offset <= size && (size - offset) / elt_size >= num`.
pub fn covers_array(size: usize, offset: usize, num: usize, elt_size: usize) -> (r: bool)
    requires
        elt_size > 0,
{
    offset <= size && (size - offset) / elt_size >= num
}

} // verus!
