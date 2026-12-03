//! Port of `type_dex.h`: DEX data structure constants and the Dalvik
//! instruction table. Structs are packed little-endian; they are decoded
//! with explicit offsets instead of being reinterpreted.

/// `dex::FormatId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatId {
    B,
    C,
    H,
    I,
    L,
    N,
    S,
    T,
    X,
}

/// `dex::Instruction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instruction {
    /// The (first) opcode that identifies the instruction.
    pub opcode: u8,
    /// Number of u16 units for the instruction.
    pub layout: u8,
    /// Identifier that groups similar instructions.
    pub format: FormatId,
    /// Number of successive opcodes that have the same format.
    pub variant: u8,
}

const fn ins(opcode: u8, layout: u8, format: FormatId, variant: u8) -> Instruction {
    Instruction { opcode, layout, format, variant }
}

use FormatId::{B, C, H, I, L, N, S, T, X};

/// `dex::kByteCode` (commented-out "unused" rows of the C++ table are omitted).
pub const BYTE_CODE: [Instruction; 64] = [
    ins(0x00, 1, X, 1),
    ins(0x01, 1, X, 1),
    ins(0x02, 2, X, 1),
    ins(0x03, 3, X, 1),
    ins(0x04, 1, X, 1),
    ins(0x05, 2, X, 1),
    ins(0x06, 3, X, 1),
    ins(0x07, 1, X, 1),
    ins(0x08, 2, X, 1),
    ins(0x09, 3, X, 1),
    ins(0x0A, 1, X, 1),
    ins(0x0B, 1, X, 1),
    ins(0x0C, 1, X, 1),
    ins(0x0D, 1, X, 1),
    ins(0x0E, 1, X, 1),
    ins(0x0F, 1, X, 1),
    ins(0x10, 1, X, 1),
    ins(0x11, 1, X, 1),
    ins(0x12, 1, N, 1),
    ins(0x13, 2, S, 1),
    ins(0x14, 3, I, 1),
    ins(0x15, 2, H, 1),
    ins(0x16, 2, S, 1),
    ins(0x17, 3, I, 1),
    ins(0x18, 5, L, 1),
    ins(0x19, 2, H, 1),
    ins(0x1A, 2, C, 1),
    ins(0x1B, 3, C, 1),
    ins(0x1C, 2, C, 1),
    ins(0x1D, 1, X, 1),
    ins(0x1E, 1, X, 1),
    ins(0x1F, 2, C, 1),
    ins(0x20, 2, C, 1),
    ins(0x21, 1, X, 1),
    ins(0x22, 2, C, 1),
    ins(0x23, 2, C, 1),
    ins(0x24, 3, C, 1),
    ins(0x25, 3, C, 1),
    ins(0x26, 3, T, 1),
    ins(0x27, 1, X, 1),
    ins(0x28, 1, T, 1),
    ins(0x29, 2, T, 1),
    ins(0x2A, 3, T, 1),
    ins(0x2B, 3, T, 1),
    ins(0x2C, 3, T, 1),
    ins(0x2D, 2, X, 5),
    ins(0x32, 2, T, 6),
    ins(0x38, 2, T, 6),
    ins(0x44, 2, X, 14),
    ins(0x52, 2, C, 14),
    ins(0x60, 2, C, 14),
    ins(0x6E, 3, C, 5),
    ins(0x74, 3, C, 5),
    ins(0x7B, 1, X, 21),
    ins(0x90, 2, X, 32),
    ins(0xB0, 1, X, 32),
    ins(0xD0, 2, S, 8),
    ins(0xD8, 2, B, 11),
    ins(0xFA, 4, C, 1),
    ins(0xFB, 4, C, 1),
    ins(0xFC, 3, C, 1),
    ins(0xFD, 3, C, 1),
    ins(0xFE, 2, C, 1),
    ins(0xFF, 2, C, 1),
];

/// Opcode -> `BYTE_CODE` index + 1 (0 = unknown opcode); the C++
/// initialize-on-first-use `instruction_table`.
pub const OPCODE_TABLE: [u8; 256] = build_opcode_table();

const fn build_opcode_table() -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < BYTE_CODE.len() {
        let ins = BYTE_CODE[i];
        let mut j = 0usize;
        while j < ins.variant as usize {
            t[ins.opcode as usize + j] = (i + 1) as u8;
            j += 1;
        }
        i += 1;
    }
    t
}

/// `FindDalvikInstruction`.
pub fn find_dalvik_instruction(opcode: u8) -> Option<&'static Instruction> {
    match OPCODE_TABLE[opcode as usize] {
        0 => None,
        k => Some(&BYTE_CODE[k as usize - 1]),
    }
}

// Sizes (`sizeof`) of the packed structs.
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

/// `MethodHandleType`: `kStaticPut` .. `kInvokeInterface`, `kMaxMethodHandleType`.
pub const METHOD_HANDLE_STATIC_PUT: u16 = 0x00;
pub const METHOD_HANDLE_INSTANCE_GET: u16 = 0x03;
pub const METHOD_HANDLE_INVOKE_STATIC: u16 = 0x04;
pub const METHOD_HANDLE_INVOKE_INTERFACE: u16 = 0x08;
pub const METHOD_HANDLE_MAX: u16 = 0x09;

/// Number of valid type codes for `map_item` elements in `map_list`.
pub const MAX_ITEM_LIST_SIZE: u32 = 21;

pub const TYPE_HEADER_ITEM: u16 = 0x0000;
pub const TYPE_STRING_ID_ITEM: u16 = 0x0001;
pub const TYPE_TYPE_ID_ITEM: u16 = 0x0002;
pub const TYPE_PROTO_ID_ITEM: u16 = 0x0003;
pub const TYPE_FIELD_ID_ITEM: u16 = 0x0004;
pub const TYPE_METHOD_ID_ITEM: u16 = 0x0005;
pub const TYPE_CLASS_DEF_ITEM: u16 = 0x0006;
pub const TYPE_CALL_SITE_ID_ITEM: u16 = 0x0007;
pub const TYPE_METHOD_HANDLE_ITEM: u16 = 0x0008;
pub const TYPE_MAP_LIST: u16 = 0x1000;
pub const TYPE_TYPE_LIST: u16 = 0x1001;
pub const TYPE_ANNOTATION_SET_REF_LIST: u16 = 0x1002;
pub const TYPE_ANNOTATION_SET_ITEM: u16 = 0x1003;
pub const TYPE_CLASS_DATA_ITEM: u16 = 0x2000;
pub const TYPE_CODE_ITEM: u16 = 0x2001;
pub const TYPE_STRING_DATA_ITEM: u16 = 0x2002;
pub const TYPE_DEBUG_INFO_ITEM: u16 = 0x2003;
pub const TYPE_ANNOTATION_ITEM: u16 = 0x2004;
pub const TYPE_ENCODED_ARRAY_ITEM: u16 = 0x2005;
pub const TYPE_ANNOTATIONS_DIRECTORY_ITEM: u16 = 0x2006;
pub const TYPE_HIDDEN_API_CLASS_DATA_ITEM: u16 = 0xF000;

/// `dex::MapItem` (`size` is the number of items, `offset` their start).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MapItem {
    pub type_code: u16,
    pub unused: u16,
    pub size: u32,
    pub offset: u32,
}

impl MapItem {
    /// Decodes a 12-byte map item.
    pub fn read(b: &[u8]) -> Option<MapItem> {
        let s = b.get(..MAP_ITEM_SIZE)?;
        Some(MapItem {
            type_code: u16::from_le_bytes([s[0], s[1]]),
            unused: u16::from_le_bytes([s[2], s[3]]),
            size: u32::from_le_bytes([s[4], s[5], s[6], s[7]]),
            offset: u32::from_le_bytes([s[8], s[9], s[10], s[11]]),
        })
    }
}
