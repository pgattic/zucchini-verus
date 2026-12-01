//! Port of `type_win_pe.h`: PE structure layouts (as field offsets) and a few
//! little-endian read helpers. No `unsafe` struct casts; the fields the
//! disassembler needs are read from byte slices at their C++ `#pragma pack(1)`
//! offsets.

pub const IMAGE_NUMBER_OF_DIRECTORY_ENTRIES: usize = 16;
pub const INDEX_OF_BASE_RELOCATION_TABLE: usize = 5;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
/// `kCodeCharacteristics`.
pub const CODE_CHARACTERISTICS: u32 = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

pub const DOS_HEADER_SIZE: usize = 0x40;
pub const E_LFANEW_OFFSET: usize = 0x3C;
pub const FILE_HEADER_SIZE: usize = 0x14;
pub const SECTION_HEADER_SIZE: usize = 0x28;
pub const IMAGE_DATA_DIRECTORY_SIZE: usize = 8;
pub const RELOC_HEADER_SIZE: usize = 8;
/// `sizeof(ImageOptionalHeader)` / `sizeof(ImageOptionalHeader64)`.
pub const OPTIONAL_HEADER_32_SIZE: usize = 0xE0;
pub const OPTIONAL_HEADER_64_SIZE: usize = 0xF0;
/// `offsetof(..., data_directory)`.
pub const DATA_DIR_BASE_32: usize = 0x60;
pub const DATA_DIR_BASE_64: usize = 0x70;

pub fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

pub fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn read_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_le_bytes(a))
}

/// `ImageSectionHeader` (only the fields the disassembler uses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageSectionHeader {
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub file_offset_of_raw_data: u32,
    pub characteristics: u32,
}

impl ImageSectionHeader {
    /// Parses a 0x28-byte section header at `off`.
    pub fn parse(b: &[u8], off: usize) -> Option<Self> {
        Some(ImageSectionHeader {
            virtual_size: read_u32(b, off + 8)?,
            virtual_address: read_u32(b, off + 12)?,
            size_of_raw_data: read_u32(b, off + 16)?,
            file_offset_of_raw_data: read_u32(b, off + 20)?,
            characteristics: read_u32(b, off + 36)?,
        })
    }

    /// `IsWin32CodeSection`.
    pub fn is_code_section(&self) -> bool {
        self.characteristics & CODE_CHARACTERISTICS == CODE_CHARACTERISTICS
    }
}
