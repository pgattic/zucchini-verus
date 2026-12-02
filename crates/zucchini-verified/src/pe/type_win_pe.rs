//! Verified port of `type_win_pe.h` plus the header parsing of
//! `DisassemblerWin32::Parse` (up to and including the section table):
//! bounded little-endian reads at the `#pragma pack(1)` field offsets.

use vstd::prelude::*;

verus! {

pub const IMAGE_NUMBER_OF_DIRECTORY_ENTRIES: usize = 16;
pub const INDEX_OF_BASE_RELOCATION_TABLE: usize = 5;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
/// `kCodeCharacteristics`.
pub const CODE_CHARACTERISTICS: u32 = 0x6000_0000;

pub const DOS_HEADER_SIZE: usize = 0x40;
pub const E_LFANEW_OFFSET: usize = 0x3C;
pub const FILE_HEADER_SIZE: usize = 0x14;
pub const SECTION_HEADER_SIZE: usize = 0x28;
pub const IMAGE_DATA_DIRECTORY_SIZE: usize = 8;
pub const RELOC_HEADER_SIZE: usize = 8;
pub const OPTIONAL_HEADER_32_SIZE: usize = 0xE0;
pub const OPTIONAL_HEADER_64_SIZE: usize = 0xF0;
pub const DATA_DIR_BASE_32: usize = 0x60;
pub const DATA_DIR_BASE_64: usize = 0x70;
/// `RVA_BOUND` of `address_translator`.
pub const RVA_BOUND: u32 = 0x7FFF_FFFF;

/// Little-endian `u16` at `b[off..off+2]`; `None` if out of bounds.
pub fn read_u16(b: &[u8], off: usize) -> (r: Option<u16>)
    ensures
        r is Some <==> off + 2 <= b.len(),
{
    if off > b.len() || b.len() - off < 2 {
        return None;
    }
    let lo = b[off] as u16;
    let hi = b[off + 1] as u16;
    Some(lo | (hi << 8u16))
}

/// Little-endian `u32` at `b[off..off+4]`; `None` if out of bounds.
pub fn read_u32(b: &[u8], off: usize) -> (r: Option<u32>)
    ensures
        r is Some <==> off + 4 <= b.len(),
{
    if off > b.len() || b.len() - off < 4 {
        return None;
    }
    let b0 = b[off] as u32;
    let b1 = b[off + 1] as u32;
    let b2 = b[off + 2] as u32;
    let b3 = b[off + 3] as u32;
    Some(b0 | (b1 << 8u32) | (b2 << 16u32) | (b3 << 24u32))
}

/// Little-endian `u64` at `b[off..off+8]`; `None` if out of bounds.
pub fn read_u64(b: &[u8], off: usize) -> (r: Option<u64>)
    ensures
        r is Some <==> off + 8 <= b.len(),
{
    if off > b.len() || b.len() - off < 8 {
        return None;
    }
    let lo = read_u32(b, off);
    let hi = read_u32(b, off + 4);
    match (lo, hi) {
        (Some(l), Some(h)) => Some((l as u64) | ((h as u64) << 32u64)),
        _ => None,
    }
}

/// `ImageSectionHeader` (only the fields the disassembler uses).
#[derive(Clone, Copy)]
pub struct ImageSectionHeader {
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub file_offset_of_raw_data: u32,
    pub characteristics: u32,
}

impl ImageSectionHeader {
    /// Parses a 0x28-byte section header at `off`.
    pub fn parse(b: &[u8], off: usize) -> (r: Option<Self>)
        ensures
            r is Some <==> off + SECTION_HEADER_SIZE <= b.len(),
    {
        if off > b.len() || b.len() - off < SECTION_HEADER_SIZE {
            return None;
        }
        let virtual_size = read_u32(b, off + 8);
        let virtual_address = read_u32(b, off + 12);
        let size_of_raw_data = read_u32(b, off + 16);
        let file_offset_of_raw_data = read_u32(b, off + 20);
        let characteristics = read_u32(b, off + 36);
        match (virtual_size, virtual_address, size_of_raw_data, file_offset_of_raw_data, characteristics) {
            (Some(a), Some(b), Some(c), Some(d), Some(e)) => Some(
                ImageSectionHeader {
                    virtual_size: a,
                    virtual_address: b,
                    size_of_raw_data: c,
                    file_offset_of_raw_data: d,
                    characteristics: e,
                },
            ),
            _ => None,
        }
    }

    /// `IsWin32CodeSection`.
    pub fn is_code_section(&self) -> (r: bool) {
        self.characteristics & CODE_CHARACTERISTICS == CODE_CHARACTERISTICS
    }
}

/// `ReadWin32Header`: checks the DOS and PE magics; returns the offset just
/// after `PE\0\0` (always `<= image.len()` and `< 2^32 + 4`).
pub fn read_win32_header(image: &[u8]) -> (r: Option<usize>)
    ensures
        r matches Some(c) ==> c <= image.len() && c <= 0x1_0000_0004,
{
    if image.len() < 2 || image[0] != b'M' || image[1] != b'Z' {
        return None;
    }
    if image.len() < DOS_HEADER_SIZE {
        return None;
    }
    let e_lfanew = match read_u32(image, E_LFANEW_OFFSET) {
        Some(v) => v,
        None => {
            return None;
        },
    };
    // Reject on misalignment or overlap with the DOS header.
    if (e_lfanew & 7) != 0 || (e_lfanew as usize) < DOS_HEADER_SIZE {
        return None;
    }
    let pe = e_lfanew as usize;
    if pe > image.len() || image.len() - pe < 4 {
        return None;
    }
    if image[pe] != b'P' || image[pe + 1] != b'E' || image[pe + 2] != 0 || image[pe + 3] != 0 {
        return None;
    }
    Some(pe + 4)
}

/// `QuickDetect` of `DisassemblerWin32`.
pub fn quick_detect_win32(image: &[u8]) -> (r: bool) {
    read_win32_header(image).is_some()
}

/// The facts `DisassemblerWin32::Parse` extracts from the headers before
/// looking at section contents.
#[derive(Clone, Copy)]
pub struct PeHeaders {
    pub number_of_sections: usize,
    pub image_base: u64,
    /// Base relocation data directory `{virtual_address, size}`.
    pub reloc_dir_rva: u32,
    pub reloc_dir_size: u32,
    /// `size_of_image` (checked `< RVA_BOUND`).
    pub rva_bound: u32,
    /// Offset of the section table (right after the fixed optional header).
    pub sections_begin: usize,
}

/// Parses DOS/COFF/optional headers and checks that the section table fits;
/// `None` where `Parse` returns null before reading sections.
pub fn parse_pe_headers(image: &[u8], x64: bool) -> (r: Option<PeHeaders>)
    ensures
        r matches Some(h) ==> h.number_of_sections >= 1 && h.number_of_sections <= 0xFFFF
            && h.sections_begin <= image.len() && h.sections_begin <= 0x1_0000_1000
            && h.number_of_sections * 40 <= image.len() - h.sections_begin,
{
    let data_dir_base: usize = if x64 { DATA_DIR_BASE_64 } else { DATA_DIR_BASE_32 };
    let opt_size: usize = if x64 { OPTIONAL_HEADER_64_SIZE } else { OPTIONAL_HEADER_32_SIZE };
    let num_dirs_off: usize = if x64 { 0x6C } else { 0x5C };
    let image_base_off: usize = if x64 { 0x18 } else { 0x1C };
    let magic_expected: u16 = if x64 { 0x20B } else { 0x10B };

    let coff = match read_win32_header(image) {
        Some(c) => c,
        None => {
            return None;
        },
    };
    if image.len() < coff + FILE_HEADER_SIZE {
        return None;
    }
    let number_of_sections = match read_u16(image, coff + 2) {
        Some(v) => v as usize,
        None => {
            return None;
        },
    };
    let size_of_optional_header = match read_u16(image, coff + 16) {
        Some(v) => v as usize,
        None => {
            return None;
        },
    };
    if size_of_optional_header < data_dir_base {
        return None;
    }
    // The full optional header struct must be readable.
    let opt = coff + FILE_HEADER_SIZE;
    if image.len() < opt + opt_size {
        return None;
    }
    match read_u16(image, opt) {
        Some(m) => {
            if m != magic_expected {
                return None;
            }
        },
        None => {
            return None;
        },
    }
    // Check |number_of_rva_and_sizes|.
    let data_dir_size = size_of_optional_header - data_dir_base;
    let num_data_dir = data_dir_size / IMAGE_DATA_DIRECTORY_SIZE;
    let nrs = match read_u32(image, opt + num_dirs_off) {
        Some(v) => v as usize,
        None => {
            return None;
        },
    };
    if num_data_dir != nrs || num_data_dir * IMAGE_DATA_DIRECTORY_SIZE != data_dir_size
        || num_data_dir > IMAGE_NUMBER_OF_DIRECTORY_ENTRIES {
        return None;
    }
    if num_data_dir <= INDEX_OF_BASE_RELOCATION_TABLE {
        return None;
    }
    let reloc_dir = opt + data_dir_base + INDEX_OF_BASE_RELOCATION_TABLE * IMAGE_DATA_DIRECTORY_SIZE;
    let reloc_dir_rva = match read_u32(image, reloc_dir) {
        Some(v) => v,
        None => {
            return None;
        },
    };
    let reloc_dir_size = match read_u32(image, reloc_dir + 4) {
        Some(v) => v,
        None => {
            return None;
        },
    };
    let image_base: u64 = if x64 {
        match read_u64(image, opt + image_base_off) {
            Some(v) => v,
            None => {
                return None;
            },
        }
    } else {
        match read_u32(image, opt + image_base_off) {
            Some(v) => v as u64,
            None => {
                return None;
            },
        }
    };
    // |size_of_image| is the size in memory, not on disk.
    let rva_bound = match read_u32(image, opt + 0x38) {
        Some(v) => v,
        None => {
            return None;
        },
    };
    if rva_bound >= RVA_BOUND {
        return None;
    }
    let sections_begin = opt + opt_size;
    if sections_begin > image.len() || (image.len() - sections_begin) / SECTION_HEADER_SIZE
        < number_of_sections || number_of_sections == 0 {
        return None;
    }
    Some(PeHeaders {
        number_of_sections,
        image_base,
        reloc_dir_rva,
        reloc_dir_size,
        rva_bound,
        sections_begin,
    })
}

/// Reads `n` section headers starting at `sections_begin` (the caller has
/// checked, e.g. via [`parse_pe_headers`], that they fit; otherwise `None`).
pub fn read_sections(image: &[u8], sections_begin: usize, n: usize) -> (r: Option<Vec<ImageSectionHeader>>)
    requires
        n <= 0xFFFF,
        sections_begin <= 0x1_0000_1000,
    ensures
        r matches Some(v) ==> v.len() == n,
{
    let mut out: Vec<ImageSectionHeader> = Vec::with_capacity(n);
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n <= 0xFFFF,
            sections_begin <= 0x1_0000_1000,
            out.len() == i,
        decreases n - i,
    {
        match ImageSectionHeader::parse(image, sections_begin + i * SECTION_HEADER_SIZE) {
            Some(s) => out.push(s),
            None => {
                return None;
            },
        }
        i += 1;
    }
    Some(out)
}

} // verus!
