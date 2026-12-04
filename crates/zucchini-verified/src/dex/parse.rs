//! `ReadDexHeader`, `ParseItemOffsets`, `ParseAnnotationsDirectoryItems` and
//! the code item loop: structural validation of the variable-length parts of
//! a DEX image. All functions work on the image already shrunk to the
//! header's `file_size`, so `image.len() <= u32::MAX`.

use vstd::prelude::*;

use super::cursor::{align_on4, get_u32, skip};
use super::instr::parse_code_item;
use super::{
    covers_array, read_u32, MapItem, ANNOTATIONS_DIRECTORY_ITEM_SIZE, CODE_ITEM_SIZE,
    FIELD_ANNOTATION_SIZE, HEADER_FILE_SIZE, HEADER_ITEM_SIZE, HEADER_MAP_OFF,
    METHOD_ANNOTATION_SIZE, PARAMETER_ANNOTATION_SIZE,
};

verus! {

/// `ReadDexHeader`: the DEX version (35, 37, 38 or 39) of a plausible header.
pub fn read_dex_header(image: &[u8]) -> (r: Option<u32>) {
    if image.len() < HEADER_ITEM_SIZE {
        return None;
    }
    // "dex\n", three ASCII digits, NUL.
    if image[0] != 0x64 || image[1] != 0x65 || image[2] != 0x78 || image[3] != 0x0A || image[7] != 0 {
        return None;
    }
    let c0 = image[4];
    let c1 = image[5];
    let c2 = image[6];
    if c0 < 0x30 || c0 > 0x39 || c1 < 0x30 || c1 > 0x39 || c2 < 0x30 || c2 > 0x39 {
        return None;
    }
    let version = ((c0 - 0x30) as u32) * 100 + ((c1 - 0x30) as u32) * 10 + ((c2 - 0x30) as u32);
    if !(version == 35 || version == 37 || version == 38 || version == 39) {
        return None;
    }
    let file_size = match read_u32(image, HEADER_FILE_SIZE) {
        Some(v) => v as usize,
        None => {
            return None;
        },
    };
    let map_off = match read_u32(image, HEADER_MAP_OFF) {
        Some(v) => v as usize,
        None => {
            return None;
        },
    };
    if file_size > image.len() || file_size < HEADER_ITEM_SIZE || map_off < HEADER_ITEM_SIZE {
        return None;
    }
    Some(version)
}

/// `ParseItemOffsets`: a flattened jagged list `NTTT|NTT|...` (`N` is a u32
/// count, `T` an item of `item_width` bytes); the offsets of all items.
pub fn parse_item_offsets(image: &[u8], map_item: &MapItem, item_width: usize) -> (r: Option<
    Vec<u32>,
>)
    requires
        item_width > 0,
{
    let len = image.len();
    if !covers_array(len, map_item.offset as usize, map_item.size as usize, 4) {
        return None;
    }
    let mut pos: usize = if (map_item.offset as usize) < len {
        map_item.offset as usize
    } else {
        len
    };
    let mut offsets: Vec<u32> = Vec::new();
    let mut i: u32 = 0;
    while i < map_item.size
        invariant
            pos <= len,
            len == image.len(),
            i <= map_item.size,
            item_width > 0,
        decreases map_item.size - i,
    {
        pos = match align_on4(len, pos) {
            Some(p) => p,
            None => {
                return None;
            },
        };
        let (unsafe_size, p) = match get_u32(image, pos) {
            Some(x) => x,
            None => {
                return None;
            },
        };
        pos = p;
        if !covers_array(len - pos, 0, unsafe_size as usize, item_width) {
            return None;
        }
        let mut k: u32 = 0;
        while k < unsafe_size
            invariant
                pos <= len,
                len == image.len(),
                item_width > 0,
                k <= unsafe_size,
            decreases unsafe_size - k,
        {
            offsets.push(pos as u32);
            pos = match skip(len, pos, item_width) {
                Some(p) => p,
                None => {
                    return None;
                },
            };
            k += 1;
        }
        i += 1;
    }
    Some(offsets)
}

/// Offsets from `ParseAnnotationsDirectoryItems`.
pub struct AnnotationsDirectoryOffsets {
    pub items: Vec<u32>,
    pub fields: Vec<u32>,
    pub methods: Vec<u32>,
    pub parameters: Vec<u32>,
}

/// One `fields / methods / parameters` sub-list: `unsafe_size` items of
/// `item_width` bytes at `pos`; the new cursor.
fn parse_list(image: &[u8], pos: usize, unsafe_size: u32, item_width: usize, offsets: &mut Vec<u32>) -> (r: Option<
    usize,
>)
    requires
        pos <= image.len(),
        item_width > 0,
    ensures
        r matches Some(p) ==> p <= image.len(),
{
    let len = image.len();
    if !covers_array(len - pos, 0, unsafe_size as usize, item_width) {
        return None;
    }
    let mut pos = pos;
    let mut k: u32 = 0;
    while k < unsafe_size
        invariant
            pos <= len,
            len == image.len(),
            item_width > 0,
            k <= unsafe_size,
        decreases unsafe_size - k,
    {
        offsets.push(pos as u32);
        pos = match skip(len, pos, item_width) {
            Some(p) => p,
            None => {
                return None;
            },
        };
        k += 1;
    }
    Some(pos)
}

pub fn parse_annotations_directory_items(image: &[u8], map_item: &MapItem) -> (r: Option<
    AnnotationsDirectoryOffsets,
>) {
    let len = image.len();
    if !covers_array(
        len,
        map_item.offset as usize,
        map_item.size as usize,
        ANNOTATIONS_DIRECTORY_ITEM_SIZE,
    ) {
        return None;
    }
    let mut pos: usize = if (map_item.offset as usize) < len {
        map_item.offset as usize
    } else {
        len
    };
    let mut items: Vec<u32> = Vec::new();
    let mut fields: Vec<u32> = Vec::new();
    let mut methods: Vec<u32> = Vec::new();
    let mut parameters: Vec<u32> = Vec::new();
    let mut i: u32 = 0;
    while i < map_item.size
        invariant
            pos <= len,
            len == image.len(),
            i <= map_item.size,
        decreases map_item.size - i,
    {
        pos = match align_on4(len, pos) {
            Some(p) => p,
            None => {
                return None;
            },
        };
        items.push(pos as u32);
        // class_annotations_off, fields_size, annotated_methods_size,
        // annotated_parameters_size.
        let (_class_annotations_off, p) = match get_u32(image, pos) {
            Some(x) => x,
            None => {
                return None;
            },
        };
        let (fields_size, p) = match get_u32(image, p) {
            Some(x) => x,
            None => {
                return None;
            },
        };
        let (methods_size, p) = match get_u32(image, p) {
            Some(x) => x,
            None => {
                return None;
            },
        };
        let (parameters_size, p) = match get_u32(image, p) {
            Some(x) => x,
            None => {
                return None;
            },
        };
        pos = match parse_list(image, p, fields_size, FIELD_ANNOTATION_SIZE, &mut fields) {
            Some(q) => q,
            None => {
                return None;
            },
        };
        pos = match parse_list(image, pos, methods_size, METHOD_ANNOTATION_SIZE, &mut methods) {
            Some(q) => q,
            None => {
                return None;
            },
        };
        pos = match parse_list(
            image,
            pos,
            parameters_size,
            PARAMETER_ANNOTATION_SIZE,
            &mut parameters,
        ) {
            Some(q) => q,
            None => {
                return None;
            },
        };
        i += 1;
    }
    Some(AnnotationsDirectoryOffsets { items, fields, methods, parameters })
}

/// The code item loop of `Parse`: offsets of all `code_map_item.size` code
/// items; `None` if any fails to parse or there are none.
pub fn parse_code_items(image: &[u8], code_map_item: &MapItem) -> (r: Option<Vec<u32>>) {
    let len = image.len();
    if !covers_array(len, code_map_item.offset as usize, code_map_item.size as usize, CODE_ITEM_SIZE) {
        return None;
    }
    let mut pos: usize = if (code_map_item.offset as usize) < len {
        code_map_item.offset as usize
    } else {
        len
    };
    let mut offsets: Vec<u32> = Vec::new();
    let mut i: u32 = 0;
    while i < code_map_item.size
        invariant
            pos <= len,
            len == image.len(),
            i <= code_map_item.size,
        decreases code_map_item.size - i,
    {
        match parse_code_item(image, pos) {
            Some((off, p)) => {
                offsets.push(off);
                pos = p;
            },
            None => {
                return None;
            },
        }
        i += 1;
    }
    // DEX files are required to have parsable code items.
    if offsets.len() == 0 {
        return None;
    }
    Some(offsets)
}

} // verus!
