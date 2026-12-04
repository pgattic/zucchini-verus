//! `DisassemblerDex`: `Parse`, the 42 reference groups, readers and writers.

use vstd::slice::{slice_subrange, slice_to_vec};

use super::parse::{
    parse_annotations_directory_items, parse_code_items, parse_item_offsets, read_dex_header,
};
use super::readers::{read_cached_refs, read_instruction_refs, read_item_refs, Mapper};
use super::writer::{DexWriter, WriterKind};
use super::*;
use crate::disasm_model::Reference;
use crate::pe::Fatal;

verus! {

/// `ReferenceTypeTraits` (width and the two tags).
#[derive(Clone, Copy)]
pub struct RefGroup {
    pub width: u32,
    pub type_tag: u8,
    pub pool_tag: u8,
}

/// Number of reference types (`DisassemblerDex::kNumTypes`).
pub const NUM_TYPES: u8 = 42;

/// Reference width of type `tag` (`MakeReferenceGroups`).
pub fn width_of(tag: u8) -> (r: u32) {
    match tag {
        5 | 8 | 9 | 10 | 13 | 14 | 15 | 16 | 17 | 18 | 20 | 21 | 24 | 25 | 35 => 2,
        34 => 1,
        _ => 4,
    }
}

/// Pool of type `tag`.
pub fn pool_of(tag: u8) -> (r: u8) {
    match tag {
        0..=6 => 0,
        7..=14 => 1,
        15 | 16 => 2,
        17..=19 => 3,
        20..=23 => 4,
        24 => 5,
        25 => 6,
        26 | 27 => 7,
        28 => 8,
        29..=32 => 9,
        33 => 10,
        34..=36 => 11,
        37 => 12,
        38 => 13,
        39 => 14,
        40 => 15,
        _ => 16,
    }
}

fn idx(map: &MapItem, size: usize, width: u8) -> (r: Mapper)
    requires
        size <= 12,
{
    Mapper::Idx { map: *map, target_size: size as u32, width }
}

/// The DEX disassembler.
pub struct DisassemblerDex {
    /// The image shrunk to the header's `file_size`.
    pub image: Vec<u8>,
    pub dex_version: u32,
    pub string_map_item: MapItem,
    pub type_map_item: MapItem,
    pub proto_map_item: MapItem,
    pub field_map_item: MapItem,
    pub method_map_item: MapItem,
    pub class_def_map_item: MapItem,
    pub call_site_map_item: MapItem,
    pub method_handle_map_item: MapItem,
    pub type_list_map_item: MapItem,
    pub annotation_set_ref_list_map_item: MapItem,
    pub annotation_set_map_item: MapItem,
    pub code_map_item: MapItem,
    pub annotations_directory_map_item: MapItem,
    pub code_item_offsets: Vec<u32>,
    pub type_list_offsets: Vec<u32>,
    pub annotation_set_ref_list_offsets: Vec<u32>,
    pub annotation_set_offsets: Vec<u32>,
    pub annotations_directory_item_offsets: Vec<u32>,
    pub annotations_directory_item_field_annotation_offsets: Vec<u32>,
    pub annotations_directory_item_method_annotation_offsets: Vec<u32>,
    pub annotations_directory_item_parameter_annotation_offsets: Vec<u32>,
}

/// The map item of type `t` among `items`, or the all-zero item.
fn find_map_item(items: &Vec<MapItem>, t: u16) -> (r: MapItem) {
    let mut i: usize = 0;
    while i < items.len()
        invariant
            i <= items.len(),
        decreases items.len() - i,
    {
        if items[i].type_code == t {
            return items[i];
        }
        i += 1;
    }
    MapItem::zero()
}

/// `GetItemBaseSize` (at least 1).
fn get_item_base_size(t: u16) -> (r: usize)
    ensures
        r > 0,
{
    if t == TYPE_STRING_ID_ITEM {
        STRING_ID_ITEM_SIZE
    } else if t == TYPE_TYPE_ID_ITEM {
        TYPE_ID_ITEM_SIZE
    } else if t == TYPE_PROTO_ID_ITEM {
        PROTO_ID_ITEM_SIZE
    } else if t == TYPE_FIELD_ID_ITEM {
        FIELD_ID_ITEM_SIZE
    } else if t == TYPE_METHOD_ID_ITEM {
        METHOD_ID_ITEM_SIZE
    } else if t == TYPE_CLASS_DEF_ITEM {
        CLASS_DEF_ITEM_SIZE
    } else if t == TYPE_CALL_SITE_ID_ITEM {
        CALL_SITE_ID_ITEM_SIZE
    } else if t == TYPE_METHOD_HANDLE_ITEM {
        METHOD_HANDLE_ITEM_SIZE
    } else if t == TYPE_TYPE_LIST || t == TYPE_ANNOTATION_SET_REF_LIST || t
        == TYPE_ANNOTATION_SET_ITEM {
        4
    } else if t == TYPE_CODE_ITEM {
        CODE_ITEM_SIZE
    } else if t == TYPE_ANNOTATIONS_DIRECTORY_ITEM {
        ANNOTATIONS_DIRECTORY_ITEM_SIZE
    } else {
        1
    }
}

/// `DisassemblerDex::QuickDetect`.
pub fn quick_detect_dex(image: &[u8]) -> (r: bool) {
    read_dex_header(image).is_some()
}

impl DisassemblerDex {
    /// `DisassemblerDex::Parse` (via `MakeDisassemblerOfType`). `None` on any
    /// failure.
    pub fn parse(image: &[u8]) -> (r: Option<Self>) {
        let dex_version = match read_dex_header(image) {
            Some(v) => v,
            None => {
                return None;
            },
        };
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
        if file_size > image.len() {
            return None;
        }
        let kept: Vec<u8> = slice_to_vec(slice_subrange(image, 0, file_size));
        let img: &[u8] = kept.as_slice();
        let len = img.len();
        assert(len <= 0xFFFF_FFFF);

        // Map list: `size` followed by `size` map items (at most 21).
        let pos: usize = if map_off < len {
            map_off
        } else {
            len
        };
        let (list_size, pos) = match get_u32_(img, pos) {
            Some(x) => x,
            None => {
                return None;
            },
        };
        if list_size > MAX_ITEM_LIST_SIZE {
            return None;
        }
        // GetArray: empty (failure) if insufficient data; `list_size == 0` is
        // empty too.
        if (len - pos) / MAP_ITEM_SIZE < list_size as usize || list_size == 0 {
            return None;
        }
        let mut items: Vec<MapItem> = Vec::new();
        let mut i: u32 = 0;
        while i < list_size
            invariant
                i <= list_size,
                list_size <= 21,
                pos <= len,
                len == img.len(),
                len <= 0xFFFF_FFFF,
                items.len() == i,
            decreases list_size - i,
        {
            let item = match MapItem::read(img, pos + (i as usize) * MAP_ITEM_SIZE) {
                Some(it) => it,
                None => {
                    return None;
                },
            };
            let item_size = get_item_base_size(item.type_code);
            // `item.size` is the number of items.
            if !covers_array(len, item.offset as usize, item.size as usize, item_size) {
                return None;
            }
            // A type must appear at most once.
            let mut k: usize = 0;
            while k < items.len()
                invariant
                    k <= items.len(),
                decreases items.len() - k,
            {
                if items[k].type_code == item.type_code {
                    return None;
                }
                k += 1;
            }
            items.push(item);
            i += 1;
        }

        let type_list_map_item = find_map_item(&items, TYPE_TYPE_LIST);
        let annotation_set_ref_list_map_item = find_map_item(&items, TYPE_ANNOTATION_SET_REF_LIST);
        let annotation_set_map_item = find_map_item(&items, TYPE_ANNOTATION_SET_ITEM);
        let code_map_item = find_map_item(&items, TYPE_CODE_ITEM);
        let annotations_directory_map_item = find_map_item(&items, TYPE_ANNOTATIONS_DIRECTORY_ITEM);

        // Structural parse of variable-length lists, directories and code items.
        let type_list_offsets = match parse_item_offsets(img, &type_list_map_item, TYPE_ITEM_SIZE) {
            Some(v) => v,
            None => {
                return None;
            },
        };
        let annotation_set_ref_list_offsets = match parse_item_offsets(
            img,
            &annotation_set_ref_list_map_item,
            ANNOTATION_SET_REF_ITEM_SIZE,
        ) {
            Some(v) => v,
            None => {
                return None;
            },
        };
        let annotation_set_offsets = match parse_item_offsets(
            img,
            &annotation_set_map_item,
            ANNOTATION_OFF_ITEM_SIZE,
        ) {
            Some(v) => v,
            None => {
                return None;
            },
        };
        let ad = match parse_annotations_directory_items(img, &annotations_directory_map_item) {
            Some(v) => v,
            None => {
                return None;
            },
        };
        let code_item_offsets = match parse_code_items(img, &code_map_item) {
            Some(v) => v,
            None => {
                return None;
            },
        };
        let d = DisassemblerDex {
            dex_version,
            string_map_item: find_map_item(&items, TYPE_STRING_ID_ITEM),
            type_map_item: find_map_item(&items, TYPE_TYPE_ID_ITEM),
            proto_map_item: find_map_item(&items, TYPE_PROTO_ID_ITEM),
            field_map_item: find_map_item(&items, TYPE_FIELD_ID_ITEM),
            method_map_item: find_map_item(&items, TYPE_METHOD_ID_ITEM),
            class_def_map_item: find_map_item(&items, TYPE_CLASS_DEF_ITEM),
            call_site_map_item: find_map_item(&items, TYPE_CALL_SITE_ID_ITEM),
            method_handle_map_item: find_map_item(&items, TYPE_METHOD_HANDLE_ITEM),
            type_list_map_item,
            annotation_set_ref_list_map_item,
            annotation_set_map_item,
            code_map_item,
            annotations_directory_map_item,
            code_item_offsets,
            type_list_offsets,
            annotation_set_ref_list_offsets,
            annotation_set_offsets,
            annotations_directory_item_offsets: ad.items,
            annotations_directory_item_field_annotation_offsets: ad.fields,
            annotations_directory_item_method_annotation_offsets: ad.methods,
            annotations_directory_item_parameter_annotation_offsets: ad.parameters,
            image: kept,
        };
        Some(d)
    }

    /// `size()`: the header's `file_size`.
    pub fn size(&self) -> (r: usize) {
        self.image.len()
    }

    /// `Disassembler(4)`.
    pub fn num_equivalence_iterations(&self) -> (r: u32) {
        4
    }

    /// `MakeReferenceGroups`: element `i` has `type_tag == i`.
    pub fn reference_groups(&self) -> (r: Vec<RefGroup>) {
        let mut out: Vec<RefGroup> = Vec::new();
        let mut t: u8 = 0;
        while t < NUM_TYPES
            invariant
                t <= NUM_TYPES,
            decreases NUM_TYPES - t,
        {
            out.push(RefGroup { width: width_of(t), type_tag: t, pool_tag: pool_of(t) });
            t += 1;
        }
        out
    }

    fn item(
        &self,
        lo: u32,
        hi: u32,
        map: &MapItem,
        item_size: usize,
        rel: usize,
        mapper: Mapper,
    ) -> (r: Vec<Reference>)
        requires
            2 <= item_size <= 32,
            rel <= 32,
    {
        read_item_refs(lo, hi, map, item_size as u32, rel as u32, self.image.as_slice(), &mapper, false)
    }

    fn cached(&self, lo: u32, hi: u32, rel: u32, offs: &Vec<u32>, mapper: Mapper) -> (r: Vec<
        Reference,
    >) {
        read_cached_refs(lo, hi, rel, offs.as_slice(), self.image.as_slice(), &mapper)
    }

    fn code(&self, lo: u32, hi: u32, tag: u8, mapper: Mapper) -> (r: Vec<Reference>) {
        read_instruction_refs(
            self.image.as_slice(),
            lo,
            hi,
            self.code_item_offsets.as_slice(),
            tag,
            &mapper,
        )
    }

    fn mh(&self, lo: u32, hi: u32, map: &MapItem, size: usize, min: u16, max: u16) -> (r: Vec<
        Reference,
    >)
        requires
            size <= 12,
    {
        let m = Mapper::MhIdx { map: *map, target_size: size as u32, min_type: min, max_type: max };
        read_item_refs(
            lo,
            hi,
            &self.method_handle_map_item,
            METHOD_HANDLE_ITEM_SIZE as u32,
            4,
            self.image.as_slice(),
            &m,
            true,
        )
    }

    /// References of `type_tag` in `[lo, hi)`. `Err` for an unknown tag (C++
    /// indexes out of range).
    pub fn try_read_references(&mut self, type_tag: u8, lo: u32, hi: u32) -> (r: Result<
        Vec<Reference>,
        Fatal,
    >) {
        let sm = &self.string_map_item;
        let tm = &self.type_map_item;
        let pm = &self.proto_map_item;
        let fm = &self.field_map_item;
        let mm = &self.method_map_item;
        let cm = &self.class_def_map_item;
        let out = match type_tag {
            0 => self.item(lo, hi, tm, TYPE_ID_ITEM_SIZE, 0, idx(sm, STRING_ID_ITEM_SIZE, 4)),
            1 => self.item(lo, hi, pm, PROTO_ID_ITEM_SIZE, 0, idx(sm, STRING_ID_ITEM_SIZE, 4)),
            2 => self.item(lo, hi, fm, FIELD_ID_ITEM_SIZE, 4, idx(sm, STRING_ID_ITEM_SIZE, 4)),
            3 => self.item(lo, hi, mm, METHOD_ID_ITEM_SIZE, 4, idx(sm, STRING_ID_ITEM_SIZE, 4)),
            4 => self.item(lo, hi, cm, CLASS_DEF_ITEM_SIZE, 16, idx(sm, STRING_ID_ITEM_SIZE, 4)),
            5 => self.code(lo, hi, 5, idx(sm, STRING_ID_ITEM_SIZE, 2)),
            6 => self.code(lo, hi, 6, idx(sm, STRING_ID_ITEM_SIZE, 4)),
            7 => self.item(lo, hi, pm, PROTO_ID_ITEM_SIZE, 4, idx(tm, TYPE_ID_ITEM_SIZE, 4)),
            8 => self.item(lo, hi, fm, FIELD_ID_ITEM_SIZE, 0, idx(tm, TYPE_ID_ITEM_SIZE, 2)),
            9 => self.item(lo, hi, fm, FIELD_ID_ITEM_SIZE, 2, idx(tm, TYPE_ID_ITEM_SIZE, 2)),
            10 => self.item(lo, hi, mm, METHOD_ID_ITEM_SIZE, 0, idx(tm, TYPE_ID_ITEM_SIZE, 2)),
            11 => self.item(lo, hi, cm, CLASS_DEF_ITEM_SIZE, 0, idx(tm, TYPE_ID_ITEM_SIZE, 4)),
            12 => self.item(lo, hi, cm, CLASS_DEF_ITEM_SIZE, 8, idx(tm, TYPE_ID_ITEM_SIZE, 4)),
            13 => self.cached(lo, hi, 0, &self.type_list_offsets, idx(tm, TYPE_ID_ITEM_SIZE, 2)),
            14 => self.code(lo, hi, 14, idx(tm, TYPE_ID_ITEM_SIZE, 2)),
            15 => self.code(lo, hi, 15, idx(pm, PROTO_ID_ITEM_SIZE, 2)),
            16 => self.item(lo, hi, mm, METHOD_ID_ITEM_SIZE, 2, idx(pm, PROTO_ID_ITEM_SIZE, 2)),
            17 => self.code(lo, hi, 17, idx(fm, FIELD_ID_ITEM_SIZE, 2)),
            18 => self.mh(lo, hi, fm, FIELD_ID_ITEM_SIZE, METHOD_HANDLE_STATIC_PUT, METHOD_HANDLE_INSTANCE_GET),
            19 => self.cached(
                lo,
                hi,
                0,
                &self.annotations_directory_item_field_annotation_offsets,
                idx(fm, FIELD_ID_ITEM_SIZE, 4),
            ),
            20 => self.code(lo, hi, 20, idx(mm, METHOD_ID_ITEM_SIZE, 2)),
            21 => self.mh(lo, hi, mm, METHOD_ID_ITEM_SIZE, METHOD_HANDLE_INVOKE_STATIC, METHOD_HANDLE_INVOKE_INTERFACE),
            22 => self.cached(
                lo,
                hi,
                0,
                &self.annotations_directory_item_method_annotation_offsets,
                idx(mm, METHOD_ID_ITEM_SIZE, 4),
            ),
            23 => self.cached(
                lo,
                hi,
                0,
                &self.annotations_directory_item_parameter_annotation_offsets,
                idx(mm, METHOD_ID_ITEM_SIZE, 4),
            ),
            24 => self.code(lo, hi, 24, idx(&self.call_site_map_item, CALL_SITE_ID_ITEM_SIZE, 2)),
            25 => self.code(lo, hi, 25, idx(&self.method_handle_map_item, METHOD_HANDLE_ITEM_SIZE, 2)),
            26 => self.item(lo, hi, pm, PROTO_ID_ITEM_SIZE, 8, Mapper::Off32),
            27 => self.item(lo, hi, cm, CLASS_DEF_ITEM_SIZE, 12, Mapper::Off32),
            28 => self.cached(
                lo,
                hi,
                4,
                &self.annotations_directory_item_parameter_annotation_offsets,
                Mapper::Off32,
            ),
            29 => self.cached(lo, hi, 0, &self.annotation_set_ref_list_offsets, Mapper::Off32),
            30 => self.cached(lo, hi, 0, &self.annotations_directory_item_offsets, Mapper::Off32),
            31 => self.cached(
                lo,
                hi,
                4,
                &self.annotations_directory_item_field_annotation_offsets,
                Mapper::Off32,
            ),
            32 => self.cached(
                lo,
                hi,
                4,
                &self.annotations_directory_item_method_annotation_offsets,
                Mapper::Off32,
            ),
            33 => self.item(lo, hi, cm, CLASS_DEF_ITEM_SIZE, 24, Mapper::Off32),
            34 => self.code(lo, hi, 34, Mapper::Rel8),
            35 => self.code(lo, hi, 35, Mapper::Rel16),
            36 => self.code(lo, hi, 36, Mapper::Rel32),
            37 => self.item(lo, hi, sm, STRING_ID_ITEM_SIZE, 0, Mapper::Off32),
            38 => self.cached(lo, hi, 0, &self.annotation_set_offsets, Mapper::Off32),
            39 => self.item(lo, hi, cm, CLASS_DEF_ITEM_SIZE, 28, Mapper::Off32),
            40 => self.item(lo, hi, cm, CLASS_DEF_ITEM_SIZE, 20, Mapper::Off32),
            41 => self.item(lo, hi, &self.call_site_map_item, CALL_SITE_ID_ITEM_SIZE, 0, Mapper::Off32),
            _ => {
                return Err(Fatal {});
            },
        };
        Ok(out)
    }

    /// `ReferenceGroup::GetWriter` (`MakeWrite*`).
    pub fn make_writer(&self, type_tag: u8) -> (r: DexWriter) {
        let none = MapItem::zero();
        let s = self.string_map_item;
        let t = self.type_map_item;
        let p = self.proto_map_item;
        let f = self.field_map_item;
        let m = self.method_map_item;
        if type_tag <= 4 || type_tag == 6 {
            DexWriter { kind: WriterKind::Index32, map_item: s, item_size: STRING_ID_ITEM_SIZE }
        } else if type_tag == 5 {
            DexWriter { kind: WriterKind::Index16, map_item: s, item_size: STRING_ID_ITEM_SIZE }
        } else if type_tag == 7 || type_tag == 11 || type_tag == 12 {
            DexWriter { kind: WriterKind::Index32, map_item: t, item_size: TYPE_ID_ITEM_SIZE }
        } else if type_tag == 8 || type_tag == 9 || type_tag == 10 || type_tag == 13 || type_tag
            == 14 {
            DexWriter { kind: WriterKind::Index16, map_item: t, item_size: TYPE_ID_ITEM_SIZE }
        } else if type_tag == 15 || type_tag == 16 {
            DexWriter { kind: WriterKind::Index16, map_item: p, item_size: PROTO_ID_ITEM_SIZE }
        } else if type_tag == 17 || type_tag == 18 {
            DexWriter { kind: WriterKind::Index16, map_item: f, item_size: FIELD_ID_ITEM_SIZE }
        } else if type_tag == 19 {
            DexWriter { kind: WriterKind::Index32, map_item: f, item_size: FIELD_ID_ITEM_SIZE }
        } else if type_tag == 20 || type_tag == 21 {
            DexWriter { kind: WriterKind::Index16, map_item: m, item_size: METHOD_ID_ITEM_SIZE }
        } else if type_tag == 22 || type_tag == 23 {
            DexWriter { kind: WriterKind::Index32, map_item: m, item_size: METHOD_ID_ITEM_SIZE }
        } else if type_tag == 24 {
            DexWriter {
                kind: WriterKind::Index16,
                map_item: self.call_site_map_item,
                item_size: CALL_SITE_ID_ITEM_SIZE,
            }
        } else if type_tag == 25 {
            DexWriter {
                kind: WriterKind::Index16,
                map_item: self.method_handle_map_item,
                item_size: METHOD_HANDLE_ITEM_SIZE,
            }
        } else if 26 <= type_tag && type_tag <= 33 {
            DexWriter { kind: WriterKind::Abs32, map_item: none, item_size: 1 }
        } else if type_tag == 34 {
            DexWriter { kind: WriterKind::Rel8, map_item: none, item_size: 1 }
        } else if type_tag == 35 {
            DexWriter { kind: WriterKind::Rel16, map_item: none, item_size: 1 }
        } else if type_tag == 36 {
            DexWriter { kind: WriterKind::Rel32, map_item: none, item_size: 1 }
        } else if 37 <= type_tag && type_tag <= 41 {
            DexWriter { kind: WriterKind::Abs32, map_item: none, item_size: 1 }
        } else {
            DexWriter { kind: WriterKind::Invalid, map_item: none, item_size: 1 }
        }
    }
}

/// `DisassemblerDex` as detected by `MakeDisassemblerWithoutFallback`: its
/// `size()` if it parses and is at least `min_program_size`.
pub fn detect_dex(image: &[u8], min_program_size: usize) -> (r: Option<usize>) {
    if quick_detect_dex(image) {
        if let Some(d) = DisassemblerDex::parse(image) {
            if d.size() >= min_program_size {
                return Some(d.size());
            }
        }
    }
    None
}

use super::cursor::get_u32 as get_u32_;

} // verus!
