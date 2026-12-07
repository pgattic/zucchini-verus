//! Port of `disassembler_dex_unittest.cc` plus synthetic-DEX tests, retargeted
//! at the verified DEX disassembler (`zucchini::disasm::dex_verified`).

use zucchini::disasm::dex_verified::DisassemblerDex;
use zucchini::types::{ExecutableType, Reference, TypeTag};
use zucchini_verified::dex::cursor::{get_sleb128, get_uleb128, skip_leb128};
use zucchini_verified::dex::instr::find_instruction;
use zucchini_verified::dex::{
    HEADER_FILE_SIZE, HEADER_MAP_OFF, TYPE_ANNOTATION_SET_ITEM, TYPE_ANNOTATIONS_DIRECTORY_ITEM,
    TYPE_CLASS_DEF_ITEM, TYPE_CODE_ITEM, TYPE_FIELD_ID_ITEM, TYPE_METHOD_HANDLE_ITEM,
    TYPE_METHOD_ID_ITEM, TYPE_PROTO_ID_ITEM, TYPE_STRING_ID_ITEM, TYPE_TYPE_ID_ITEM, TYPE_TYPE_LIST,
};

const TYPE_HEADER_ITEM: u16 = 0x0000;
const TYPE_MAP_LIST: u16 = 0x1000;
const TYPE_STRING_DATA_ITEM: u16 = 0x2002;
const NUM_POOLS: u8 = 17;

fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

#[allow(dead_code)]
mod ref_type {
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
use ref_type as R;

/// `DisassemblerDexTest.ReferenceGroups`.
#[test]
fn reference_groups() {
    let built = build_dex();
    let dis = DisassemblerDex::parse(&built.image).expect("parses");
    let groups = dis.reference_groups();
    let pool_list: Vec<u32> = groups.iter().map(|g| g.pool_tag.0 as u32).collect();
    let type_list: Vec<u32> = groups.iter().map(|g| g.type_tag.0 as u32).collect();

    // ReferenceType coverage: each element once, in order.
    assert_eq!(R::NUM_TYPES as usize, type_list.len());
    let mut distinct = type_list.clone();
    distinct.dedup();
    assert_eq!(R::NUM_TYPES as usize, distinct.len());
    assert!(type_list.windows(2).all(|w| w[0] <= w[1]));
    assert_eq!(type_list, (0..R::NUM_TYPES as u32).collect::<Vec<_>>());
    // Grouped by pool, in increasing order (repeats / skipped pools are fine).
    assert!(pool_list.windows(2).all(|w| w[0] <= w[1]));
    assert!(pool_list.iter().all(|&p| p < NUM_POOLS as u32));
}

#[test]
fn opcode_table() {
    // Unused gaps stay unknown.
    for op in [0x3Eu8, 0x43, 0x73, 0x79, 0x7A, 0xE3, 0xF9] {
        assert!(find_instruction(op).is_none(), "{op:#x}");
    }
    // Variants resolve to the family's first opcode.
    assert_eq!(find_instruction(0x5F).unwrap().opcode, 0x52);
    assert_eq!(find_instruction(0x72).unwrap().opcode, 0x6E);
    assert_eq!(find_instruction(0xE2).unwrap().opcode, 0xD8);
    assert_eq!(find_instruction(0x37).unwrap().opcode, 0x32);
    assert_eq!(find_instruction(0xFF).unwrap().layout, 2);
}

#[test]
fn leb128() {
    assert_eq!(get_uleb128(&[0xE5, 0x8E, 0x26], 0), Some((624485, 3)));
    assert_eq!(get_sleb128(&[0x7F], 0).map(|r| r.0), Some(-1));
    assert_eq!(get_sleb128(&[0x80, 0x7F], 0).map(|r| r.0), Some(-128));
    // 5 continuation bytes fail.
    assert_eq!(get_uleb128(&[0x80; 8], 0), None);
    assert!(skip_leb128(&[0x80; 8], 0).is_none());
    // 5th byte's high bits are discarded.
    assert_eq!(get_uleb128(&[0xFF, 0xFF, 0xFF, 0xFF, 0x7F], 0).map(|r| r.0), Some(0xFFFF_FFFF));
}

// ---------------------------------------------------------------------------
// Synthetic DEX builder.
// ---------------------------------------------------------------------------

struct Built {
    image: Vec<u8>,
    code_off: usize,
    string_ids: usize,
}

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn build_dex() -> Built {
    let mut b = vec![0u8; 112];
    b[..8].copy_from_slice(b"dex\n039\0");
    let string_ids = b.len(); // 2 strings
    b.resize(string_ids + 8, 0);
    let type_ids = b.len(); // 2 types
    b.resize(type_ids + 8, 0);
    let proto_ids = b.len(); // 1 proto
    b.resize(proto_ids + 12, 0);
    let field_ids = b.len(); // 1 field
    b.resize(field_ids + 8, 0);
    let method_ids = b.len(); // 1 method
    b.resize(method_ids + 8, 0);
    let class_defs = b.len(); // 1 class
    b.resize(class_defs + 32, 0);
    let method_handles = b.len(); // 2 handles (field, method)
    b.resize(method_handles + 16, 0);
    let type_list = b.len();
    b.resize(type_list + 8, 0);
    let ann_set = b.len();
    b.resize(ann_set + 8, 0);
    let ann_dir = b.len();
    b.resize(ann_dir + 16 + 8 + 8 + 8, 0);
    let code_off = b.len();
    assert_eq!(code_off % 4, 0);
    b.resize(code_off + 16 + 26, 0);
    while !b.len().is_multiple_of(4) {
        b.push(0);
    }
    let string_data = b.len();
    b.extend_from_slice(&[1, b'a', 0, 1, b'b', 0, 0, 0]);
    let map_off = b.len();

    // string ids / type ids.
    put32(&mut b, string_ids, string_data as u32);
    put32(&mut b, string_ids + 4, string_data as u32 + 3);
    put32(&mut b, type_ids, 0);
    put32(&mut b, type_ids + 4, 1);
    // proto: shorty=1, return type=1, parameters_off=type_list.
    put32(&mut b, proto_ids, 1);
    put32(&mut b, proto_ids + 4, 1);
    put32(&mut b, proto_ids + 8, type_list as u32);
    // field: class=0, type=1, name=1. method: class=1, proto=0, name=0.
    put16(&mut b, field_ids, 0);
    put16(&mut b, field_ids + 2, 1);
    put32(&mut b, field_ids + 4, 1);
    put16(&mut b, method_ids, 1);
    put16(&mut b, method_ids + 2, 0);
    put32(&mut b, method_ids + 4, 0);
    // class def: class=1, superclass=NO_INDEX, interfaces=type_list, source=0,
    // annotations=ann_dir, class_data=0 (sentinel), static_values=string_data.
    put32(&mut b, class_defs, 1);
    put32(&mut b, class_defs + 8, 0xFFFF_FFFF);
    put32(&mut b, class_defs + 12, type_list as u32);
    put32(&mut b, class_defs + 16, 0);
    put32(&mut b, class_defs + 20, ann_dir as u32);
    put32(&mut b, class_defs + 28, string_data as u32);
    // method handles: static-get field 0; invoke-static method 0.
    put16(&mut b, method_handles, 0x01);
    put16(&mut b, method_handles + 4, 0);
    put16(&mut b, method_handles + 8, 0x04);
    put16(&mut b, method_handles + 12, 0);
    // type list: 2 entries.
    put32(&mut b, type_list, 2);
    put16(&mut b, type_list + 4, 0);
    put16(&mut b, type_list + 6, 1);
    // annotation set: 1 entry -> string_data.
    put32(&mut b, ann_set, 1);
    put32(&mut b, ann_set + 4, string_data as u32);
    // annotations directory: class annotations = ann_set, 1 field, 1 method,
    // 1 parameter annotation.
    put32(&mut b, ann_dir, ann_set as u32);
    put32(&mut b, ann_dir + 4, 1);
    put32(&mut b, ann_dir + 8, 1);
    put32(&mut b, ann_dir + 12, 1);
    put32(&mut b, ann_dir + 16, 0); // field_idx
    put32(&mut b, ann_dir + 20, ann_set as u32);
    put32(&mut b, ann_dir + 24, 0); // method_idx
    put32(&mut b, ann_dir + 28, ann_set as u32);
    put32(&mut b, ann_dir + 32, 0); // parameter method_idx
    put32(&mut b, ann_dir + 36, ann_set as u32);

    // Code item: header then 13 units of instructions.
    put16(&mut b, code_off, 2); // registers
    put32(&mut b, code_off + 12, 13);
    let units: [u16; 13] = [
        0x001A, 0x0001, // const-string v0, string@1
        0x0228, // goto +2
        0x1032, 0x0003, // if-eq v0, v1, +3
        0x002B, 0x0004, 0x0000, // packed-switch v0, +4 (payload at unit 9)
        0x000E, // return-void
        0x0100, 0x0000, 0x0000, 0x0000, // packed-switch-payload (size 0)
    ];
    for (i, u) in units.iter().enumerate() {
        put16(&mut b, code_off + 16 + 2 * i, *u);
    }
    // Make unit 2 `goto +2`: opcode 0x28, AA = 2.
    b[code_off + 16 + 4] = 0x28;
    b[code_off + 16 + 5] = 2;

    // Map list.
    let items: Vec<(u16, u32, usize)> = vec![
        (TYPE_HEADER_ITEM, 1, 0),
        (TYPE_STRING_ID_ITEM, 2, string_ids),
        (TYPE_TYPE_ID_ITEM, 2, type_ids),
        (TYPE_PROTO_ID_ITEM, 1, proto_ids),
        (TYPE_FIELD_ID_ITEM, 1, field_ids),
        (TYPE_METHOD_ID_ITEM, 1, method_ids),
        (TYPE_CLASS_DEF_ITEM, 1, class_defs),
        (TYPE_METHOD_HANDLE_ITEM, 2, method_handles),
        (TYPE_TYPE_LIST, 1, type_list),
        (TYPE_ANNOTATION_SET_ITEM, 1, ann_set),
        (TYPE_ANNOTATIONS_DIRECTORY_ITEM, 1, ann_dir),
        (TYPE_CODE_ITEM, 1, code_off),
        (TYPE_STRING_DATA_ITEM, 2, string_data),
        (TYPE_MAP_LIST, 1, map_off),
    ];
    b.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for (t, n, off) in items {
        b.extend_from_slice(&t.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&n.to_le_bytes());
        b.extend_from_slice(&(off as u32).to_le_bytes());
    }
    let len = b.len() as u32;
    put32(&mut b, HEADER_FILE_SIZE, len);
    put32(&mut b, 36, 112); // header_size
    put32(&mut b, HEADER_MAP_OFF, map_off as u32);
    Built { image: b, code_off, string_ids }
}

fn all_refs(d: &mut DisassemblerDex) -> Vec<(u8, Vec<Reference>)> {
    let n = d.size() as u32;
    (0..R::NUM_TYPES).map(|t| (t, d.try_read_references(TypeTag(t), 0, n).unwrap())).collect()
}

#[test]
fn parse_and_read_synthetic() {
    let built = build_dex();
    assert!(DisassemblerDex::quick_detect(&built.image));
    let mut d = DisassemblerDex::parse(&built.image).expect("parses");
    assert_eq!(d.size(), built.image.len());
    assert_eq!(d.exe_type(), ExecutableType::Dex);
    assert_eq!(d.num_equivalence_iterations(), 4);
    assert_eq!(d.exe_type_string(), "DEX (version 39)");
    assert_eq!(d.code_item_offsets(), &[built.code_off as u32]);

    let refs = all_refs(&mut d);
    let get = |t: u8| &refs[t as usize].1;
    let sid = built.string_ids as u32;
    let insns = built.code_off as u32 + 16;

    let expected_counts: [(u8, usize); 42] = [
        (R::TYPE_ID_TO_DESCRIPTOR_STRING_ID, 2),
        (R::PROTO_ID_TO_SHORTY_STRING_ID, 1),
        (R::FIELD_ID_TO_NAME_STRING_ID, 1),
        (R::METHOD_ID_TO_NAME_STRING_ID, 1),
        (R::CLASS_DEF_TO_SOURCE_FILE_STRING_ID, 1),
        (R::CODE_TO_STRING_ID16, 1),
        (R::CODE_TO_STRING_ID32, 0),
        (R::PROTO_ID_TO_RETURN_TYPE_ID, 1),
        (R::FIELD_ID_TO_CLASS_TYPE_ID, 1),
        (R::FIELD_ID_TO_TYPE_ID, 1),
        (R::METHOD_ID_TO_CLASS_TYPE_ID, 1),
        (R::CLASS_DEF_TO_CLASS_TYPE_ID, 1),
        (R::CLASS_DEF_TO_SUPER_CLASS_TYPE_ID, 0),
        (R::TYPE_LIST_TO_TYPE_ID, 2),
        (R::CODE_TO_TYPE_ID, 0),
        (R::CODE_TO_PROTO_ID, 0),
        (R::METHOD_ID_TO_PROTO_ID, 1),
        (R::CODE_TO_FIELD_ID, 0),
        (R::METHOD_HANDLE_TO_FIELD_ID, 1),
        (R::ANNOTATIONS_DIRECTORY_TO_FIELD_ID, 1),
        (R::CODE_TO_METHOD_ID, 0),
        (R::METHOD_HANDLE_TO_METHOD_ID, 1),
        (R::ANNOTATIONS_DIRECTORY_TO_METHOD_ID, 1),
        (R::ANNOTATIONS_DIRECTORY_TO_PARAMETER_METHOD_ID, 1),
        (R::CODE_TO_CALL_SITE_ID, 0),
        (R::CODE_TO_METHOD_HANDLE, 0),
        (R::PROTO_ID_TO_PARAMETERS_TYPE_LIST, 1),
        (R::CLASS_DEF_TO_INTERFACES_TYPE_LIST, 1),
        (R::ANNOTATIONS_DIRECTORY_TO_PARAMETER_ANNOTATION_SET_REF, 1),
        (R::ANNOTATION_SET_REF_LIST_TO_ANNOTATION_SET, 0),
        (R::ANNOTATIONS_DIRECTORY_TO_CLASS_ANNOTATION_SET, 1),
        (R::ANNOTATIONS_DIRECTORY_TO_FIELD_ANNOTATION_SET, 1),
        (R::ANNOTATIONS_DIRECTORY_TO_METHOD_ANNOTATION_SET, 1),
        (R::CLASS_DEF_TO_CLASS_DATA, 0),
        (R::CODE_TO_REL_CODE8, 1),
        (R::CODE_TO_REL_CODE16, 1),
        (R::CODE_TO_REL_CODE32, 1),
        (R::STRING_ID_TO_STRING_DATA, 2),
        (R::ANNOTATION_SET_TO_ANNOTATION, 1),
        (R::CLASS_DEF_TO_STATIC_VALUES_ENCODED_ARRAY, 1),
        (R::CLASS_DEF_TO_ANNOTATION_DIRECTORY, 1),
        (R::CALL_SITE_ID_TO_CALL_SITE, 0),
    ];
    for (t, n) in expected_counts {
        assert_eq!(get(t).len(), n, "type {t}");
    }
    assert_eq!(get(R::TYPE_ID_TO_DESCRIPTOR_STRING_ID).iter().map(|r| r.target).collect::<Vec<_>>(), vec![sid, sid + 4]);
    assert_eq!(get(R::CODE_TO_STRING_ID16)[0], Reference { location: insns + 2, target: sid + 4 });
    // goto +2 at unit 2: location = instr + 1; target = location + (2 - 1) * 2.
    let goto = insns + 4;
    assert_eq!(get(R::CODE_TO_REL_CODE8)[0], Reference { location: goto + 1, target: goto + 1 + 2 });
    let ifeq = insns + 6;
    assert_eq!(get(R::CODE_TO_REL_CODE16)[0], Reference { location: ifeq + 2, target: ifeq + 2 + 2 * 2 });
    let sw = insns + 10;
    assert_eq!(get(R::CODE_TO_REL_CODE32)[0], Reference { location: sw + 2, target: sw + 2 + 3 * 2 });
    // Sub-range reads: only references starting in [lo, hi).
    let n = d.size() as u32;
    let lo_half = d.try_read_references(TypeTag(R::STRING_ID_TO_STRING_DATA), 0, sid + 4).unwrap();
    assert_eq!(lo_half.len(), 1);
    let hi_half = d.try_read_references(TypeTag(R::STRING_ID_TO_STRING_DATA), sid + 4, n).unwrap();
    assert_eq!(hi_half.len(), 1);
    let a = d.try_read_references(TypeTag(R::CODE_TO_REL_CODE16), 0, n).unwrap();
    let b = d.try_read_references(TypeTag(R::CODE_TO_REL_CODE16), ifeq + 2, n).unwrap();
    assert_eq!((a.len(), b.len()), (1, 1));
    let none = d.try_read_references(TypeTag(R::CODE_TO_REL_CODE16), ifeq + 3, n).unwrap();
    assert!(none.is_empty());
    assert!(d.try_read_references(TypeTag(R::NUM_TYPES), 0, n).is_err());
}

/// Reads every reference and writes it back: the image must not change.
fn assert_round_trip(image: &[u8]) -> usize {
    let mut d = DisassemblerDex::parse(image).expect("parses");
    let n = d.size() as u32;
    let mut copy = image.to_vec();
    let mut total = 0;
    for g in d.reference_groups() {
        let refs = d.try_read_references(g.type_tag, 0, n).unwrap();
        let mut w = d.make_writer(g.type_tag);
        for r in &refs {
            w.put_next(&mut copy, *r).unwrap();
        }
        total += refs.len();
    }
    assert_eq!(copy, image, "round trip");
    total
}

#[test]
fn round_trip_synthetic() {
    let built = build_dex();
    let total = assert_round_trip(&built.image);
    assert!(total > 30);
}

#[test]
fn writer_semantics() {
    let built = build_dex();
    let mut d = DisassemblerDex::parse(&built.image).unwrap();
    let mut img = built.image.clone();
    let before = img.clone();
    // Index writers ignore targets outside the pool.
    let mut w = d.make_writer(TypeTag(R::CODE_TO_STRING_ID16));
    w.put_next(&mut img, Reference { location: 300, target: 10_000_000 }).unwrap();
    assert_eq!(img, before);
    // Write outside the image is an error.
    let mut w = d.make_writer(TypeTag(R::CLASS_DEF_TO_CLASS_DATA));
    let end = img.len() as u32 - 2;
    assert!(w.put_next(&mut img, Reference { location: end, target: 5 }).is_err());
    // Rel8 delta that does not fit is ignored.
    let mut w = d.make_writer(TypeTag(R::CODE_TO_REL_CODE8));
    w.put_next(&mut img, Reference { location: 300, target: 300 + 1000 }).unwrap();
    assert_eq!(img, before);
    // Unknown tag.
    let mut w = d.make_writer(TypeTag(200));
    assert!(w.put_next(&mut img, Reference { location: 0, target: 0 }).is_err());
}

#[test]
fn header_rejections() {
    let built = build_dex();
    let img = built.image;
    let mut bad = img.clone();
    bad[4] = b'0';
    bad[5] = b'3';
    bad[6] = b'6';
    assert!(!DisassemblerDex::quick_detect(&bad));
    let mut bad = img.clone();
    bad[7] = 1;
    assert!(!DisassemblerDex::quick_detect(&bad));
    let mut bad = img.clone();
    put32(&mut bad, HEADER_FILE_SIZE, img.len() as u32 + 1);
    assert!(!DisassemblerDex::quick_detect(&bad));
    let mut bad = img.clone();
    put32(&mut bad, HEADER_MAP_OFF, 100);
    assert!(!DisassemblerDex::quick_detect(&bad));
    assert!(!DisassemblerDex::quick_detect(&img[..111]));
    // Trailing data is allowed and ignored: size() is the header file_size.
    let mut longer = img.clone();
    longer.extend_from_slice(&[1, 2, 3]);
    assert_eq!(DisassemblerDex::parse(&longer).unwrap().size(), img.len());
    // A duplicate map item type is rejected.
    let map_off = rd_u32(&img, HEADER_MAP_OFF).unwrap() as usize;
    let mut dup = img.clone();
    put16(&mut dup, map_off + 4 + 12, TYPE_HEADER_ITEM); // 2nd item gets type 0
    assert!(DisassemblerDex::parse(&dup).is_none());
    // No code items: rejected.
    let mut nocode = img.clone();
    let list = rd_u32(&nocode, map_off).unwrap() as usize;
    for i in 0..list {
        let o = map_off + 4 + i * 12;
        if rd_u16(&nocode, o).unwrap() == TYPE_CODE_ITEM {
            put32(&mut nocode, o + 4, 0);
            put32(&mut nocode, o + 8, 0);
        }
    }
    assert!(DisassemblerDex::parse(&nocode).is_none());
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Parses `image`; if it parses, reads every reference and writes it back.
/// Must never panic.
fn exercise(image: &[u8]) {
    let Some(mut d) = DisassemblerDex::parse(image) else { return };
    let n = d.size() as u32;
    let mut copy = image[..n as usize].to_vec();
    for g in d.reference_groups() {
        let Ok(refs) = d.try_read_references(g.type_tag, 0, n) else { continue };
        let mut w = d.make_writer(g.type_tag);
        for r in refs {
            let _ = w.put_next(&mut copy, r);
        }
        let _ = d.try_read_references(g.type_tag, n / 3, n / 2);
    }
}

#[test]
fn truncation_never_panics() {
    let built = build_dex();
    for len in 0..built.image.len() {
        exercise(&built.image[..len]);
    }
}

#[test]
fn bit_flips_never_panic() {
    let built = build_dex();
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    for _ in 0..6000 {
        let mut img = built.image.clone();
        for _ in 0..1 + rng.next() % 4 {
            let pos = (rng.next() % img.len() as u64) as usize;
            img[pos] ^= 1 << (rng.next() % 8);
        }
        exercise(&img);
    }
    for _ in 0..6000 {
        let mut img = built.image.clone();
        let lo = built.code_off;
        for _ in 0..3 {
            let pos = lo + (rng.next() % (img.len() - lo) as u64) as usize;
            img[pos] = rng.next() as u8;
        }
        exercise(&img);
    }
}

/// Parses DEX files from `ZUCCHINI_DEX_TESTDATA` (recursively) when present.
#[test]
fn testdata_round_trip() {
    let Ok(dir) = std::env::var("ZUCCHINI_DEX_TESTDATA") else {
        eprintln!("ZUCCHINI_DEX_TESTDATA unset: skipping DEX fixture test");
        return;
    };
    fn walk(p: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        if let Ok(rd) = std::fs::read_dir(p) {
            let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
            entries.sort();
            for e in entries {
                if e.is_dir() {
                    walk(&e, out);
                } else {
                    out.push(e);
                }
            }
        }
    }
    let mut files = Vec::new();
    walk(std::path::Path::new(&dir), &mut files);
    let mut parsed = 0;
    for f in files {
        let Ok(data) = std::fs::read(&f) else { continue };
        if !DisassemblerDex::quick_detect(&data) {
            continue;
        }
        let Some(mut d) = DisassemblerDex::parse(&data) else {
            eprintln!("{}: quick_detect but parse failed", f.display());
            continue;
        };
        parsed += 1;
        let n = d.size() as u32;
        let mut copy = data[..n as usize].to_vec();
        let mut total = 0;
        for g in d.reference_groups() {
            let refs = d.try_read_references(g.type_tag, 0, n).unwrap();
            let mut w = d.make_writer(g.type_tag);
            for r in &refs {
                w.put_next(&mut copy, *r).unwrap();
            }
            total += refs.len();
        }
        assert_eq!(&copy[..], &data[..n as usize], "round trip {}", f.display());
        eprintln!("{}: {} bytes, {} references, round trip ok", f.display(), n, total);
    }
    eprintln!("parsed {parsed} DEX fixtures");
}
