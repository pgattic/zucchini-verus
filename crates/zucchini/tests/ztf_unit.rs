//! Port of `disassembler_ztf_unittest.cc` plus extra edge tests, retargeted at
//! the verified ZTF implementation (adapter `zucchini::disasm::ztf_verified`
//! and the public items of `zucchini_verified::ztf`).

use std::collections::BTreeMap;

use zucchini::disasm::ztf_verified::{DisassemblerZtf, NUM_TYPES};
use zucchini::types::{Reference, TypeTag};
use zucchini_verified::ztf::type_ztf::{DeltaLineCol, LineCol, ZtfTranslator, MAX_DIM_VALUE};

mod pool {
    pub const ANGLES: u8 = 0;
    pub const BRACES: u8 = 1;
    pub const BRACKETS: u8 = 2;
    pub const PARENTHESES: u8 = 3;
}

const NORMAL_TEXT: &str = "ZTxt\nHello World!\nThis is an example of an absolute reference <<1,1>>\nAnd {-01,+05} is an example of a relative ref\ntxTZ\nTRAILING DATA";
const NORMAL_TEXT_EXTRA_BYTES: usize = "TRAILING DATA".len();

const OUT_OF_BOUNDS_TEXT: &str = "ZTxt<1,1>\nHello World!\nThis is an example of an OOB absolute reference <890,605>\nAnd {-050,+100} is an example of an OOB relative ref.\nbut [+00,+10] is valid at least. As is (1,5).\n<1, 6> and { ,1} aren't nor is {4,5]\n{7,6}<1,1><2,3>{+00,+00}{004,100}[+00,+60][+000,-100]<-000,-035>(-00,-00)txTZ\n";

type Key = (u8, u8);
type RefSets = BTreeMap<Key, BTreeMap<u32, Reference>>;

fn r(location: u32, target: u32) -> Reference {
    Reference { location, target }
}

fn set(refs: &[(u32, u32)]) -> BTreeMap<u32, Reference> {
    refs.iter().map(|&(l, t)| (l, r(l, t))).collect()
}

fn write_references(image: &mut Vec<u8>, expected_size: usize, refs: &RefSets) {
    assert!(DisassemblerZtf::quick_detect(image));
    let mut dis = DisassemblerZtf::parse(image).unwrap();
    assert_eq!(expected_size, dis.size());
    image.truncate(dis.size());
    for g in dis.reference_groups() {
        let mut w = dis.make_writer(g.type_tag);
        if let Some(set) = refs.get(&(g.pool_tag.0, g.type_tag.0)) {
            for rf in set.values() {
                w.put_next(image, *rf).unwrap();
            }
        }
    }
}

fn read_references(image: &[u8], expected_size: usize, refs: &mut RefSets) {
    assert!(DisassemblerZtf::quick_detect(image));
    let mut dis = DisassemblerZtf::parse(image).unwrap();
    assert_eq!(expected_size, dis.size());
    for g in dis.reference_groups() {
        let key = (g.pool_tag.0, g.type_tag.0);
        let found = dis.try_read_references(g.type_tag, 0, dis.size() as u32).unwrap();
        match refs.get_mut(&key) {
            None => assert!(found.is_empty(), "unexpected {key:?}: {found:?}"),
            Some(expected) => {
                for f in found {
                    let e = expected.remove(&f.location).expect("unexpected reference");
                    assert_eq!(e, f);
                }
                assert!(expected.is_empty(), "missing {key:?}: {expected:?}");
            }
        }
    }
}

fn test_translation(t: &ZtfTranslator, expected: Option<u32>, lc: LineCol) {
    assert_eq!(expected, t.line_col_to_offset(lc));
    match expected {
        None => assert!(!t.is_valid(lc)),
        Some(off) => {
            assert!(t.is_valid(lc));
            let back = t.offset_to_line_col(off).unwrap();
            assert_eq!((lc.line, lc.col), (back.line, back.col));
        }
    }
}

fn lc(line: i16, col: i16) -> LineCol {
    LineCol { line, col }
}
fn dlc(line: i16, col: i16) -> DeltaLineCol {
    DeltaLineCol { line, col }
}

#[test]
fn translate() {
    let text = OUT_OF_BOUNDS_TEXT.as_bytes();
    let mut t = ZtfTranslator::new();
    assert!(t.init(text));
    let (max, min) = (i16::MAX, i16::MIN);
    for (l, c) in [(50, 60), (0, 0), (1, 0), (0, 1), (1, -1), (-1, 1), (-1, -1), (1, max), (max, 1), (1, min), (min, 1)] {
        test_translation(&t, None, lc(l, c));
    }
    test_translation(&t, Some(0), lc(1, 1));
    test_translation(&t, Some(1), lc(1, 2));
    test_translation(&t, Some(9), lc(1, 10));
    test_translation(&t, None, lc(1, 11));
    test_translation(&t, Some(10), lc(2, 1));
    test_translation(&t, None, lc(2, 0));
    test_translation(&t, None, lc(8, 1));
    test_translation(&t, None, lc(7, 79));
    test_translation(&t, Some(text.len() as u32 - 1), lc(7, 78));
    test_translation(&t, Some(text.len() as u32 - 2), lc(7, 77));

    assert!(t.is_valid_delta(0, dlc(0, 0)));
    assert!(t.is_valid_delta(0, dlc(0, 1)));
    assert!(t.is_valid_delta(0, dlc(1, 0)));
    assert!(!t.is_valid_delta(0, dlc(-1, -1)));
    assert!(!t.is_valid_delta(0, dlc(-1, 0)));
    assert!(!t.is_valid_delta(0, dlc(0, -1)));
    assert!(!t.is_valid_delta(0, dlc(0, max)));
    assert!(!t.is_valid_delta(0, dlc(max, 0)));
    assert!(!t.is_valid_delta(0, dlc(0, min)));
    assert!(!t.is_valid_delta(0, dlc(min, 0)));
    assert!(!t.is_valid_delta(233, dlc(0, max)));
    assert!(!t.is_valid_delta(233, dlc(max, 0)));
    assert!(!t.is_valid_delta(233, dlc(max, max)));
    assert!(t.is_valid_delta(0, dlc(0, 9)));
    assert!(!t.is_valid_delta(0, dlc(0, 10)));
    assert!(!t.is_valid_delta(9, dlc(0, 1)));
    assert!(!t.is_valid_delta(9, dlc(-1, 0)));
    assert!(!t.is_valid_delta(9, dlc(1, -10)));
    assert!(t.is_valid_delta(9, dlc(1, -9)));
    assert!(!t.is_valid_delta(0, dlc(7, 78)));
    assert!(!t.is_valid_delta(0, dlc(7, 77)));
    assert!(!t.is_valid_delta(0, dlc(6, 78)));
    assert!(t.is_valid_delta(0, dlc(6, 77)));
    let n = text.len() as u32;
    assert!(!t.is_valid_delta(n - 1, dlc(0, 1)));
    assert!(!t.is_valid_delta(n - 1, dlc(1, 0)));
    assert!(t.is_valid_delta(n - 2, dlc(0, 1)));
    assert!(!t.is_valid_delta(n - 2, dlc(1, 0)));
}

#[test]
fn reference_groups() {
    let dis = DisassemblerZtf::parse(b"ZTxt\ntxTZ\n").unwrap();
    let groups = dis.reference_groups();
    assert_eq!(groups.len(), NUM_TYPES);
    for (i, g) in groups.iter().enumerate() {
        assert_eq!(g.type_tag.0 as usize, i);
    }
    assert!(groups.windows(2).all(|w| w[0].pool_tag.0 <= w[1].pool_tag.0));
    let widths: Vec<u32> = groups[..6].iter().map(|g| g.width).collect();
    assert_eq!(widths, [5, 7, 9, 7, 9, 11]);
}

#[test]
fn bad_magic() {
    let t = b"foobarbaz bazbarfoo";
    assert!(!DisassemblerZtf::quick_detect(t));
    assert!(DisassemblerZtf::parse(t).is_none());
    let t = b"ZTxtfoobarbaz bazbarfootxTZ";
    assert!(DisassemblerZtf::quick_detect(t));
    assert!(DisassemblerZtf::parse(t).is_none());
    let t = b"ZTxtxTZ\n";
    assert!(!DisassemblerZtf::quick_detect(t));
    assert!(DisassemblerZtf::parse(t).is_none());
    // Header and footer overlap by one byte; the footer search starts at 0.
    let d = DisassemblerZtf::parse(b"ZTxtxTZ\nX").unwrap();
    assert_eq!(d.size(), 8);
}

#[test]
fn size_bound() {
    for (n, ok) in [(MAX_DIM_VALUE - 2, true), (MAX_DIM_VALUE - 1, false)] {
        let mut t = b"ZTxt".to_vec();
        t.extend(std::iter::repeat_n(b'\n', n));
        t.extend_from_slice(b"txTZ\n");
        assert!(DisassemblerZtf::quick_detect(&t));
        assert_eq!(DisassemblerZtf::parse(&t).is_some(), ok);
    }
    // A line of 1000 bytes (including its newline) is too long, 999 is fine.
    for (n, ok) in [(999 - 4 - 5, true), (1000 - 4 - 5, false)] {
        let mut t = b"ZTxt".to_vec();
        t.extend(std::iter::repeat_n(b'a', n));
        t.extend_from_slice(b"txTZ\n");
        assert_eq!(DisassemblerZtf::parse(&t).is_some(), ok, "{n}");
    }
}

#[test]
fn normal_read() {
    let text = NORMAL_TEXT.as_bytes();
    let mut m: RefSets = BTreeMap::new();
    m.insert((pool::ANGLES, 0), set(&[(63, 0)]));
    m.insert((pool::BRACES, 6 + 4), set(&[(74, 27)]));
    read_references(text, text.len() - NORMAL_TEXT_EXTRA_BYTES, &mut m);
}

#[test]
fn normal_write() {
    let mut text = NORMAL_TEXT.as_bytes().to_vec();
    let total = text.len();
    let mut m: RefSets = BTreeMap::new();
    m.insert((pool::PARENTHESES, 18), set(&[(63, 71)]));
    m.insert((pool::BRACKETS, 12 + 5), set(&[(74, 4)]));
    write_references(&mut text, total - NORMAL_TEXT_EXTRA_BYTES, &m);
    read_references(&text, total - NORMAL_TEXT_EXTRA_BYTES, &mut m);
}

#[test]
fn read_out_of_bounds_refs() {
    let text = OUT_OF_BOUNDS_TEXT.as_bytes();
    let mut m: RefSets = BTreeMap::new();
    m.insert((pool::ANGLES, 0), set(&[(4, 0), (223, 0), (228, 12)]));
    m.insert((pool::BRACKETS, 12 + 4), set(&[(139, 149)]));
    m.insert((pool::BRACES, 6), set(&[(218, 223)]));
    m.insert((pool::BRACES, 6 + 4), set(&[(233, 233)]));
    m.insert((pool::PARENTHESES, 18), set(&[(174, 4)]));
    read_references(text, text.len(), &mut m);
}

#[test]
fn write_out_of_bounds_refs() {
    let mut text = OUT_OF_BOUNDS_TEXT.as_bytes().to_vec();
    let n = text.len() as u32;
    let mut m: RefSets = BTreeMap::new();
    m.insert((pool::ANGLES, 0), set(&[(223, 15), (228, 13)]));
    m.insert((pool::ANGLES, 2), set(&[(4, 50)])); // fails to write
    m.insert((pool::BRACKETS, 12 + 4), set(&[(139, n)])); // fails
    m.insert((pool::PARENTHESES, 18), set(&[(174, 21)])); // fails
    m.insert((pool::BRACES, 6), set(&[(218, 219)]));
    m.insert((pool::BRACES, 6 + 4), set(&[(233, 174)]));
    write_references(&mut text, n as usize, &m);

    m.remove(&(pool::ANGLES, 2));
    m.get_mut(&(pool::ANGLES, 0)).unwrap().insert(4, r(4, 0));
    m.insert((pool::BRACKETS, 12 + 4), set(&[(139, 149)]));
    m.insert((pool::PARENTHESES, 18), set(&[(174, 4)]));
    read_references(&text, n as usize, &mut m);
}

/// Writers never touch a `\n`, never write out of bounds and reject tags >= 24.
#[test]
fn writer_edge_cases() {
    let mut text = b"ZTxt<1,1>\n<2,2>\ntxTZ\n".to_vec();
    let mut d = DisassemblerZtf::parse(&text).unwrap();
    // Writing a 3-digit abs reference over a newline is skipped.
    let before = text.clone();
    let mut w = d.make_writer(TypeTag(2));
    w.put_next(&mut text, r(4, 11)).unwrap();
    w.put_next(&mut text, r(8, 11)).unwrap();
    w.put_next(&mut text, r(100, 11)).unwrap();
    assert_eq!(before, text);
    // Out-of-range offset arithmetic overflow is an error rather than a panic.
    assert!(w.put_next(&mut text, r(u32::MAX, 0)).is_err());
    assert!(d.make_writer(TypeTag(24)).put_next(&mut text, r(0, 0)).is_err());
    assert!(d.try_read_references(TypeTag(24), 0, 1).is_err());
    assert!(d.try_read_references(TypeTag(0), 0, 1000).is_err());
}

#[test]
fn rel_digits_and_signs() {
    let t = b"ZTxt\n(+0,+3)abc(+0,-2)(-0,+1)(+00,+02)\ntxTZ\n";
    let mut d = DisassemblerZtf::parse(t).unwrap();
    let n = d.size() as u32;
    let g = d.reference_groups();
    let rel1 = d.read_references(g[18 + 3].type_tag, 0, n);
    // "(-0,+1)" is rejected (no "-0"); the others point within the line.
    assert_eq!(rel1, vec![r(5, 8), r(15, 13)]);
    let rel2 = d.read_references(g[18 + 4].type_tag, 0, n);
    assert_eq!(rel2, vec![r(29, 31)]);
}
