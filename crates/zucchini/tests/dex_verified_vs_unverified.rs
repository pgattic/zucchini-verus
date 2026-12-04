//! Differential tests (Phase 10d): the verified DEX disassembler that backs
//! `Disassembler::Dex` (`zucchini_verified::dex`, through the adapter
//! `disasm::dex_verified`) against the unverified port (`disasm::dex`), on the
//! DEX fixtures (`$ZUCCHINI_DEX_TESTDATA`, skipped with a note if unset), on a
//! synthetic DEX and on thousands of mutated / truncated images (header, map
//! list, code items incl. try/catch LEB128 data, string data). Parse
//! acceptance, size, groups, every reference type over the full range and many
//! `[lo, hi)` windows (incl. failures and unknown tags), writers on random
//! reference streams (results and bytes, plus the write frame) and detection
//! must be identical; nothing may panic.

use zucchini::disasm::dex::DisassemblerDex as U;
use zucchini::disasm::dex_verified::{detect_dex, quick_detect_dex, DisassemblerDex as V};
use zucchini::disasm::type_dex::*;
use zucchini::types::{Reference, TypeTag};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

fn fixtures() -> Option<Vec<(String, Vec<u8>)>> {
    let root = std::env::var("ZUCCHINI_DEX_TESTDATA").ok()?;
    let mut out = Vec::new();
    for sub in ["smali", "real"] {
        let mut names: Vec<_> = std::fs::read_dir(format!("{root}/{sub}"))
            .unwrap_or_else(|e| panic!("{root}/{sub}: {e}"))
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "dex"))
            .collect();
        names.sort();
        for p in names {
            out.push((format!("{sub}/{}", p.file_name().unwrap().to_string_lossy()), std::fs::read(&p).unwrap()));
        }
    }
    Some(out)
}

macro_rules! skip_without_data {
    () => {
        if std::env::var("ZUCCHINI_DEX_TESTDATA").is_err() {
            eprintln!("ZUCCHINI_DEX_TESTDATA is unset: skipping");
            return;
        }
    };
}

// ---------------------------------------------------------------------------
// Synthetic DEX (as in the unverified port's unit tests, with a code item tail
// that can carry try items and handler lists).
// ---------------------------------------------------------------------------

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

/// `tail` is placed at `code_off + 42` (after the 13 instruction units);
/// `tries` is the code item's `tries_size`.
fn build_dex(tries: u16, tail: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 112];
    b[..8].copy_from_slice(b"dex\n039\0");
    let string_ids = b.len();
    b.resize(string_ids + 8, 0);
    let type_ids = b.len();
    b.resize(type_ids + 8, 0);
    let proto_ids = b.len();
    b.resize(proto_ids + 12, 0);
    let field_ids = b.len();
    b.resize(field_ids + 8, 0);
    let method_ids = b.len();
    b.resize(method_ids + 8, 0);
    let class_defs = b.len();
    b.resize(class_defs + 32, 0);
    let method_handles = b.len();
    b.resize(method_handles + 16, 0);
    let type_list = b.len();
    b.resize(type_list + 8, 0);
    let ann_set = b.len();
    b.resize(ann_set + 8, 0);
    let ann_dir = b.len();
    b.resize(ann_dir + 16 + 8 + 8 + 8, 0);
    let code_off = b.len();
    b.resize(code_off + 16 + 26, 0);
    b.extend_from_slice(tail);
    while !b.len().is_multiple_of(4) {
        b.push(0);
    }
    let string_data = b.len();
    b.extend_from_slice(&[1, b'a', 0, 1, b'b', 0, 0, 0]);
    let map_off = b.len();

    put32(&mut b, string_ids, string_data as u32);
    put32(&mut b, string_ids + 4, string_data as u32 + 3);
    put32(&mut b, type_ids, 0);
    put32(&mut b, type_ids + 4, 1);
    put32(&mut b, proto_ids, 1);
    put32(&mut b, proto_ids + 4, 1);
    put32(&mut b, proto_ids + 8, type_list as u32);
    put16(&mut b, field_ids, 0);
    put16(&mut b, field_ids + 2, 1);
    put32(&mut b, field_ids + 4, 1);
    put16(&mut b, method_ids, 1);
    put16(&mut b, method_ids + 2, 0);
    put32(&mut b, method_ids + 4, 0);
    put32(&mut b, class_defs, 1);
    put32(&mut b, class_defs + 8, 0xFFFF_FFFF);
    put32(&mut b, class_defs + 12, type_list as u32);
    put32(&mut b, class_defs + 16, 0);
    put32(&mut b, class_defs + 20, ann_dir as u32);
    put32(&mut b, class_defs + 28, string_data as u32);
    put16(&mut b, method_handles, 0x01);
    put16(&mut b, method_handles + 4, 0);
    put16(&mut b, method_handles + 8, 0x04);
    put16(&mut b, method_handles + 12, 0);
    put32(&mut b, type_list, 2);
    put16(&mut b, type_list + 4, 0);
    put16(&mut b, type_list + 6, 1);
    put32(&mut b, ann_set, 1);
    put32(&mut b, ann_set + 4, string_data as u32);
    put32(&mut b, ann_dir, ann_set as u32);
    put32(&mut b, ann_dir + 4, 1);
    put32(&mut b, ann_dir + 8, 1);
    put32(&mut b, ann_dir + 12, 1);
    put32(&mut b, ann_dir + 16, 0);
    put32(&mut b, ann_dir + 20, ann_set as u32);
    put32(&mut b, ann_dir + 24, 0);
    put32(&mut b, ann_dir + 28, ann_set as u32);
    put32(&mut b, ann_dir + 32, 0);
    put32(&mut b, ann_dir + 36, ann_set as u32);

    put16(&mut b, code_off, 2);
    put16(&mut b, code_off + 6, tries);
    put32(&mut b, code_off + 12, 13);
    let units: [u16; 13] = [
        0x001A, 0x0001, 0x0228, 0x1032, 0x0003, 0x002B, 0x0004, 0x0000, 0x000E, 0x0100, 0x0000, 0x0000, 0x0000,
    ];
    for (i, u) in units.iter().enumerate() {
        put16(&mut b, code_off + 16 + 2 * i, *u);
    }
    b[code_off + 16 + 4] = 0x28;
    b[code_off + 16 + 5] = 2;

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
    put32(&mut b, 36, 112);
    put32(&mut b, HEADER_MAP_OFF, map_off as u32);
    b
}

// ---------------------------------------------------------------------------
// The comparison.
// ---------------------------------------------------------------------------

fn offs(u: &mut U, v: &mut V, tag: u8, lo: u32, hi: u32, what: &str) -> Option<Vec<Reference>> {
    let a = u.try_read_references(TypeTag(tag), lo, hi);
    let b = v.try_read_references(TypeTag(tag), lo, hi);
    match (a, b) {
        (Ok(a), Ok(b)) => {
            assert_eq!(a, b, "{what}: tag {tag} [{lo},{hi})");
            Some(a)
        }
        (Err(_), Err(_)) => None,
        (a, b) => panic!("{what}: tag {tag} [{lo},{hi}): unverified {:?} vs verified {:?}", a.is_ok(), b.is_ok()),
    }
}

/// Compares everything observable on `image`. `thorough` = more windows and
/// writer streams. Returns whether the image parsed.
fn compare(image: &[u8], rng: &mut Rng, thorough: bool, what: &str) -> bool {
    assert_eq!(U::quick_detect(image), quick_detect_dex(image), "{what}: quick_detect");
    let (u, v) = (U::parse(image), V::parse(image));
    assert_eq!(u.is_some(), v.is_some(), "{what}: parse acceptance");
    match (U::parse(image).map(|d| d.size()).filter(|&s| s >= 16), detect_dex(image, 16)) {
        (a, Some((_, b))) => assert_eq!(a, Some(b), "{what}: detect"),
        (a, None) => assert_eq!(a, None, "{what}: detect"),
    }
    let (Some(mut u), Some(mut v)) = (u, v) else { return false };
    assert_eq!(u.size(), v.size(), "{what}: size");
    assert_eq!(u.image(), v.image(), "{what}: image");
    assert_eq!(u.code_item_offsets(), v.code_item_offsets(), "{what}: code items");
    assert_eq!(u.exe_type_string(), v.exe_type_string());
    assert_eq!(u.num_equivalence_iterations(), v.num_equivalence_iterations());
    assert_eq!(u.reference_groups(), v.reference_groups(), "{what}: groups");
    let n = u.size() as u32;
    let groups = u.reference_groups();

    // Every reference type (and a few unknown tags) over the full range.
    let mut full: Vec<Vec<Reference>> = Vec::new();
    for g in &groups {
        full.push(offs(&mut u, &mut v, g.type_tag.0, 0, n, what).expect("known tag reads"));
    }
    for tag in [42u8, 43, 100, 255] {
        assert!(offs(&mut u, &mut v, tag, 0, n, what).is_none());
    }
    // A wider range and degenerate windows.
    for g in &groups {
        let t = g.type_tag.0;
        for (lo, hi) in [(0, u32::MAX), (n, n), (5, 3), (n + 1, n + 9), (u32::MAX, u32::MAX), (0, 0)] {
            offs(&mut u, &mut v, t, lo, hi, what);
        }
    }
    // Windows built around real references (boundary behaviour) and random ones.
    let nwin = if thorough { 6 } else { 2 };
    for (gi, g) in groups.iter().enumerate() {
        let t = g.type_tag.0;
        let refs = &full[gi];
        for _ in 0..nwin {
            if !refs.is_empty() {
                let r = refs[rng.below(refs.len() as u64) as usize];
                let w = g.width;
                for (lo, hi) in [
                    (r.location, r.location + w),
                    (r.location, r.location),
                    (r.location + 1, n),
                    (0, r.location + 1),
                    (r.location.wrapping_sub(1), r.location + w + 1),
                    (r.location + w, n),
                ] {
                    offs(&mut u, &mut v, t, lo, hi, what);
                }
            }
            let a = rng.below(n as u64 + 4) as u32;
            let b = rng.below(n as u64 + 4) as u32;
            offs(&mut u, &mut v, t, a.min(b), a.max(b), what);
            offs(&mut u, &mut v, t, a, b, what);
        }
    }

    // Writers: random reference streams (incl. out of range and extreme).
    let nstream = if thorough { 6 } else { 2 };
    for (gi, g) in groups.iter().enumerate() {
        let t = g.type_tag.0;
        let w = g.width as usize;
        for _ in 0..nstream {
            let mut a = image[..n as usize].to_vec();
            let mut b = a.clone();
            let mut wu = u.make_writer(TypeTag(t));
            let mut wv = v.make_writer(TypeTag(t));
            for _ in 0..1 + rng.below(8) {
                let loc = match rng.below(8) {
                    0 => (n as u64).saturating_sub(rng.below(6)) as u32,
                    1 => n.wrapping_add(rng.below(4) as u32),
                    2 => u32::MAX - rng.below(4) as u32,
                    3 if !full[gi].is_empty() => full[gi][rng.below(full[gi].len() as u64) as usize].location,
                    _ => rng.below(n as u64) as u32,
                };
                let target = match rng.below(8) {
                    0 => rng.next() as u32,
                    1 => u32::MAX - rng.below(3) as u32,
                    2 if !full[gi].is_empty() => full[gi][rng.below(full[gi].len() as u64) as usize].target,
                    3 => loc.wrapping_add((rng.below(600) as u32).wrapping_sub(300)) & !1,
                    4 => rng.below(n as u64 + 100) as u32,
                    _ => rng.below(n as u64) as u32,
                };
                let r = Reference { location: loc, target };
                let before = b.clone();
                let ra = wu.put_next(&mut a, r);
                let rb = wv.put_next(&mut b, r);
                assert_eq!(ra.is_ok(), rb.is_ok(), "{what}: writer tag {t} {r:?}");
                assert_eq!(a, b, "{what}: writer tag {t} {r:?}");
                // Frame: only [location, location + width) may change.
                for (i, (x, y)) in before.iter().zip(b.iter()).enumerate() {
                    if x != y {
                        assert!(
                            (i as u64) >= loc as u64 && (i as u64) < loc as u64 + w as u64,
                            "{what}: writer tag {t} wrote outside the frame at {i} for {r:?}"
                        );
                    }
                }
            }
        }
    }
    // Writing a tag's own references back reproduces the image (verified side).
    if thorough {
        let mut copy = image[..n as usize].to_vec();
        for (gi, g) in groups.iter().enumerate() {
            let mut w = v.make_writer(g.type_tag);
            for r in &full[gi] {
                let _ = w.put_next(&mut copy, *r);
            }
        }
        let mut copy2 = image[..n as usize].to_vec();
        for (gi, g) in groups.iter().enumerate() {
            let mut w = u.make_writer(g.type_tag);
            for r in &full[gi] {
                let _ = w.put_next(&mut copy2, *r);
            }
        }
        assert_eq!(copy, copy2, "{what}: write-back");
    }
    true
}

#[test]
fn instruction_table_identical() {
    for op in 0..=255u8 {
        let u = find_dalvik_instruction(op);
        let v = zucchini_verified::dex::instr::find_instruction(op);
        match (u, v) {
            (None, None) => {}
            (Some(u), Some(v)) => {
                assert_eq!(u.opcode, v.opcode, "opcode {op:#x}");
                assert_eq!(u.layout, v.layout, "layout {op:#x}");
                assert_eq!(format!("{:?}", u.format), format!("{:?}", v.format), "format {op:#x}");
            }
            (u, v) => panic!("opcode {op:#x}: unverified {u:?} vs verified {:?}", v.is_some()),
        }
    }
}

#[test]
fn synthetic() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    let img = build_dex(0, &[]);
    assert!(compare(&img, &mut rng, true, "synthetic"));
}

#[test]
fn fixtures_identical() {
    skip_without_data!();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for (name, data) in fixtures().unwrap() {
        assert!(compare(&data, &mut rng, name.starts_with("smali"), &name), "{name} must parse");
        // Trailing bytes: parse shrinks to file_size.
        let mut padded = data.clone();
        padded.extend_from_slice(&[0xAA; 7]);
        assert!(compare(&padded, &mut rng, false, &format!("{name} +7")));
        eprintln!("{name}: ok");
    }
}

#[test]
fn truncations_identical() {
    let mut rng = Rng(7);
    let img = build_dex(0, &[]);
    let mut parsed = 0;
    for len in 0..=img.len() {
        parsed += compare(&img[..len], &mut rng, false, &format!("synthetic[..{len}]")) as usize;
    }
    assert!(parsed >= 1);
    skip_without_data!();
    for (name, data) in fixtures().unwrap() {
        if !name.starts_with("smali") {
            continue;
        }
        // Every prefix of the small fixtures (parse acceptance, detect, size).
        for len in 0..=data.len() {
            let (u, v) = (U::parse(&data[..len]), V::parse(&data[..len]));
            assert_eq!(u.is_some(), v.is_some(), "{name}[..{len}]");
            assert_eq!(U::quick_detect(&data[..len]), quick_detect_dex(&data[..len]));
        }
        // And a sample of prefixes with the file_size field patched so they still parse.
        for _ in 0..40 {
            let len = 112 + rng.below(data.len() as u64 - 112) as usize;
            let mut p = data[..len].to_vec();
            put32(&mut p, HEADER_FILE_SIZE, len as u32);
            compare(&p, &mut rng, false, &format!("{name}[..{len}] patched"));
        }
    }
}

/// Flips / rewrites bytes of `base`; `zones` are `(lo, hi)` ranges to favour.
fn mutate(base: &[u8], rng: &mut Rng, zones: &[(usize, usize)]) -> Vec<u8> {
    let mut img = base.to_vec();
    for _ in 0..1 + rng.below(4) {
        let (lo, hi) = if !zones.is_empty() && rng.below(3) != 0 {
            zones[rng.below(zones.len() as u64) as usize]
        } else {
            (0, img.len())
        };
        let hi = hi.min(img.len());
        if lo >= hi {
            continue;
        }
        let pos = lo + rng.below((hi - lo) as u64) as usize;
        match rng.below(5) {
            0 => img[pos] ^= 1 << rng.below(8),
            1 => img[pos] = rng.next() as u8,
            2 => img[pos] = 0xFF,
            3 => img[pos] = 0,
            _ => {
                // A whole little-endian u32 (offsets / sizes / indices).
                if pos + 4 <= img.len() {
                    let v = match rng.below(4) {
                        0 => rng.below(img.len() as u64 + 8) as u32,
                        1 => u32::MAX - rng.below(3) as u32,
                        2 => 0x7FFF_FFFF - rng.below(3) as u32,
                        _ => rng.next() as u32,
                    };
                    put32(&mut img, pos, v);
                }
            }
        }
    }
    img
}

#[test]
fn synthetic_mutants_identical() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
    let base = build_dex(0, &[]);
    let map_off = u32::from_le_bytes(base[HEADER_MAP_OFF..HEADER_MAP_OFF + 4].try_into().unwrap()) as usize;
    let zones = [(0, 112), (map_off, base.len()), (112, map_off)];
    let mut parsed = 0;
    for i in 0..4000 {
        let m = mutate(&base, &mut rng, &zones);
        parsed += compare(&m, &mut rng, i % 4 == 0, &format!("synthetic mutant {i}")) as usize;
    }
    eprintln!("synthetic mutants parsed: {parsed}/4000");
    assert!(parsed > 500);
}

#[test]
fn try_catch_leb128_identical() {
    // Code item tails: pad(2) + tries(8 each) + encoded_catch_handler_list.
    let mut rng = Rng(0x0BAD_CAFE_1234_5678);
    let mut parsed = 0;
    for i in 0..3000 {
        let tries = rng.below(3) as u16;
        let mut tail = vec![0u8; 2];
        for _ in 0..tries as usize * 8 {
            tail.push(rng.below(256) as u8);
        }
        // Handler list: size, then entries with random (s)leb bytes.
        let nh = rng.below(4);
        let rnd_leb = |t: &mut Vec<u8>, rng: &mut Rng| {
            let len = 1 + rng.below(6) as usize;
            for k in 0..len {
                let cont = k + 1 < len;
                let low = match rng.below(6) {
                    0 => 0x7F,
                    1 => 0x40,
                    2 => 0,
                    _ => rng.below(0x80) as u8,
                };
                t.push(low | if cont { 0x80 } else { 0 });
            }
        };
        tail.push(nh as u8);
        for _ in 0..nh {
            let sz = (rng.below(5) as i32 - 2) as i8;
            tail.push((sz as u8) & 0x7F);
            for _ in 0..sz.unsigned_abs() {
                rnd_leb(&mut tail, &mut rng);
                rnd_leb(&mut tail, &mut rng);
            }
            if sz <= 0 {
                rnd_leb(&mut tail, &mut rng);
            }
        }
        if rng.below(4) == 0 {
            let at = rng.below(tail.len() as u64) as usize;
            tail[at] = rng.next() as u8;
        }
        if rng.below(6) == 0 {
            tail.truncate(rng.below(tail.len() as u64) as usize);
        }
        let img = build_dex(tries, &tail);
        parsed += compare(&img, &mut rng, false, &format!("try/catch {i}")) as usize;
    }
    eprintln!("try/catch images parsed: {parsed}/3000");
    assert!(parsed > 200);
}

#[test]
fn fixture_mutants_identical() {
    skip_without_data!();
    let mut rng = Rng(0xFEED_FACE_0BAD_F00D);
    for (name, base) in fixtures().unwrap() {
        let big = base.len() > 100_000;
        let n = if big { 6 } else { 400 };
        let map_off = u32::from_le_bytes(base[HEADER_MAP_OFF..HEADER_MAP_OFF + 4].try_into().unwrap()) as usize;
        let code = U::parse(&base).map(|d| d.code_item_offsets().to_vec()).unwrap_or_default();
        let mut zones = vec![(0, 112), (map_off.min(base.len()), base.len())];
        for &c in code.iter().take(64) {
            zones.push((c as usize, c as usize + 16 + 64));
        }
        // String data / type lists live between the id tables and the map.
        zones.push((112, 112 + 256.min(base.len() - 112)));
        let mut parsed = 0;
        for i in 0..n {
            let m = mutate(&base, &mut rng, &zones);
            parsed += compare(&m, &mut rng, !big && i % 8 == 0, &format!("{name} mutant {i}")) as usize;
        }
        eprintln!("{name}: {parsed}/{n} mutants parsed");
    }
}
