//! Hostile-image self-checks of every verified disassembler through the
//! `Disassembler` adapter: mutated and truncated PE / ELF / ZTF images, plus a
//! DEX section (synthetic image, fixtures, zone-targeted mutants, try/catch and
//! LEB128 code items). They replace the former comparisons against the
//! unverified ports (the C++ oracle tests compare the verified code with C++ on
//! real files and on hostile patches). Checked: nothing panics, `size()` is
//! within the image, every reference read lies inside the image, windowed reads
//! and writers are total, a writer only changes the body of the reference it
//! writes, and (pristine images) writing back every read reference is the
//! identity.

use zucchini::disasm::Disassembler;
use zucchini::types::{ExecutableType, Reference, TypeTag};
use zucchini_verified::dex::{
    HEADER_FILE_SIZE, HEADER_MAP_OFF, TYPE_ANNOTATION_SET_ITEM, TYPE_ANNOTATIONS_DIRECTORY_ITEM, TYPE_CLASS_DEF_ITEM,
    TYPE_CODE_ITEM, TYPE_FIELD_ID_ITEM, TYPE_METHOD_HANDLE_ITEM, TYPE_METHOD_ID_ITEM, TYPE_PROTO_ID_ITEM,
    TYPE_STRING_ID_ITEM, TYPE_TYPE_ID_ITEM, TYPE_TYPE_LIST,
};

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

const ALL_TYPES: [ExecutableType; 8] = [
    ExecutableType::Win32X86,
    ExecutableType::Win32X64,
    ExecutableType::ElfX86,
    ExecutableType::ElfX64,
    ExecutableType::ElfAArch32,
    ExecutableType::ElfAArch64,
    ExecutableType::Dex,
    ExecutableType::Ztf,
];

fn mutate(rng: &mut Rng, image: &[u8]) -> Vec<u8> {
    let mut v = image.to_vec();
    for _ in 0..1 + rng.below(6) {
        let pos = if rng.below(2) == 0 { rng.below(v.len().min(0x400) as u64) } else { rng.below(v.len() as u64) } as usize;
        match rng.below(4) {
            0 => v[pos] ^= 1 << rng.below(8),
            1 => v[pos] = rng.next() as u8,
            2 => v[pos] = 0xFF,
            _ => v[pos] = 0,
        }
    }
    if rng.below(4) == 0 {
        let cut = rng.below(v.len() as u64 + 1) as usize;
        v.truncate(cut.max(1));
    }
    v
}

/// Exercises `image` as `t`; returns whether it parsed.
fn exercise(rng: &mut Rng, image: &[u8], t: ExecutableType, pristine: bool) -> bool {
    let Some(mut d) = Disassembler::make(image, t) else { return false };
    let size = d.size();
    assert!(size <= image.len());
    let img = &image[..size];
    for g in d.reference_groups() {
        let width = g.width as usize;
        let Ok(all) = d.try_read_references(g.type_tag, 0, size as u32) else { continue };
        for r in &all {
            assert!(r.location as usize + width <= size, "reference body out of bounds ({t:?})");
        }
        for _ in 0..6 {
            let lo = rng.below(size as u64 + 1) as u32;
            let hi = lo + rng.below(size as u64 + 1 - lo as u64) as u32;
            let _ = d.try_read_references(g.type_tag, lo, hi);
        }
        let mut copy = img.to_vec();
        let mut w = d.make_writer(g.type_tag);
        for r in &all {
            let _ = w.put_next(&mut copy, Reference { location: r.location, target: r.target });
        }
        for (i, (a, b)) in copy.iter().zip(img).enumerate() {
            if a != b {
                assert!(
                    all.iter().any(|r| (r.location as usize) <= i && i < r.location as usize + width),
                    "{t:?}: byte {i:#x} changed outside any reference"
                );
            }
        }
        if pristine {
            assert!(copy == img, "{t:?}: writing back the read references changed the image");
        }
        let mut w = d.make_writer(g.type_tag);
        let mut junk = img.to_vec();
        let _ = w.put_next(&mut junk, Reference { location: size as u32, target: 0 });
        let _ = w.put_next(&mut junk, Reference { location: u32::MAX, target: u32::MAX });
    }
    // Unknown tags are handled.
    let _ = d.try_read_references(TypeTag(200), 0, size as u32);
    true
}

fn read_env(var: &str, rel: &str) -> Option<Vec<u8>> {
    let root = std::env::var(var).ok()?;
    let p = format!("{root}/{rel}");
    Some(std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}")))
}

fn run(name: &str, image: &[u8], rounds: usize, seed: u64) {
    let mut rng = Rng(seed);
    let mut native = None;
    for t in ALL_TYPES {
        if exercise(&mut rng, image, t, true) {
            native = Some(t);
        }
    }
    let t = native.unwrap_or_else(|| panic!("{name}: parsed as no type"));
    let mut parsed = 0;
    for _ in 0..rounds {
        let m = mutate(&mut rng, image);
        for ty in [t, ALL_TYPES[rng.below(8) as usize]] {
            if exercise(&mut rng, &m, ty, false) {
                parsed += 1;
            }
        }
    }
    assert!(parsed > 0, "{name}: no mutant parsed");
    // Every truncation point inside the headers.
    for c in 0..image.len().min(0x300) {
        exercise(&mut rng, &image[..c], t, false);
    }
}

#[test]
fn pe_images() {
    let root = std::env::var("ZUCCHINI_REFERENCE_DIR").expect("run through `nix develop`");
    for f in ["setup1.exe", "chrome64_1.exe"] {
        let image = std::fs::read(format!("{root}/testdata/{f}")).unwrap();
        run(f, &image, 150, 0xA11CE);
    }
}

#[test]
fn elf_images() {
    for (rel, seed) in [
        ("i686/gnused/bin/sed", 1u64),
        ("x86_64/hello/bin/hello", 2),
        ("armv7l/gnused/bin/sed", 3),
        ("aarch64/hello/bin/hello", 4),
    ] {
        let Some(image) = read_env("ZUCCHINI_ELF_TESTDATA", rel) else {
            eprintln!("ZUCCHINI_ELF_TESTDATA is unset: skipping");
            return;
        };
        run(rel, &image, 120, seed);
    }
}

#[test]
fn ztf_documents() {
    let docs: [&[u8]; 3] = [
        b"ZTxt\nHello World!\nThis is an example of an absolute reference <<1,1>>\nAnd {-01,+05} is an example of a relative ref\ntxTZ\nTRAILING DATA",
        b"ZTxt<1,1>\nHello World!\nbut [+00,+10] is valid at least. As is (1,5).\n{7,6}<1,1><2,3>{+00,+00}{004,100}[+00,+60]<-000,-035>(-00,-00)txTZ\n",
        b"ZTxt\n<1,1>\n{+01,+01}\ntxTZ\n",
    ];
    for (i, d) in docs.iter().enumerate() {
        run(&format!("ztf{i}"), d, 3000, 0x2F + i as u64);
    }
}

// ---------------------------------------------------------------------------
// DEX: synthetic image, fixtures, zone-targeted mutants, try/catch / LEB128.
// ---------------------------------------------------------------------------

const TYPE_HEADER_ITEM: u16 = 0x0000;
const TYPE_MAP_LIST: u16 = 0x1000;
const TYPE_STRING_DATA_ITEM: u16 = 0x2002;

fn dex_fixtures() -> Option<Vec<(String, Vec<u8>)>> {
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

/// Flips / rewrites bytes of `base`; `zones` are `(lo, hi)` ranges to favour.
fn dex_mutate(base: &[u8], rng: &mut Rng, zones: &[(usize, usize)]) -> Vec<u8> {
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

/// Verified-only checks of one DEX image: the generic `exercise` properties
/// (`pristine` adds the write-back identity), detection agreeing with parsing,
/// and writers fed random (out of range / extreme) streams touching only
/// `[location, location + width)`. Returns whether it parsed.
fn dex_check(image: &[u8], rng: &mut Rng, thorough: bool, pristine: bool, what: &str) -> bool {
    use zucchini::disasm::dex_verified::{detect_dex, quick_detect_dex, DisassemblerDex};
    let parsed = exercise(rng, image, ExecutableType::Dex, pristine);
    let Some(mut d) = DisassemblerDex::parse(image) else {
        assert!(!parsed, "{what}");
        return false;
    };
    assert!(parsed, "{what}");
    assert!(quick_detect_dex(image), "{what}: parsed but quick_detect rejects");
    let n = d.size();
    if n >= 16 {
        assert_eq!(detect_dex(image, 16).map(|(_, s)| s), Some(n), "{what}: detect");
    }
    for &c in d.code_item_offsets() {
        assert!((c as usize) < n, "{what}: code item offset out of bounds");
    }
    let nu = n as u32;
    let groups = d.reference_groups();
    let mut full: Vec<Vec<Reference>> = Vec::new();
    for g in &groups {
        full.push(d.try_read_references(g.type_tag, 0, nu).expect("known tag reads"));
        for (lo, hi) in [(0, u32::MAX), (nu, nu), (5, 3), (nu + 1, nu + 9), (u32::MAX, u32::MAX)] {
            let _ = d.try_read_references(g.type_tag, lo, hi);
        }
        // Windows around a real reference: sub-windows only yield references of the full read.
        if let Some(r) = full.last().unwrap().first().copied() {
            let w = g.width;
            for (lo, hi) in [(r.location, r.location + w), (r.location + 1, nu), (0, r.location + 1), (r.location.wrapping_sub(1), r.location + w + 1)] {
                if let Ok(sub) = d.try_read_references(g.type_tag, lo, hi) {
                    for s in &sub {
                        assert!(s.location >= lo && s.location < hi.max(lo), "{what}: window [{lo},{hi}) yielded {s:?}");
                    }
                }
            }
        }
    }
    for tag in [42u8, 43, 100, 255] {
        assert!(d.try_read_references(TypeTag(tag), 0, nu).is_err(), "{what}: unknown tag {tag}");
    }
    let nstream = if thorough { 6 } else { 2 };
    for (gi, g) in groups.iter().enumerate() {
        let w = g.width as u64;
        for _ in 0..nstream {
            let mut b = image[..n].to_vec();
            let mut wr = d.make_writer(g.type_tag);
            for _ in 0..1 + rng.below(8) {
                let loc = match rng.below(8) {
                    0 => (nu as u64).saturating_sub(rng.below(6)) as u32,
                    1 => nu.wrapping_add(rng.below(4) as u32),
                    2 => u32::MAX - rng.below(4) as u32,
                    3 if !full[gi].is_empty() => full[gi][rng.below(full[gi].len() as u64) as usize].location,
                    _ => rng.below(nu as u64) as u32,
                };
                let target = match rng.below(8) {
                    0 => rng.next() as u32,
                    1 => u32::MAX - rng.below(3) as u32,
                    2 if !full[gi].is_empty() => full[gi][rng.below(full[gi].len() as u64) as usize].target,
                    3 => loc.wrapping_add((rng.below(600) as u32).wrapping_sub(300)) & !1,
                    4 => rng.below(nu as u64 + 100) as u32,
                    _ => rng.below(nu as u64) as u32,
                };
                let before = b.clone();
                let _ = wr.put_next(&mut b, Reference { location: loc, target });
                assert_eq!(b.len(), before.len());
                for (i, (x, y)) in before.iter().zip(b.iter()).enumerate() {
                    if x != y {
                        assert!(
                            (i as u64) >= loc as u64 && (i as u64) < loc as u64 + w,
                            "{what}: writer tag {} wrote outside the frame at {i} for loc {loc}",
                            g.type_tag.0
                        );
                    }
                }
            }
        }
    }
    true
}

#[test]
fn dex_synthetic() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    let img = build_dex(0, &[]);
    assert!(dex_check(&img, &mut rng, true, true, "synthetic"));
}

#[test]
fn dex_fixtures_pristine() {
    let Some(fx) = dex_fixtures() else {
        eprintln!("ZUCCHINI_DEX_TESTDATA is unset: skipping");
        return;
    };
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut cases = 0;
    for (name, data) in fx {
        assert!(dex_check(&data, &mut rng, name.starts_with("smali"), true, &name), "{name} must parse");
        // Trailing bytes: parse shrinks to file_size (the write-back identity is on the shrunk image).
        let mut padded = data.clone();
        padded.extend_from_slice(&[0xAA; 7]);
        assert!(dex_check(&padded, &mut rng, false, true, &format!("{name} +7")));
        cases += 2;
    }
    eprintln!("dex fixtures: {cases} cases");
}

#[test]
fn dex_truncations() {
    let mut rng = Rng(7);
    let img = build_dex(0, &[]);
    let mut parsed = 0;
    let mut cases = 0;
    for len in 0..=img.len() {
        parsed += dex_check(&img[..len], &mut rng, false, false, &format!("synthetic[..{len}]")) as usize;
        cases += 1;
    }
    assert!(parsed >= 1);
    if let Some(fx) = dex_fixtures() {
        for (name, data) in fx {
            if !name.starts_with("smali") {
                continue;
            }
            // Every prefix of the small fixtures: parse / detect / size only.
            for len in 0..=data.len() {
                let _ = Disassembler::make(&data[..len], ExecutableType::Dex).map(|d| assert!(d.size() <= len));
                cases += 1;
            }
            // Prefixes with the file_size field patched so that they still parse.
            for _ in 0..40 {
                let len = 112 + rng.below(data.len() as u64 - 112) as usize;
                let mut p = data[..len].to_vec();
                put32(&mut p, HEADER_FILE_SIZE, len as u32);
                dex_check(&p, &mut rng, false, false, &format!("{name}[..{len}] patched"));
                cases += 1;
            }
        }
    } else {
        eprintln!("ZUCCHINI_DEX_TESTDATA is unset: skipping fixture truncations");
    }
    eprintln!("dex truncations: {cases} cases, {parsed} synthetic prefixes parsed");
}

#[test]
fn dex_synthetic_mutants() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
    let base = build_dex(0, &[]);
    let map_off = u32::from_le_bytes(base[HEADER_MAP_OFF..HEADER_MAP_OFF + 4].try_into().unwrap()) as usize;
    let zones = [(0, 112), (map_off, base.len()), (112, map_off)];
    let mut parsed = 0;
    for i in 0..4000 {
        let m = dex_mutate(&base, &mut rng, &zones);
        parsed += dex_check(&m, &mut rng, i % 4 == 0, false, &format!("synthetic mutant {i}")) as usize;
    }
    eprintln!("dex synthetic mutants parsed: {parsed}/4000");
    assert!(parsed > 500);
}

#[test]
fn dex_try_catch_leb128() {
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
        parsed += dex_check(&img, &mut rng, false, false, &format!("try/catch {i}")) as usize;
    }
    eprintln!("dex try/catch images parsed: {parsed}/3000");
    assert!(parsed > 200);
}

#[test]
fn dex_fixture_mutants() {
    let Some(fx) = dex_fixtures() else {
        eprintln!("ZUCCHINI_DEX_TESTDATA is unset: skipping");
        return;
    };
    let mut rng = Rng(0xFEED_FACE_0BAD_F00D);
    for (name, base) in fx {
        let big = base.len() > 100_000;
        let n = if big { 6 } else { 400 };
        let map_off = u32::from_le_bytes(base[HEADER_MAP_OFF..HEADER_MAP_OFF + 4].try_into().unwrap()) as usize;
        let code = zucchini::disasm::dex_verified::DisassemblerDex::parse(&base)
            .map(|d| d.code_item_offsets().to_vec())
            .unwrap_or_default();
        let mut zones = vec![(0, 112), (map_off.min(base.len()), base.len())];
        for &c in code.iter().take(64) {
            zones.push((c as usize, c as usize + 16 + 64));
        }
        // String data / type lists live between the id tables and the map.
        zones.push((112, 112 + 256.min(base.len() - 112)));
        let mut parsed = 0;
        for i in 0..n {
            let m = dex_mutate(&base, &mut rng, &zones);
            parsed += dex_check(&m, &mut rng, !big && i % 8 == 0, false, &format!("{name} mutant {i}")) as usize;
        }
        eprintln!("{name}: {parsed}/{n} mutants parsed");
    }
}
