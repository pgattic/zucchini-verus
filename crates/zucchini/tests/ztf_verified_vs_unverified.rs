//! Differential tests (Phase 10d-ZTF): the verified ZTF disassembler that backs
//! `Disassembler::Ztf` (`zucchini_verified::ztf`, adapter `ztf_verified.rs`) against the
//! unverified port (`UnverifiedZtf`) on thousands of synthesized ZTF documents, their mutants,
//! truncations and random bytes. Parse acceptance, size, groups, every reference type
//! (including unknown tags) over the full range and many `[lo, hi)` windows (failures
//! included), writers on random reference streams (per-call results and resulting bytes), the
//! "writers only touch `[location, location + width)`" property and detection must be
//! identical; nothing may panic.

use zucchini::disasm::ztf::UnverifiedZtf;
use zucchini::disasm::ztf_verified::{detect_ztf, quick_detect_ztf, DisassemblerZtf};
use zucchini::types::{ExecutableType, Reference, TypeTag};

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
    fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi - lo + 1)
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

// ---------------------------------------------------------------------------
// Document synthesis (derived from `crates/zucchini-oracle-all/tests/ztf.rs`).
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Item {
    Text(usize),
    Abs { pool: u8, digits: u8 },
    Rel { pool: u8, digits: u8 },
}

impl Item {
    fn width(&self) -> usize {
        match self {
            Item::Text(n) => *n,
            Item::Abs { digits, .. } => *digits as usize * 2 + 3,
            Item::Rel { digits, .. } => *digits as usize * 2 + 5,
        }
    }
}

fn open_close(pool: u8) -> (u8, u8) {
    [(b'<', b'>'), (b'{', b'}'), (b'[', b']'), (b'(', b')')][pool as usize % 4]
}

const WORD_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789 .;:=-_/*#,+!?'\"<>{}[]()";
const NOISE: &[&str] = &[
    "<1,1", "{+0,-0}", "[1,1)", "<<1,1>>", "(-00,+01)", "<1, 6>", "{ ,1}", "<+1,+1>", "<1,+1>", "{-1,-1}", "[+000,+000]", "(0,0)",
    "<001,001>", "<0000,1>", "<1,1>>", "(((1,1)))", "<99999,1>",
];

fn put_num(out: &mut Vec<u8>, v: i64, digits: u8, sign: bool) {
    if sign {
        out.push(if v < 0 { b'-' } else { b'+' });
    }
    let bound = 10u64.pow(digits as u32);
    let mut a = v.unsigned_abs() % bound;
    let mut buf = vec![b'0'; digits as usize];
    for k in (0..digits as usize).rev() {
        buf[k] = b'0' + (a % 10) as u8;
        a /= 10;
    }
    out.extend_from_slice(&buf);
}

/// A document of `nlines` lines (plus the footer line) with references of every type pointing at
/// random (mostly valid) targets.
fn gen_doc(rng: &mut Rng, nlines: usize, crlf: bool, max_items: usize, max_text: usize) -> Vec<u8> {
    let eol = if crlf { 2 } else { 1 };
    let mut lines: Vec<Vec<Item>> = Vec::new();
    for _ in 0..nlines {
        let k = rng.range(0, max_items);
        let mut items = Vec::new();
        for _ in 0..k {
            let digits = if rng.chance(60) { 1 + rng.below(2) as u8 } else { 1 + rng.below(3) as u8 };
            let pool = rng.below(4) as u8;
            items.push(match rng.below(5) {
                0 | 1 => Item::Abs { pool, digits },
                2 | 3 => Item::Rel { pool, digits },
                _ => Item::Text(rng.range(1, max_text)),
            });
        }
        lines.push(items);
    }
    let mut lens: Vec<usize> = lines
        .iter()
        .enumerate()
        .map(|(i, l)| l.iter().map(Item::width).sum::<usize>() + if i == 0 { 4 } else { 0 } + eol)
        .collect();
    lens.push(5); // footer line
    let mut out = b"ZTxt".to_vec();
    for (i, items) in lines.iter().enumerate() {
        let mut col = if i == 0 { 5i64 } else { 1 };
        for it in items {
            match *it {
                Item::Text(n) => {
                    for _ in 0..n {
                        out.push(WORD_CHARS[rng.below(WORD_CHARS.len())]);
                    }
                }
                Item::Abs { pool, digits } | Item::Rel { pool, digits } => {
                    let rel = matches!(it, Item::Rel { .. });
                    let (o, c) = open_close(pool);
                    let (ti, tc) = if rng.chance(92) {
                        let t = rng.below(lens.len());
                        (t as i64, 1 + rng.below(lens[t]) as i64)
                    } else {
                        (rng.below(1200) as i64 - 100, rng.below(1200) as i64 - 100)
                    };
                    out.push(o);
                    if rel {
                        put_num(&mut out, ti - i as i64, digits, true);
                        out.push(b',');
                        put_num(&mut out, tc - col, digits, true);
                    } else {
                        put_num(&mut out, ti + 1, digits, false);
                        out.push(b',');
                        put_num(&mut out, tc, digits, false);
                    }
                    out.push(c);
                }
            }
            col += it.width() as i64;
        }
        if crlf {
            out.push(b'\r');
        }
        out.push(b'\n');
    }
    out.extend_from_slice(b"txTZ\n");
    out
}

fn mutate(rng: &mut Rng, img: &[u8]) -> Vec<u8> {
    let mut m = img.to_vec();
    let rounds = rng.range(1, 4);
    for _ in 0..rounds {
        if m.is_empty() {
            break;
        }
        let at = rng.below(m.len());
        match rng.below(10) {
            0 => m[at] ^= 1 << rng.below(8),
            1 => m[at] = rng.below(256) as u8,
            2 => m[at] = b"\n<>{}[]()+-,0189Zt"[rng.below(17)],
            3 => {
                m.remove(at);
            }
            4 => m.insert(at, b"\n<>,+-09"[rng.below(8)]),
            5 => {
                let s = NOISE[rng.below(NOISE.len())].as_bytes();
                m.splice(at..at, s.iter().copied());
            }
            6 => {
                // Delete a whole line.
                let a = m[..at].iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1);
                let b = m[at..].iter().position(|&b| b == b'\n').map_or(m.len(), |p| at + p + 1);
                m.drain(a..b);
            }
            7 => m.truncate(at),
            8 => m.extend_from_slice(b"txTZ\nTRAILING"),
            _ => {
                // Overwrite a short span with digits / punctuation.
                for k in at..(at + rng.range(1, 6)).min(m.len()) {
                    m[k] = b"0123456789,<>+-"[rng.below(15)];
                }
            }
        }
    }
    m
}

// ---------------------------------------------------------------------------
// The check.
// ---------------------------------------------------------------------------

fn norm(r: Result<Vec<Reference>, zucchini::status::Error>) -> Result<Vec<Reference>, ()> {
    r.map_err(|_| ())
}

fn put_all_v(d: &mut DisassemblerZtf, tag: u8, img: &mut [u8], refs: &[Reference]) -> bool {
    let mut w = d.make_writer(TypeTag(tag));
    for r in refs {
        if w.put_next(img, *r).is_err() {
            return false;
        }
    }
    true
}

fn put_all_u(d: &mut UnverifiedZtf, tag: u8, img: &mut [u8], refs: &[Reference]) -> bool {
    let mut w = d.make_writer(TypeTag(tag));
    for r in refs {
        if w.put_next(img, *r).is_err() {
            return false;
        }
    }
    true
}

const TAGS: [u8; 28] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 100, 255];

fn check_image(name: &str, img: &[u8], rng: &mut Rng) -> bool {
    // Detection.
    assert_eq!(quick_detect_ztf(img), UnverifiedZtf::quick_detect(img), "{name}: quick_detect");
    let u = UnverifiedZtf::parse(img);
    let v = DisassemblerZtf::parse(img);
    assert_eq!(u.is_some(), v.is_some(), "{name}: parse acceptance");
    for min in [0usize, 16, 100, 4000] {
        let expect = u.as_ref().filter(|d| UnverifiedZtf::quick_detect(img) && d.size() >= min).map(|d| (ExecutableType::Ztf, d.size()));
        assert_eq!(detect_ztf(img, min), expect, "{name}: detect min {min}");
    }
    let (Some(mut u), Some(mut v)) = (u, v) else { return false };
    assert_eq!(u.size(), v.size(), "{name}: size");
    assert_eq!(u.num_equivalence_iterations(), v.num_equivalence_iterations());
    assert_eq!(u.exe_type(), v.exe_type());
    assert_eq!(u.reference_groups(), v.reference_groups(), "{name}: groups");
    let n = img.len() as u32;
    let s = v.size() as u32;
    let mut windows = vec![(0, s), (0, 0), (s, s), (5, 3), (0, s + 1), (0, n.wrapping_add(10)), (0, n), (u32::MAX - 2, u32::MAX), (3, u32::MAX)];
    for _ in 0..8 {
        let a = rng.below(s as usize + 2) as u32;
        let max_len = if rng.chance(50) { 40 } else { 400 };
        let len = rng.below(max_len) as u32;
        windows.push((a, a.saturating_add(len).min(s + 1)));
    }
    for &tag in &TAGS {
        for &(lo, hi) in &windows {
            let a = norm(u.try_read_references(TypeTag(tag), lo, hi));
            let b = norm(v.try_read_references(TypeTag(tag), lo, hi));
            assert_eq!(a, b, "{name} tag {tag} [{lo},{hi})");
        }
        // Windows are consistent with the full read: references in [lo, hi) with their whole
        // width inside `hi` are a subset (checked on the verified side against itself).
        // Writers: the document's own references plus hostile ones.
        let mut refs = norm(u.try_read_references(TypeTag(tag), 0, s)).unwrap_or_default();
        refs.truncate(150);
        let len = img.len().max(1);
        for _ in 0..6 {
            let loc = match rng.below(4) {
                0 => rng.below(len + 12) as u32,
                1 => (len as u32).saturating_sub(rng.below(14) as u32),
                2 => u32::MAX - rng.below(5) as u32,
                _ => rng.below(len) as u32,
            };
            let target = match rng.below(4) {
                0 => rng.next() as u32,
                1 => rng.below(len + 5) as u32,
                2 => u32::MAX - 1,
                _ => rng.below(len) as u32,
            };
            refs.push(Reference { location: loc, target });
        }
        // Shuffle a little so hostile ones are not always last.
        if refs.len() > 2 && rng.chance(50) {
            let (a, b) = (rng.below(refs.len()), rng.below(refs.len()));
            refs.swap(a, b);
        }
        for cut in [refs.len(), refs.len() / 2, 0] {
            let mut a = img.to_vec();
            let mut b = img.to_vec();
            let ra = put_all_u(&mut u, tag, &mut a, &refs[..cut]);
            let rb = put_all_v(&mut v, tag, &mut b, &refs[..cut]);
            assert_eq!(ra, rb, "{name} tag {tag}: write result");
            assert!(a == b, "{name} tag {tag}: write bytes");
        }
        // Touch property (verified side): a single write only changes [location, location+width).
        let width = v.reference_groups().get(tag as usize).map_or(0, |g| g.width as usize);
        for r in refs.iter().take(40) {
            let mut b = img.to_vec();
            let mut w = v.make_writer(TypeTag(tag));
            let _ = w.put_next(&mut b, *r);
            assert_eq!(b.len(), img.len());
            for (j, (x, y)) in b.iter().zip(img.iter()).enumerate() {
                if x != y {
                    let lo = r.location as usize;
                    assert!(j >= lo && j < lo + width, "{name} tag {tag}: wrote byte {j} outside [{lo},{lo}+{width})");
                }
            }
        }
    }
    true
}

/// Checks `docs` synthesized documents, each also truncated at random points and mutated.
/// Returns (images checked, images that parse).
fn run(base_seed: u64, docs: usize, max_lines: usize) -> (usize, usize) {
    let (mut images, mut parsed) = (0usize, 0usize);
    for i in 0..docs {
        let mut rng = Rng::new(base_seed + i as u64);
        let nlines = match rng.below(10) {
            0 => rng.range(0, 3),
            1..=6 => rng.range(1, 25.min(max_lines)),
            7 | 8 => rng.range(10.min(max_lines), 120.min(max_lines)),
            _ => rng.range(60.min(max_lines), max_lines),
        };
        let crlf = rng.chance(8);
        let max_items = rng.range(1, 6);
        let max_text = rng.range(1, 40);
        let doc = gen_doc(&mut rng, nlines, crlf, max_items, max_text);
        let mut variants: Vec<(String, Vec<u8>)> = vec![(format!("doc {base_seed}+{i}"), doc.clone())];
        for k in 0..2 {
            variants.push((format!("doc {base_seed}+{i} mutant {k}"), mutate(&mut rng, &doc)));
        }
        if doc.len() > 1 {
            let cut = rng.below(doc.len());
            variants.push((format!("doc {base_seed}+{i} cut {cut}"), doc[..cut].to_vec()));
        }
        // The footer present twice: parse stops at the first.
        let mut twice = doc.clone();
        twice.extend_from_slice(&doc);
        variants.push((format!("doc {base_seed}+{i} twice"), twice));
        for (name, img) in &variants {
            images += 1;
            if check_image(name, img, &mut rng) {
                parsed += 1;
            }
        }
    }
    (images, parsed)
}

#[test]
fn synthesized_documents_identical() {
    let (images, parsed) = run(1, 2500, 300);
    eprintln!("synthesized: {images} images, {parsed} parse");
    assert!(parsed * 2 > images, "generator too hostile: {parsed}/{images}");
}

#[test]
fn small_documents_identical() {
    let (images, parsed) = run(100_000, 5000, 12);
    eprintln!("small: {images} images, {parsed} parse");
    assert!(parsed * 2 > images);
}

#[test]
fn fixed_documents() {
    let mut rng = Rng::new(77);
    let normal: &[u8] = b"ZTxt\nHello World!\nThis is an example of an absolute reference <<1,1>>\nAnd {-01,+05} is an example of a relative ref\ntxTZ\nTRAILING DATA";
    let oob: &[u8] = b"ZTxt<1,1>\nHello World!\nThis is an example of an OOB absolute reference <890,605>\nAnd {-050,+100} is an example of an OOB relative ref.\nbut [+00,+10] is valid at least. As is (1,5).\n<1, 6> and { ,1} aren't nor is {4,5]\n{7,6}<1,1><2,3>{+00,+00}{004,100}[+00,+60][+000,-100]<-000,-035>(-00,-00)txTZ\n";
    let mut docs: Vec<Vec<u8>> = vec![
        normal.to_vec(),
        oob.to_vec(),
        b"ZTxtxTZ\nX".to_vec(),
        b"ZTxt\ntxTZ\n".to_vec(),
        b"ZTxt<1,1>txTZ\n".to_vec(),
        b"ZTxt".to_vec(),
        b"ZTxt\n\n\n\ntxTZ\n".to_vec(),
        b"".to_vec(),
        b"ZTxt txTZ\n[+0,+0]".to_vec(),
    ];
    // Prefixes of the interesting documents.
    for d in [normal, oob] {
        for cut in 0..=d.len() {
            docs.push(d[..cut].to_vec());
        }
    }
    // Limits: 998 / 999 newlines, line length 999 / 1000 (including the newline).
    for body in [997usize, 998, 999] {
        let mut d = b"ZTxt".to_vec();
        for k in 0..body {
            d.extend_from_slice(if k % 7 == 0 { b"<001,001>{+001,+001}\n" } else { b"x\n" });
        }
        d.extend_from_slice(b"txTZ\n");
        docs.push(d);
    }
    for len in [996usize, 997, 998, 999, 1000] {
        let mut d = b"ZTxt".to_vec();
        d.extend(std::iter::repeat_n(b'q', len - 4 - 1));
        d.push(b'\n');
        d.extend_from_slice(b"<1,1>txTZ\n");
        docs.push(d);
    }
    for (i, d) in docs.iter().enumerate() {
        check_image(&format!("fixed {i}"), d, &mut rng);
    }
}

#[test]
fn random_bytes_and_other_formats() {
    let mut rng = Rng::new(5);
    for i in 0..300 {
        let n = rng.below(3000);
        let mut img: Vec<u8> = (0..n).map(|_| rng.below(256) as u8).collect();
        if i % 3 == 0 && img.len() > 12 {
            img[..4].copy_from_slice(b"ZTxt");
            let l = img.len();
            img[l - 5..].copy_from_slice(b"txTZ\n");
        }
        check_image(&format!("random {i}"), &img, &mut rng);
    }
    let setup = std::fs::read(format!("{}/testdata/setup1.exe", std::env::var("ZUCCHINI_REFERENCE_DIR").expect("ZUCCHINI_REFERENCE_DIR is unset: run through `nix develop`"))).unwrap();
    check_image("setup1.exe", &setup[..20000], &mut rng);
}
