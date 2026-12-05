//! Stage 10b/10d oracle tests for ZTF: Rust port (formats.ztf on) vs all-formats C++ (`zucchini-sys-all`).
//!
//! Since 10d the verified dispatcher knows ZTF: `zucchini::apply` (verified) applies C++- and
//! Rust-generated ZTF patches and `generate_patch_with` (certified) no longer falls back to a raw
//! patch. The ZTF documents are synthesized (see `Doc`): lines of text with absolute / relative
//! references of every pool and digit count, mutated between old and new by editing text,
//! inserting / deleting lines (so references shift), retargeting and retyping references.

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use zucchini::disasm::ztf::{NUM_TYPES, UnverifiedZtf as DisassemblerZtf};
use zucchini::patch::reader::EnsemblePatchReader;
use zucchini::types::ExecutableType;
use zucchini::{Formats, GenerateOptions, apply_unverified, generate_patch_with_uncertified};
use zucchini_oracle_all::{cpp_apply, cpp_generate};

const ZTF: GenerateOptions = GenerateOptions { raw: false, imposed_matches: None, start_scan_at: None, formats: Formats { dex: false, ztf: true } };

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
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.below(256) as u8).collect()
    }
}

fn testdata(name: &str) -> Vec<u8> {
    let p = format!("{}/testdata/{name}", std::env::var("ZUCCHINI_REFERENCE_DIR").expect("ZUCCHINI_REFERENCE_DIR is unset: run through `nix develop`"));
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn elf_file(rel: &str) -> Option<Vec<u8>> {
    let root = std::env::var("ZUCCHINI_ELF_TESTDATA").ok()?;
    let p = format!("{root}/{rel}");
    Some(std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}")))
}

// ---------------------------------------------------------------------------
// Synthesized ZTF documents.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Tok {
    Text(Vec<u8>),
    /// Absolute reference to a line (by id) and a 1-based column.
    Abs { pool: u8, digits: u8, line: u32, col: u16 },
    /// Relative reference to a line (by id) and a 1-based column.
    Rel { pool: u8, digits: u8, line: u32, col: u16 },
}

#[derive(Clone, Debug)]
struct Line {
    id: u32,
    toks: Vec<Tok>,
}

#[derive(Clone, Debug)]
struct Doc {
    lines: Vec<Line>,
    next_id: u32,
    /// Lines end with "\r\n" (not valid ZTF text, but a legal image).
    crlf: bool,
}

const FOOTER_ID: u32 = u32::MAX;

fn open_close(pool: u8) -> (u8, u8) {
    [(b'<', b'>'), (b'{', b'}'), (b'[', b']'), (b'(', b')')][pool as usize % 4]
}

impl Tok {
    fn width(&self) -> usize {
        match self {
            Tok::Text(t) => t.len(),
            Tok::Abs { digits, .. } => *digits as usize * 2 + 3,
            Tok::Rel { digits, .. } => *digits as usize * 2 + 5,
        }
    }
}

fn put_num(out: &mut Vec<u8>, v: i32, digits: u8, sign: bool) {
    if sign {
        out.push(if v < 0 { b'-' } else { b'+' });
    }
    let bound = 10u32.pow(digits as u32);
    let mut a = v.unsigned_abs() % bound;
    let mut buf = vec![b'0'; digits as usize];
    for k in (0..digits as usize).rev() {
        buf[k] = b'0' + (a % 10) as u8;
        a /= 10;
    }
    out.extend_from_slice(&buf);
}

impl Doc {
    fn eol(&self) -> usize {
        if self.crlf { 2 } else { 1 }
    }

    /// Renders "ZTxt" + lines + "txTZ\n".
    fn render(&self) -> Vec<u8> {
        let eol = self.eol();
        // Layout: starts of every line (including the footer line), column offset of line 1 is 4.
        let mut starts = Vec::new();
        let mut lens = Vec::new();
        let mut pos = 0usize;
        for (i, l) in self.lines.iter().enumerate() {
            let w: usize = l.toks.iter().map(Tok::width).sum::<usize>() + if i == 0 { 4 } else { 0 } + eol;
            starts.push(pos);
            lens.push(w);
            pos += w;
        }
        starts.push(pos);
        lens.push(5);
        let n = self.lines.len();
        let find = |id: u32| self.lines.iter().position(|l| l.id == id).unwrap_or(if id == FOOTER_ID { n } else { id as usize % (n + 1) });

        let mut out = b"ZTxt".to_vec();
        for (i, l) in self.lines.iter().enumerate() {
            let mut col = if i == 0 { 5 } else { 1 };
            for t in &l.toks {
                match t {
                    Tok::Text(b) => out.extend_from_slice(b),
                    Tok::Abs { pool, digits, line, col: c } => {
                        let (o, cl) = open_close(*pool);
                        let ti = find(*line);
                        let tc = (*c as usize).clamp(1, lens[ti]);
                        out.push(o);
                        put_num(&mut out, ti as i32 + 1, *digits, false);
                        out.push(b',');
                        put_num(&mut out, tc as i32, *digits, false);
                        out.push(cl);
                    }
                    Tok::Rel { pool, digits, line, col: c } => {
                        let (o, cl) = open_close(*pool);
                        let ti = find(*line);
                        let tc = (*c as usize).clamp(1, lens[ti]);
                        out.push(o);
                        put_num(&mut out, ti as i32 - i as i32, *digits, true);
                        out.push(b',');
                        put_num(&mut out, tc as i32 - col as i32, *digits, true);
                        out.push(cl);
                    }
                }
                col += t.width();
            }
            if self.crlf {
                out.push(b'\r');
            }
            out.push(b'\n');
        }
        out.extend_from_slice(b"txTZ\n");
        out
    }
}

const WORD_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789 .;:=-_/*#,+!?'\"";
const NOISE: &[&str] = &[
    "<1,1", "{+0,-0}", "[1,1)", "<<1,1>>", "(-00,+01)", "<1, 6>", "{ ,1}", "<+1,+1>", "<1,+1>", "{-1,-1}", "[+000,+000]", "(0,0)",
    "<001,001>", "<0000,1>", "<1,1>>", "(((1,1)))", "<99999,1>",
];

fn rand_text(rng: &mut Rng, max: usize) -> Vec<u8> {
    let n = rng.range(1, max);
    (0..n).map(|_| WORD_CHARS[rng.below(WORD_CHARS.len())]).collect()
}

fn rand_ref_tok(rng: &mut Rng, nlines: usize, first_id: u32, ids: u32) -> Tok {
    let digits = if rng.chance(75) {
        match nlines {
            0..=8 => 1,
            9..=98 => 2,
            _ => 3,
        }
        .max(rng.range(1, 3).min(if rng.chance(30) { 3 } else { 1 }))
        .min(3) as u8
    } else {
        rng.range(1, 3) as u8
    };
    let pool = rng.below(4) as u8;
    let line = if rng.chance(3) { FOOTER_ID } else { first_id + rng.below(ids as usize) as u32 };
    let col = rng.range(1, 60) as u16;
    if rng.chance(50) { Tok::Abs { pool, digits, line, col } } else { Tok::Rel { pool, digits, line, col } }
}

fn rand_line(rng: &mut Rng, id: u32, nlines: usize, ref_pct: usize, noise: bool) -> Line {
    let mut toks = Vec::new();
    for _ in 0..rng.range(0, 6) {
        if rng.chance(ref_pct) {
            toks.push(rand_ref_tok(rng, nlines, 0, nlines as u32));
        } else if noise && rng.chance(25) {
            toks.push(Tok::Text(NOISE[rng.below(NOISE.len())].as_bytes().to_vec()));
        } else {
            toks.push(Tok::Text(rand_text(rng, 14)));
        }
    }
    Line { id, toks }
}

fn rand_doc(rng: &mut Rng, nlines: usize, ref_pct: usize, noise: bool, crlf: bool) -> Doc {
    let lines = (0..nlines).map(|i| rand_line(rng, i as u32, nlines, ref_pct, noise)).collect();
    Doc { lines, next_id: nlines as u32, crlf }
}

/// Edits `doc` the way a revision of a text would: text edits, line insertions / deletions,
/// retargeted and retyped references.
fn mutate(doc: &Doc, rng: &mut Rng, intensity: usize) -> Doc {
    let mut d = doc.clone();
    let n0 = d.lines.len();
    // Text edits.
    for l in d.lines.iter_mut() {
        if !rng.chance(intensity) {
            continue;
        }
        let nt = l.toks.len();
        match rng.below(5) {
            0 if nt > 0 => {
                let k = rng.below(nt);
                if let Tok::Text(t) = &mut l.toks[k] {
                    *t = rand_text(rng, 14);
                }
            }
            1 if nt > 0 => {
                l.toks.remove(rng.below(nt));
            }
            2 => l.toks.insert(rng.below(nt + 1), Tok::Text(rand_text(rng, 10))),
            3 if nt > 0 => {
                let k = rng.below(nt);
                match &mut l.toks[k] {
                    Tok::Abs { line, col, .. } | Tok::Rel { line, col, .. } => {
                        *line = rng.below(n0.max(1)) as u32;
                        *col = rng.range(1, 60) as u16;
                    }
                    Tok::Text(_) => {}
                }
            }
            _ if nt > 0 => {
                let k = rng.below(nt);
                match &mut l.toks[k] {
                    Tok::Abs { pool, digits, .. } | Tok::Rel { pool, digits, .. } => {
                        *pool = rng.below(4) as u8;
                        *digits = rng.range(1, 3) as u8;
                    }
                    Tok::Text(_) => {}
                }
            }
            _ => {}
        }
    }
    // Deletions.
    for _ in 0..rng.below(1 + n0 * intensity / 300) {
        if d.lines.len() > 2 {
            d.lines.remove(rng.below(d.lines.len()));
        }
    }
    // Insertions.
    for _ in 0..rng.below(1 + n0 * intensity / 300) {
        if d.lines.len() < 900 {
            let id = d.next_id;
            d.next_id += 1;
            let mut l = rand_line(rng, id, d.lines.len(), 30, false);
            for t in l.toks.iter_mut() {
                if let Tok::Abs { line, .. } | Tok::Rel { line, .. } = t {
                    *line = rng.below(n0.max(1)) as u32;
                }
            }
            d.lines.insert(rng.below(d.lines.len() + 1), l);
        }
    }
    d
}

fn filler(rng: &mut Rng) -> Vec<u8> {
    let n = rng.range(0, 3000);
    match rng.below(3) {
        0 => rng.bytes(n),
        1 => vec![0u8; n],
        _ => (0..n).map(|_| WORD_CHARS[rng.below(WORD_CHARS.len())]).collect(),
    }
}

// ---------------------------------------------------------------------------
// Checking helpers.
// ---------------------------------------------------------------------------

fn ztf_elements(patch: &[u8]) -> usize {
    let r = EnsemblePatchReader::new(patch).unwrap();
    r.elements().iter().filter(|e| e.element_match().exe_type() == ExecutableType::Ztf).count()
}

/// Rust (ztf on) gen == all-on C++ gen; cross apply. Returns the number of ZTF elements.
fn check_pair(name: &str, old: &[u8], new: &[u8]) -> usize {
    let cpp = match cpp_generate(old, new, false) {
        Ok(p) => p,
        Err(e) => {
            // Empty files cannot be expressed in patch format 2.0 (C++ fails; the Rust port
            // returns an uncertified candidate, a pre-existing difference unrelated to ZTF).
            assert!(old.is_empty() || new.is_empty(), "{name}: C++ gen failed ({e})");
            return 0;
        }
    };
    let rust = generate_patch_with_uncertified(old, new, &ZTF).unwrap_or_else(|e| panic!("{name}: Rust gen failed: {e:?}"));
    if rust != cpp {
        std::fs::write("/tmp/ztf_old.bin", old).ok();
        std::fs::write("/tmp/ztf_new.bin", new).ok();
    }
    assert!(rust == cpp, "{name}: Rust patch differs from all-on C++ ({} vs {} bytes)", rust.len(), cpp.len());
    assert_eq!(cpp_apply(old, &rust).unwrap(), new, "{name}: C++ apply of Rust patch");
    assert_eq!(apply_unverified(old, &cpp).unwrap(), new, "{name}: Rust apply of C++ patch");
    let z = ztf_elements(&cpp);
    // The verified apply handles ZTF: C++-generated and Rust-generated patches.
    assert_eq!(zucchini::apply(old, &cpp).unwrap(), new, "{name}: verified apply of C++ patch");
    assert_eq!(zucchini::apply(old, &rust).unwrap(), new, "{name}: verified apply of Rust patch");
    // Certified generation does not fall back any more.
    let certified = zucchini::generate_patch_with(old, new, &ZTF).unwrap_or_else(|e| panic!("{name}: certified gen failed: {e:?}"));
    assert!(certified == rust, "{name}: certified patch differs from the uncertified candidate");
    z
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[test]
fn ztf_synthesized_pairs_identical() {
    let (mut total, mut with_ztf) = (0, 0);
    for seed in 0..220u64 {
        let mut rng = Rng::new(seed + 1);
        let nlines = match seed % 5 {
            0 => rng.range(3, 12),
            1 => rng.range(10, 100),
            2 => rng.range(60, 300),
            3 => rng.range(100, 700),
            _ => rng.range(5, 60),
        };
        let ref_pct = [10, 35, 60, 90][rng.below(4)];
        let (noise, crlf) = (rng.chance(40), rng.chance(10));
        let old = rand_doc(&mut rng, nlines, ref_pct, noise, crlf);
        let intensity = [3, 10, 30, 80][rng.below(4)];
        let new = mutate(&old, &mut rng, intensity);
        let (o, n) = (old.render(), new.render());
        assert!(DisassemblerZtf::parse(&o).is_some(), "seed {seed}: generated doc is not ZTF");
        total += 1;
        if check_pair(&format!("seed {seed} ({}->{} bytes)", o.len(), n.len()), &o, &n) > 0 {
            with_ztf += 1;
        }
    }
    eprintln!("ztf pairs: {total} pairs identical to C++, {with_ztf} contain a ZTF element");
    assert!(with_ztf * 10 >= total * 7, "too few pairs exercised the ZTF path: {with_ztf}/{total}");
}

#[test]
fn ztf_all_reference_types_present() {
    // A doc containing every pool x {abs, rel} x digits so each reader/writer runs on both sides.
    let mut rng = Rng::new(77);
    let mut lines = Vec::new();
    for i in 0..30u32 {
        let mut toks = vec![Tok::Text(b"x ".to_vec())];
        for t in 0..NUM_TYPES as u8 {
            let (pool, idx) = (t / 6, t % 6);
            let (digits, rel) = (idx % 3 + 1, idx >= 3);
            let line = rng.below(30) as u32;
            let col = rng.range(1, 30) as u16;
            toks.push(if rel { Tok::Rel { pool, digits, line, col } } else { Tok::Abs { pool, digits, line, col } });
            toks.push(Tok::Text(b" ".to_vec()));
        }
        lines.push(Line { id: i, toks });
    }
    let old = Doc { lines, next_id: 30, crlf: false };
    for seed in 0..10 {
        let new = mutate(&old, &mut Rng::new(seed + 500), 25);
        let (o, n) = (old.render(), new.render());
        assert!(check_pair(&format!("alltypes {seed}"), &o, &n) > 0);
    }
    // Every type is actually found by the Rust reader.
    let o = old.render();
    let mut d = DisassemblerZtf::parse(&o).unwrap();
    let sz = d.size() as u32;
    let mut seen = [0usize; NUM_TYPES];
    for (t, slot) in seen.iter_mut().enumerate() {
        *slot = d.read_references(zucchini::types::TypeTag(t as u8), 0, sz).len();
    }
    eprintln!("reference counts per type: {seen:?}");
    assert!(seen.iter().all(|&c| c > 0), "some reference type never read: {seen:?}");
}

#[test]
fn ztf_edge_documents() {
    let mut rng = Rng::new(4242);
    let doc = |rng: &mut Rng, n, crlf| rand_doc(rng, n, 50, true, crlf);

    // Identical.
    let d = doc(&mut rng, 40, false).render();
    check_pair("identical", &d, &d);

    // CRLF.
    let a = doc(&mut rng, 60, true);
    check_pair("crlf", &a.render(), &mutate(&a, &mut rng, 20).render());
    // LF -> CRLF conversion.
    let mut b = a.clone();
    b.crlf = false;
    check_pair("crlf->lf", &a.render(), &b.render());

    // Tiny documents (1-digit refs: up to 9 lines) and the smallest detectable ZTF.
    for n in [1, 2, 3, 8, 9, 10, 11] {
        let a = rand_doc(&mut rng, n, 70, false, false);
        let b = mutate(&a, &mut rng, 50);
        check_pair(&format!("tiny {n}"), &a.render(), &b.render());
    }
    check_pair("minimal", b"ZTxt1234567txTZ\n", b"ZTxt1234568txTZ\n");
    check_pair("below min size", b"ZTxt<1,1>txT\nZ\n", b"ZTxt<1,2>txT\nZ\n");

    // Digit boundaries: 99 and 100 and 998 lines.
    for n in [98, 99, 100, 101, 900, 997] {
        let a = rand_doc(&mut rng, n, 50, false, false);
        let b = mutate(&a, &mut rng, 8);
        let (o, nw) = (a.render(), b.render());
        check_pair(&format!("lines {n}"), &o, &nw);
    }
    // 998 body lines + footer line: exactly the allowed maximum; 999 is rejected as ZTF.
    let a = rand_doc(&mut rng, 998, 30, false, false).render();
    assert!(DisassemblerZtf::parse(&a).is_some());
    let a998 = rand_doc(&mut rng, 999, 30, false, false).render();
    assert!(DisassemblerZtf::parse(&a998).is_none());
    check_pair("999 lines (not ZTF)", &a998, &a);

    // Very long lines: 998 text bytes + newline is the longest allowed line.
    let long = |len: usize, r: u8| {
        let mut v = b"ZTxt".to_vec();
        v.extend(std::iter::repeat_n(b'a', len));
        v.extend_from_slice(b"<1,1>{+0,+3}[0999,1]\n(1,1)<2,1>\n");
        v.extend(std::iter::repeat_n(r, 1));
        v.extend_from_slice(b"\ntxTZ\n");
        v
    };
    for len in [100usize, 900, 950, 962, 970, 973, 974, 975] {
        check_pair(&format!("long line {len}"), &long(len, b'x'), &long(len + 3, b'y'));
    }
    let big = long(974, b'q');
    assert!(DisassemblerZtf::parse(&big).is_some() && DisassemblerZtf::parse(&long(975, b'q')).is_none());
    check_pair("long vs short", &big, &long(10, b'q'));

    // ZTF <-> not ZTF.
    let a = doc(&mut rng, 50, false).render();
    let junk = rng.bytes(3000);
    check_pair("ztf->junk", &a, &junk);
    check_pair("junk->ztf", &junk, &a);
    check_pair("empty->ztf", &[], &a);
    check_pair("ztf->empty", &a, &[]);

    // Trailing and leading data, two documents back to back, ZTF within ZTF text.
    let b = doc(&mut rng, 70, false).render();
    let mut two = a.clone();
    two.extend_from_slice(&b);
    let mut two_new = mutate(&doc(&mut Rng::new(1), 50, false), &mut rng, 20).render();
    two_new.extend_from_slice(&b);
    check_pair("two docs", &two, &two_new);
    let mut trail = a.clone();
    trail.extend_from_slice(b"TRAILING DATA \n more <1,1> text");
    check_pair("trailing", &trail, &a);
    let mut lead = b"leading junk ".to_vec();
    lead.extend_from_slice(&a);
    check_pair("leading", &lead, &trail);
    // Footer text inside a document ends it early.
    let mut early = a.clone();
    early.splice(40..40, b"txTZ\n".iter().copied());
    check_pair("early footer", &early, &a);
}

#[test]
fn ztf_composites_identical() {
    let pe1 = testdata("setup1.exe");
    let pe2 = testdata("setup2.exe");
    let elf = elf_file("x86_64/coreutils/bin/coreutils").zip(elf_file("x86_64/coreutils-full/bin/coreutils"));
    for seed in 0..24u64 {
        let mut rng = Rng::new(9000 + seed);
        let nl = rng.range(8, 200);
        let da = rand_doc(&mut rng, nl, 40, true, false);
        let db = mutate(&da, &mut rng, 15);
        let nl2 = rng.range(5, 80);
        let dc = rand_doc(&mut rng, nl2, 40, false, false);
        let dd = mutate(&dc, &mut rng, 15);
        let (mut old, mut new) = (Vec::new(), Vec::new());
        let (f1, f2, f3) = (filler(&mut rng), filler(&mut rng), filler(&mut rng));
        old.extend_from_slice(&f1);
        new.extend_from_slice(&filler(&mut rng));
        old.extend_from_slice(&da.render());
        new.extend_from_slice(&db.render());
        old.extend_from_slice(&f2);
        new.extend_from_slice(&f2);
        match seed % 3 {
            0 => {
                old.extend_from_slice(&pe1);
                new.extend_from_slice(&pe2);
            }
            1 => {
                if let Some((a, b)) = &elf {
                    old.extend_from_slice(a);
                    new.extend_from_slice(b);
                } else {
                    old.extend_from_slice(&pe1);
                    new.extend_from_slice(&pe2);
                }
            }
            _ => {}
        }
        old.extend_from_slice(&dc.render());
        new.extend_from_slice(&dd.render());
        old.extend_from_slice(&f3);
        new.extend_from_slice(&f3);
        let z = check_pair(&format!("composite {seed} ({}->{} bytes)", old.len(), new.len()), &old, &new);
        eprintln!("composite {seed}: {} -> {} bytes, {z} ZTF elements", old.len(), new.len());
    }
}

#[test]
fn ztf_generate_patch_with_certifies_ztf_patches() {
    let mut rng = Rng::new(31337);
    let a = rand_doc(&mut rng, 80, 40, false, false);
    let b = mutate(&a, &mut rng, 20);
    let (o, n) = (a.render(), b.render());
    let uncertified = generate_patch_with_uncertified(&o, &n, &ZTF).unwrap();
    assert!(ztf_elements(&uncertified) > 0);
    // 10d: no fallback to a raw patch; the certified patch IS the candidate.
    let certified = zucchini::generate_patch_with(&o, &n, &ZTF).unwrap();
    assert!(ztf_elements(&certified) > 0, "certified patch must contain ZTF elements");
    assert!(certified == uncertified, "certified patch must equal the uncertified candidate");
    assert_eq!(zucchini::apply(&o, &certified).unwrap(), n);
    assert_eq!(cpp_apply(&o, &certified).unwrap(), n);
    // Default formats never produce a ZTF element.
    let p = generate_patch_with_uncertified(&o, &n, &GenerateOptions::default()).unwrap();
    assert_eq!(ztf_elements(&p), 0);
    assert_eq!(p, cpp_generate(&o, &n, true).unwrap());
    assert_eq!(zucchini::generate_patch_with(&o, &n, &GenerateOptions::default()).unwrap(), p);
}

// ---------- hostile patches ----------

struct Worker {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

impl Worker {
    fn spawn() -> Worker {
        let mut child = Command::new(env!("CARGO_BIN_EXE_cpp-apply-worker-all")).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        Worker { child, stdin, stdout }
    }

    fn apply(&mut self, old: &[u8], patch: &[u8]) -> Result<Result<Vec<u8>, i32>, String> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&(old.len() as u32).to_le_bytes());
        msg.extend_from_slice(old);
        msg.extend_from_slice(&(patch.len() as u32).to_le_bytes());
        msg.extend_from_slice(patch);
        let died = |w: &mut Worker| format!("worker died: {:?}", w.child.wait().ok());
        if self.stdin.write_all(&msg).and_then(|_| self.stdin.flush()).is_err() {
            return Err(died(self));
        }
        let mut head = [0u8; 8];
        if self.stdout.read_exact(&mut head).is_err() {
            return Err(died(self));
        }
        let rc = i32::from_le_bytes(head[..4].try_into().unwrap());
        let len = u32::from_le_bytes(head[4..].try_into().unwrap()) as usize;
        let mut data = vec![0u8; len];
        if self.stdout.read_exact(&mut data).is_err() {
            return Err(died(self));
        }
        Ok(if rc == 0 { Ok(data) } else { Err(rc) })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn bases() -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let mut v = Vec::new();
    for (k, (n, intensity)) in [(25usize, 30usize), (60, 20), (150, 10), (40, 60)].into_iter().enumerate() {
        let mut rng = Rng::new(600 + k as u64);
        let a = rand_doc(&mut rng, n, 50, true, k == 3);
        let b = mutate(&a, &mut rng, intensity);
        v.push((format!("doc{k}"), a.render(), b.render()));
    }
    v
}

#[test]
fn ztf_hostile_patches_agree() {
    let mut rng = Rng::new(5150);
    let mut worker = Worker::spawn();
    let (mut cases, mut both_ok, mut both_err, mut crash) = (0, 0, 0, 0);
    let mut bad = Vec::new();
    for (name, old, new) in bases() {
        let patch = cpp_generate(&old, &new, false).unwrap();
        assert!(ztf_elements(&patch) > 0, "{name}: base patch has no ZTF element");
        for k in 0..1500 {
            let mut m = patch.clone();
            for _ in 0..rng.range(1, 3) {
                let at = if rng.below(2) == 0 { m.len() - 1 - rng.below(m.len().min(4000)) } else { rng.below(m.len()) };
                match rng.below(3) {
                    0 => m[at] ^= 1 << rng.below(8),
                    1 => m[at] = rng.below(256) as u8,
                    _ => m[at] = m[at].wrapping_add(1),
                }
            }
            cases += 1;
            let Ok(reader) = EnsemblePatchReader::new(&m) else { continue };
            // Fix the new-file CRC so that the element code (not the final check) decides.
            let rust = match zucchini::apply::apply_buffer_unchecked(&old, &reader) {
                Ok(out) => {
                    m[20..24].copy_from_slice(&zucchini::crc32::calculate_crc32(&out).to_le_bytes());
                    apply_unverified(&old, &m)
                }
                Err(e) => Err(e),
            };
            // The verified apply must agree with the unverified one.
            match (&rust, zucchini::apply(&old, &m)) {
                (Ok(a), Ok(b)) if *a == b => {}
                (Err(_), Err(_)) => {}
                (r, v) => bad.push(format!("{name} case {k}: verified apply disagrees (unverified ok={}, verified ok={})", r.is_ok(), v.is_ok())),
            }
            let cpp = worker.apply(&old, &m);
            let label = format!("{name} case {k}");
            match (&rust, cpp) {
                (Ok(a), Ok(Ok(b))) => {
                    both_ok += 1;
                    if *a != b {
                        bad.push(format!("{label}: outputs differ"));
                    }
                }
                (Err(_), Ok(Err(_))) => both_err += 1,
                (Err(_), Err(_)) => {
                    crash += 1;
                    worker = Worker::spawn();
                }
                (r, c) => {
                    bad.push(format!("{label}: rust ok={} vs C++ {:?}", r.is_ok(), c.map(|x| x.map(|v| v.len()))));
                    worker = Worker::spawn();
                }
            }
        }
    }
    eprintln!("hostile ZTF patches: {cases} cases; both ok {both_ok}; both err {both_err}; C++ crashed/Rust err {crash}");
    assert!(bad.is_empty(), "disagreements:\n{}", bad.join("\n"));
}

#[test]
fn ztf_hostile_old_images_agree() {
    let mut rng = Rng::new(6160);
    let mut worker = Worker::spawn();
    let (mut cases, mut ok, mut err, mut crash) = (0, 0, 0, 0);
    let mut bad = Vec::new();
    for (name, old, new) in bases() {
        let patch = cpp_generate(&old, &new, false).unwrap();
        for k in 0..1500 {
            let mut o = old.clone();
            for _ in 0..rng.range(1, 3) {
                let at = if rng.below(2) == 0 { rng.below(40) } else { rng.below(o.len()) };
                // Bias towards bytes that matter for ZTF structure.
                o[at] = b"\n<>,+-09Zt"[rng.below(9)].max(if rng.chance(30) { rng.below(256) as u8 } else { 0 });
            }
            let mut p = patch.clone();
            p[12..16].copy_from_slice(&zucchini::crc32::calculate_crc32(&o).to_le_bytes());
            cases += 1;
            let rust = apply_unverified(&o, &p);
            match (&rust, zucchini::apply(&o, &p)) {
                (Ok(a), Ok(b)) if *a == b => {}
                (Err(_), Err(_)) => {}
                (r, v) => bad.push(format!("{name} case {k}: verified apply disagrees (unverified ok={}, verified ok={})", r.is_ok(), v.is_ok())),
            }
            let cpp = worker.apply(&o, &p);
            let label = format!("{name} case {k}");
            match (&rust, cpp) {
                (Ok(a), Ok(Ok(b))) => {
                    ok += 1;
                    if *a != b {
                        bad.push(format!("{label}: outputs differ"));
                    }
                }
                (Err(_), Ok(Err(_))) => err += 1,
                (Err(_), Err(_)) => {
                    crash += 1;
                    worker = Worker::spawn();
                }
                (r, c) => {
                    bad.push(format!("{label}: rust ok={} vs C++ {:?}", r.is_ok(), c.map(|x| x.map(|v| v.len()))));
                    worker = Worker::spawn();
                }
            }
        }
    }
    eprintln!("hostile ZTF old images: {cases} cases; both ok {ok}; both err {err}; C++ crashed/Rust err {crash}");
    assert!(bad.is_empty(), "disagreements:\n{}", bad.join("\n"));
}
