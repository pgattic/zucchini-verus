//! Tests of `zucchini::tools` (`zucchini_tools.cc`, `MainSuffixArray`): exact
//! output text, cross-checked against the library APIs they are built on.
//! Expected text is derived from reading `zucchini_tools.cc`; the oracle does
//! not expose these tools. ELF fixtures: `$ZUCCHINI_ELF_TESTDATA` (skipped if unset).

use zucchini::disasm::Disassembler;
use zucchini::element_detection::{detect_element_from_disassembler, make_disassembler_without_fallback, ElementFinder};
use zucchini::r#gen::ensemble_matcher::EnsembleMatcher;
use zucchini::r#gen::heuristic_ensemble_matcher::HeuristicEnsembleMatcher;
use zucchini::tools;
use zucchini::types::{Element, ExecutableType};
use zucchini::{GenerateOptions, Status};

fn testdata() -> String {
    format!("{}/testdata", std::env::var("ZUCCHINI_REFERENCE_DIR").expect("ZUCCHINI_REFERENCE_DIR is unset: run through `nix develop`"))
}

fn pe(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/{name}", testdata())).unwrap()
}

fn elf_file(rel: &str) -> Option<Vec<u8>> {
    let root = std::env::var("ZUCCHINI_ELF_TESTDATA").ok()?;
    let p = format!("{root}/{rel}");
    Some(std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}")))
}

fn read_refs(image: &[u8], dump: bool) -> (Status, String) {
    let mut out = Vec::new();
    let st = tools::read_references(image, dump, &mut out);
    (st, String::from_utf8(out).unwrap())
}

fn detect(image: &[u8], start: Option<u32>) -> (Status, String, Vec<Element>) {
    let mut out = Vec::new();
    let mut subs = Vec::new();
    let opts = GenerateOptions { start_scan_at: start, ..Default::default() };
    let st = tools::detect_all(image, &opts, &mut out, &mut subs);
    (st, String::from_utf8(out).unwrap(), subs)
}

fn match_all(old: &[u8], new: &[u8], impose: Option<&str>) -> (Status, String) {
    let mut out = Vec::new();
    let opts = GenerateOptions { imposed_matches: impose.map(str::to_string), ..Default::default() };
    let st = tools::match_all(old, new, &opts, &mut out);
    (st, String::from_utf8(out).unwrap())
}

/// Header lines (`Type ...`) expected for `image`, built from the library API.
fn expected_read(image: &[u8], dump: bool) -> String {
    let mut d = make_disassembler_without_fallback(image).unwrap();
    let size = d.size() as u32;
    let mut s = String::new();
    for g in d.reference_groups() {
        let refs = d.try_read_references(g.type_tag, 0, size).unwrap();
        let mut targets: Vec<u32> = refs.iter().map(|r| r.target).collect();
        let n_loc = targets.len();
        targets.sort();
        targets.dedup();
        s += &format!(
            "Type {}: Pool={}, width={}, #locations={}, #targets={}",
            g.type_tag.value(),
            g.pool_tag.value(),
            g.width,
            n_loc,
            targets.len()
        );
        if !targets.is_empty() {
            s += &format!(" (ratio={:.4})", n_loc as f64 / targets.len() as f64);
        }
        s.push('\n');
        if dump {
            for r in &refs {
                s += &format!("  {:08X} {:08X}\n", r.location, r.target);
            }
        }
    }
    s
}

#[test]
fn read_setup1_golden_and_crosscheck() {
    let img = pe("setup1.exe");
    let (st, text) = read_refs(&img, false);
    assert_eq!(st, Status::Success);
    // Numbers cross-checked against the library in `expected_read`; literals pin the format.
    assert_eq!(
        text,
        "Type 0: Pool=0, width=2, #locations=9303, #targets=9303 (ratio=1.0000)\n\
         Type 1: Pool=1, width=4, #locations=9291, #targets=5540 (ratio=1.6771)\n\
         Type 2: Pool=2, width=4, #locations=12795, #targets=3748 (ratio=3.4138)\n"
    );
    assert_eq!(text, expected_read(&img, false));
}

#[test]
fn read_dump_lists_references() {
    let img = pe("setup1.exe");
    let (st, text) = read_refs(&img, true);
    assert_eq!(st, Status::Success);
    assert_eq!(text, expected_read(&img, true));
    // Dump lines are indented by two spaces, with two 8-digit uppercase hex fields.
    let dump_lines: Vec<&str> = text.lines().filter(|l| l.starts_with("  ")).collect();
    assert!(dump_lines.len() > 1000);
    for l in &dump_lines {
        let b = l.as_bytes();
        assert_eq!(b.len(), 2 + 8 + 1 + 8);
        assert!(l[2..].chars().all(|c| c == ' ' || c.is_ascii_digit() || ('A'..='F').contains(&c)));
    }
    assert_eq!(dump_lines[0], "  000E3C08 00000411");
}

#[test]
fn read_x64_pe() {
    let img = pe("chrome64_1.exe");
    let (st, text) = read_refs(&img, false);
    assert_eq!(st, Status::Success);
    assert_eq!(text, expected_read(&img, false));
    assert_eq!(text.lines().count(), 3);
}

#[test]
fn read_not_an_executable() {
    let (st, text) = read_refs(&[0u8; 100], true);
    assert_eq!(st, Status::InvalidOldImage);
    assert_eq!(text, "Input file not recognized as executable.\n");
    let (st, text) = read_refs(&[], false);
    assert_eq!(st, Status::InvalidOldImage);
    assert_eq!(text, "Input file not recognized as executable.\n");
}

#[test]
fn detect_single_exe() {
    let img = pe("setup1.exe");
    let (st, text, subs) = detect(&img, None);
    assert_eq!(st, Status::Success);
    assert_eq!(
        text,
        "-- 00000000 +000EC200: Windows PE x86\n\nDetected 967168/967168 bytes => 100.00%.\n"
    );
    assert_eq!(subs, vec![Element::new(0, 967168, ExecutableType::Win32X86)]);
    let (_, text, _) = detect(&pe("chrome64_1.exe"), None);
    assert!(text.starts_with("-- 00000000 +000C2E00: Windows PE x64\n"));
}

#[test]
fn detect_composite_with_gaps() {
    let a = pe("setup1.exe");
    let b = pe("chrome64_1.exe");
    let mut img = vec![0u8; 100];
    img.extend(&a);
    img.extend(vec![0x55u8; 33]);
    img.extend(&b);
    img.extend(vec![0x66u8; 7]);
    let (st, text, subs) = detect(&img, None);
    assert_eq!(st, Status::Success);
    // Cross-check against the element finder.
    let mut finder = ElementFinder::new(&img, detect_element_from_disassembler, 0);
    let mut elems = Vec::new();
    while let Some(e) = finder.get_next() {
        elems.push(e);
    }
    assert_eq!(subs, elems);
    assert_eq!(subs.len(), 2);
    let total = a.len() + b.len();
    let expected = format!(
        "-- 00000000 +00000064: ?\n\
         -- 00000064 +{:08X}: Windows PE x86\n\
         -- {:08X} +00000021: ?\n\
         -- {:08X} +{:08X}: Windows PE x64\n\
         -- {:08X} +00000007: ?\n\
         \n\
         Detected {}/{} bytes => {:.2}%.\n",
        a.len(),
        100 + a.len(),
        100 + a.len() + 33,
        b.len(),
        100 + a.len() + 33 + b.len(),
        total,
        img.len(),
        total as f64 * 100.0 / img.len() as f64
    );
    assert_eq!(text, expected);
}

#[test]
fn detect_start_scan_at() {
    let a = pe("setup1.exe");
    let b = pe("chrome64_1.exe");
    let mut img = a.clone();
    img.extend(&b);
    // Scanning from the end of the first element skips it.
    let (_, text, subs) = detect(&img, Some(a.len() as u32));
    assert_eq!(subs, vec![Element::new(a.len(), b.len(), ExecutableType::Win32X64)]);
    assert!(text.starts_with(&format!("-- 00000000 +{:08X}: ?\n-- {:08X} +{:08X}: Windows PE x64\n", a.len(), a.len(), b.len())));
    assert!(text.ends_with(&format!("Detected {}/{} bytes => {:.2}%.\n", b.len(), img.len(), b.len() as f64 * 100.0 / img.len() as f64)));
}

#[test]
fn detect_nothing_and_empty() {
    let (st, text, subs) = detect(&[7u8; 50], None);
    assert_eq!(st, Status::Success);
    assert!(subs.is_empty());
    assert_eq!(text, "-- 00000000 +00000032: ?\n\nDetected 0/50 bytes => 0.00%.\n");
    let (_, text, _) = detect(&[], None);
    assert_eq!(text, "\nDetected 0/0 bytes => -nan%.\n");
}

#[test]
fn match_setup_pair_verbose_output() {
    let (a, b) = (pe("setup1.exe"), pe("setup2.exe"));
    let (st, text) = match_all(&a, &b, None);
    assert_eq!(st, Status::Success);
    // The distance is the library's; check the structure and the literal parts.
    let mut m = HeuristicEnsembleMatcher::new(0, detect_element_from_disassembler);
    assert!(m.run_match(&a, &b));
    assert_eq!(m.matches().len(), 1);
    let d = text.lines().nth(1).unwrap().rsplit(' ').next().unwrap().to_string();
    assert_eq!(d.len(), 7);
    let expected = format!(
        "Comparing old (1 elements) and new (1 elements)\n\
         Compare old(Px86, 00000000 +000EC200) to new(Px86, 00000000 +000EBC00) --> {d}\n\
         Matched old(Px86, 00000000 +000EC200) to new(Px86, 00000000 +000EBC00) --> {d}\n\
         Best dists: Mean = {d}, StdDev = 0.00000 over 1 samples\n\
         \x20 (M)   {d}\n\
         \x20 Legend: I = identical, M = matched, T = type mismatch, U = unsafe distance, \
         C = candidate, O = outlier, - = skipped.\n\
         Found 1 nontrivial matches and 0 identical matches.\n\
         To impose the same matches by command line, use: \n\
         \x20 -impose=0+967168=0+965632\n"
    );
    assert_eq!(text, expected);
    assert_eq!(d, "0.02015");
}

#[test]
fn match_identical_type_mismatch_and_multiple() {
    let (a, b, c) = (pe("setup1.exe"), pe("setup2.exe"), pe("chrome64_1.exe"));
    // old = [a, c]; new = [pad, c, b]: c is identical, b matches a, x86 vs x64 mismatch.
    let mut old = a.clone();
    old.extend(&c);
    let mut new = vec![9u8; 5];
    new.extend(&c);
    new.extend(&b);
    let (st, text) = match_all(&old, &new, None);
    assert_eq!(st, Status::Success);
    assert!(text.starts_with("Comparing old (2 elements) and new (2 elements)\n"), "{text}");
    assert!(text.contains("Skipped old(Px64, "));
    assert!(text.contains(") - identical to new(Px64, "));
    assert!(text.contains(" (T)") || text.contains(" T "), "{text}");
    assert!(text.contains("(I)"));
    assert!(text.contains("(M)"));
    let na = a.len();
    let nb = b.len();
    assert!(
        text.ends_with(&format!(
            "Found 1 nontrivial matches and 1 identical matches.\n\
             To impose the same matches by command line, use: \n\
             \x20 -impose=0+{na}={}+{nb}\n",
            5 + c.len()
        )),
        "{text}"
    );
}

#[test]
fn match_no_elements() {
    let (st, text) = match_all(&[1u8; 40], &[2u8; 40], None);
    assert_eq!(st, Status::Success);
    assert_eq!(
        text,
        "Comparing old (0 elements) and new (0 elements)\n\
         Found 0 nontrivial matches and 0 identical matches.\n\
         To impose the same matches by command line, use: \n\
         \x20 -impose=\n"
    );
}

#[test]
fn match_with_impose() {
    let (a, b) = (pe("setup1.exe"), pe("setup2.exe"));
    let spec = format!("0+{}=0+{}", a.len(), b.len());
    let (st, text) = match_all(&a, &b, Some(&spec));
    assert_eq!(st, Status::Success);
    // Imposed matching is silent: no verbose heuristic output.
    assert_eq!(
        text,
        format!(
            "Found 1 nontrivial matches and 0 identical matches.\n\
             To impose the same matches by command line, use: \n\
             \x20 -impose={spec}\n"
        )
    );
    // Invalid spec: RunMatch fails, message without newline, Fatal.
    for bad in ["1+2=3", "0+5=0+5,", "0+99999999=0+1", "0+8=0+8,0+8=4+8"] {
        let (st, text) = match_all(&a, &b, Some(bad));
        assert_eq!(st, Status::Fatal, "{bad}");
        assert_eq!(text, "RunMatch() failed.", "{bad}");
    }
    // Empty spec means default matching.
    let (st, text) = match_all(&a, &b, Some(""));
    assert_eq!(st, Status::Success);
    assert!(text.starts_with("Comparing old"));
}


#[test]
fn suffix_array_runs() {
    assert_eq!(tools::suffix_array(&pe("setup1.exe")), Status::Success);
    assert_eq!(tools::suffix_array(&[1, 2, 3]), Status::Success);
    assert_eq!(tools::suffix_array(&[]), Status::Success);
}

#[test]
fn write_errors_are_reported() {
    struct Failing;
    impl std::io::Write for Failing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("full"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let img = pe("setup1.exe");
    assert_eq!(tools::read_references(&img, false, &mut Failing), Status::IoError);
    let mut subs = Vec::new();
    assert_eq!(tools::detect_all(&img, &GenerateOptions::default(), &mut Failing, &mut subs), Status::IoError);
    assert_eq!(tools::match_all(&img, &img, &GenerateOptions::default(), &mut Failing), Status::IoError);
}

#[test]
fn exe_type_strings() {
    let img = pe("setup1.exe");
    let d = Disassembler::make(&img, ExecutableType::Win32X86).unwrap();
    assert_eq!(tools::exe_type_string(&d), "Windows PE x86");
    let d = Disassembler::make(&[1, 2, 3], ExecutableType::NoOp).unwrap();
    assert_eq!(tools::exe_type_string(&d), "(Unknown)");
}

#[test]
fn element_match_string() {
    let m = zucchini::types::ElementMatch {
        old_element: Element::new(1, 2, ExecutableType::Win32X86),
        new_element: Element::new(30, 4, ExecutableType::Win32X86),
    };
    assert_eq!(tools::element_match_to_string(&m), "1+2=30+4");
}

#[test]
fn elf_fixtures() {
    let cases = [
        ("x86_64/hello/bin/hello", "ELF x64"),
        ("i686/gnused/bin/sed", "ELF x86"),
        ("aarch64/hello/bin/hello", "ELF ARM64"),
        ("armv7l/gnused/bin/sed", "ELF ARM"),
        ("x86_64/coreutils/bin/coreutils", "ELF x64"),
    ];
    for (rel, ty) in cases {
        let Some(img) = elf_file(rel) else {
            eprintln!("ZUCCHINI_ELF_TESTDATA unset; skipping");
            return;
        };
        let (st, text, subs) = detect(&img, None);
        assert_eq!(st, Status::Success, "{rel}");
        assert_eq!(subs.len(), 1, "{rel}");
        assert_eq!(subs[0].offset, 0);
        assert_eq!(
            text,
            format!(
                "-- 00000000 +{:08X}: {ty}\n\nDetected {}/{} bytes => {:.2}%.\n",
                subs[0].size,
                subs[0].size,
                img.len(),
                subs[0].size as f64 * 100.0 / img.len() as f64
            ),
            "{rel}"
        );
        let (st, text) = read_refs(&img, true);
        assert_eq!(st, Status::Success, "{rel}");
        assert_eq!(text, expected_read(&img, true), "{rel}");
        assert!(text.starts_with("Type 0: Pool=0, width="), "{rel}");
        // Matching a file against itself: one identical match, no nontrivial ones.
        let (st, text) = match_all(&img, &img, None);
        assert_eq!(st, Status::Success, "{rel}");
        assert!(text.contains("Skipped old("), "{rel}");
        assert!(text.ends_with(
            "Found 0 nontrivial matches and 1 identical matches.\n\
             To impose the same matches by command line, use: \n  -impose=\n"
        ));
    }
}

#[test]
fn elf_hello_golden() {
    let Some(img) = elf_file("x86_64/hello/bin/hello") else {
        return;
    };
    let (_, text) = read_refs(&img, false);
    assert_eq!(
        text,
        "Type 0: Pool=0, width=8, #locations=19, #targets=19 (ratio=1.0000)\n\
         Type 1: Pool=1, width=8, #locations=19, #targets=19 (ratio=1.0000)\n\
         Type 2: Pool=2, width=4, #locations=1232, #targets=728 (ratio=1.6923)\n"
    );
}
