//! Port of `imposed_ensemble_matcher.{h,cc}`.
//!
//! Format of an imposed match string: empty (no imposed matches), or
//! `"#+#=#+#,#+#=#+#,..."` where each `#+#=#+#` is
//! `[offset in old]+[size in old]=[offset in new]+[size in new]` (decimal, no
//! sign, no whitespace; offsets are `u32`, sizes `u64` as C++ `size_t`).
//!
//! Deviations from C++: the detector is a type parameter (`Fn(&[u8]) ->
//! Option<Element>`; production passes `detect_element_from_disassembler`) and the
//! log output is dropped.

use super::ensemble_matcher::{EnsembleMatcher, trim};
use crate::types::{BufferRegion, Element, ElementMatch, ExecutableType};

/// `ImposedMatchParser::Status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImposedParseStatus {
    Success,
    InvalidDelimiter,
    ParseError,
    OutOfBound,
    OverlapInNew,
    TypeMismatch,
}

/// `ImposedMatchParser`: results of [`ImposedMatchParser::parse`].
#[derive(Debug, Default)]
pub struct ImposedMatchParser {
    num_identical: usize,
    matches: Vec<ElementMatch>,
    bad_matches: Vec<ElementMatch>,
}

/// `StrictUInt`: a run of ASCII digits starting at `*pos`, parsed as an unsigned
/// integer up to `max`. `None` on a missing digit or overflow (C++ failbit).
fn strict_uint(s: &[u8], pos: &mut usize, max: u64) -> Option<u64> {
    if !s.get(*pos).is_some_and(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut v: u64 = 0;
    while let Some(&c) = s.get(*pos) {
        if !c.is_ascii_digit() {
            break;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
        if v > max {
            return None;
        }
        *pos += 1;
    }
    Some(v)
}

fn eat_char(s: &[u8], pos: &mut usize, ch: u8) -> bool {
    if s.get(*pos) == Some(&ch) {
        *pos += 1;
        true
    } else {
        false
    }
}

impl ImposedMatchParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses `imposed_matches`, validating against the images. `detector`
    /// determines element types of matched sub-images. Call at most once.
    pub fn parse<F: Fn(&[u8]) -> Option<Element>>(
        &mut self,
        imposed_matches: &str,
        old_image: &[u8],
        new_image: &[u8],
        detector: F,
    ) -> ImposedParseStatus {
        debug_assert!(self.matches.is_empty() && self.bad_matches.is_empty());
        let s = imposed_matches.as_bytes();
        let mut pos = 0usize;
        let mut first = true;
        while pos < s.len() {
            if first {
                first = false;
            } else if !eat_char(s, &mut pos, b',') {
                return ImposedParseStatus::InvalidDelimiter;
            }
            let mut parse_one = || -> Option<(u64, u64, u64, u64)> {
                let oo = strict_uint(s, &mut pos, u64::from(u32::MAX))?;
                eat_char(s, &mut pos, b'+').then_some(())?;
                let os = strict_uint(s, &mut pos, u64::MAX)?;
                eat_char(s, &mut pos, b'=').then_some(())?;
                let no = strict_uint(s, &mut pos, u64::from(u32::MAX))?;
                eat_char(s, &mut pos, b'+').then_some(())?;
                let ns = strict_uint(s, &mut pos, u64::MAX)?;
                Some((oo, os, no, ns))
            };
            let Some((old_offset, old_size, new_offset, new_size)) = parse_one() else {
                return ImposedParseStatus::ParseError;
            };
            let fits = |off: u64, size: u64, len: usize| -> bool {
                let len = len as u64;
                off <= len && len - off >= size
            };
            if old_size == 0
                || new_size == 0
                || !fits(old_offset, old_size, old_image.len())
                || !fits(new_offset, new_size, new_image.len())
            {
                return ImposedParseStatus::OutOfBound;
            }
            // Bounds checked: everything fits in usize.
            self.matches.push(ElementMatch {
                old_element: Element::new(old_offset as usize, old_size as usize, ExecutableType::Unknown),
                new_element: Element::new(new_offset as usize, new_size as usize, ExecutableType::Unknown),
            });
        }
        // Sort by "new" offsets (C++ `std::sort`; ties are an overlap error anyway).
        self.matches.sort_by_key(|m| m.new_element.offset);

        // Overlaps in "new".
        let mut i = 1;
        while i < self.matches.len() {
            if self.matches[i - 1].new_element.hi() > self.matches[i].new_element.lo() {
                return ImposedParseStatus::OverlapInNew;
            }
            i += 1;
        }

        // Types; drop identical and unknown-type matches.
        let mut kept: Vec<ElementMatch> = Vec::new();
        let all = core::mem::take(&mut self.matches);
        for mut m in all {
            let (Some(old_sub), Some(new_sub)) = (
                sub(old_image, m.old_element.region()),
                sub(new_image, m.new_element.region()),
            ) else {
                return ImposedParseStatus::OutOfBound; // unreachable: bounds checked
            };
            if old_sub == new_sub {
                self.num_identical += 1;
                continue;
            }
            let old_element = detector(old_sub);
            let new_element = detector(new_sub);
            let (Some(oe), Some(ne)) = (old_element, new_element) else {
                self.bad_matches.push(m);
                continue;
            };
            if oe.exe_type != ne.exe_type {
                self.matches = kept; // C++ leaves partial results
                return ImposedParseStatus::TypeMismatch;
            }
            m.old_element.exe_type = oe.exe_type;
            m.new_element.exe_type = ne.exe_type;
            kept.push(m);
        }
        self.matches = kept;
        ImposedParseStatus::Success
    }

    pub fn num_identical(&self) -> usize {
        self.num_identical
    }

    pub fn matches(&self) -> &[ElementMatch] {
        &self.matches
    }

    pub fn bad_matches(&self) -> &[ElementMatch] {
        &self.bad_matches
    }

    pub fn take_matches(&mut self) -> Vec<ElementMatch> {
        core::mem::take(&mut self.matches)
    }

    pub fn take_bad_matches(&mut self) -> Vec<ElementMatch> {
        core::mem::take(&mut self.bad_matches)
    }
}

fn sub(image: &[u8], r: BufferRegion) -> Option<&[u8]> {
    image.get(r.lo()..r.hi())
}

/// `ImposedEnsembleMatcher`: matches given by a format string.
pub struct ImposedEnsembleMatcher<F: Fn(&[u8]) -> Option<Element>> {
    imposed_matches: String,
    detector: F,
    matches: Vec<ElementMatch>,
    num_identical: usize,
}

impl<F: Fn(&[u8]) -> Option<Element>> ImposedEnsembleMatcher<F> {
    /// `detector` is `DetectElementFromDisassembler` in production.
    pub fn new(imposed_matches: &str, detector: F) -> Self {
        ImposedEnsembleMatcher {
            imposed_matches: imposed_matches.to_string(),
            detector,
            matches: Vec::new(),
            num_identical: 0,
        }
    }
}

impl<F: Fn(&[u8]) -> Option<Element>> EnsembleMatcher for ImposedEnsembleMatcher<F> {
    fn run_match(&mut self, old_image: &[u8], new_image: &[u8]) -> bool {
        debug_assert!(self.matches.is_empty());
        let mut parser = ImposedMatchParser::new();
        let status = parser.parse(&self.imposed_matches, old_image, new_image, &self.detector);
        if status != ImposedParseStatus::Success {
            return false;
        }
        self.num_identical = parser.num_identical();
        self.matches = parser.take_matches();
        trim(&mut self.matches);
        true
    }

    fn matches(&self) -> &[ElementMatch] {
        &self.matches
    }

    fn num_identical(&self) -> usize {
        self.num_identical
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mock detector from the C++ unittest: 'W'/'w' = Win32X86, 'E'/'e' = ElfX86.
    fn detector(image: &[u8]) -> Option<Element> {
        match image.first()? {
            b'W' | b'w' => Some(Element::new(0, image.len(), ExecutableType::Win32X86)),
            b'E' | b'e' => Some(Element::new(0, image.len(), ExecutableType::ElfX86)),
            _ => None,
        }
    }

    const OLD: &[u8] = b"1WW222EEEE";
    const NEW: &[u8] = b"33eee2222222wwww44";

    fn run(spec: &str) -> (ImposedParseStatus, ImposedMatchParser) {
        let mut p = ImposedMatchParser::new();
        let st = p.parse(spec, OLD, NEW, detector);
        (st, p)
    }

    fn check(m: &ElementMatch, t: ExecutableType, oo: usize, os: usize, no: usize, ns: usize) {
        assert_eq!(m.exe_type(), t);
        assert_eq!(m.old_element, Element::new(oo, os, t));
        assert_eq!(m.new_element, Element::new(no, ns, t));
    }

    #[test]
    fn empty_and_full() {
        let (st, p) = run("");
        assert_eq!(st, ImposedParseStatus::Success);
        assert_eq!((p.num_identical(), p.matches().len(), p.bad_matches().len()), (0, 0, 0));
        for spec in [
            "1+2=12+4,4+2=5+2,6+4=2+3",
            "1+2=12+4,6+4=2+3,4+2=5+2",
            "4+2=5+2,1+2=12+4,6+4=2+3",
            "4+2=5+2,6+4=2+3,1+2=12+4",
            "6+4=2+3,1+2=12+4,4+2=5+2",
        ] {
            let (st, p) = run(spec);
            assert_eq!(st, ImposedParseStatus::Success, "{spec}");
            assert_eq!(p.num_identical(), 1);
            assert_eq!(p.matches().len(), 2);
            check(&p.matches()[0], ExecutableType::ElfX86, 6, 4, 2, 3);
            check(&p.matches()[1], ExecutableType::Win32X86, 1, 2, 12, 4);
            assert!(p.bad_matches().is_empty());
        }
    }

    #[test]
    fn subregions() {
        let (st, p) = run("1+2=12+4");
        assert_eq!(st, ImposedParseStatus::Success);
        check(&p.matches()[0], ExecutableType::Win32X86, 1, 2, 12, 4);
        let (st, p) = run("6+04=02+10");
        assert_eq!(st, ImposedParseStatus::Success);
        check(&p.matches()[0], ExecutableType::ElfX86, 6, 4, 2, 10);
        let (_, p) = run("1+1=12+1,2+1=13+1");
        assert_eq!(p.matches().len(), 2);
        check(&p.matches()[0], ExecutableType::Win32X86, 1, 1, 12, 1);
        check(&p.matches()[1], ExecutableType::Win32X86, 2, 1, 13, 1);
        let (_, p) = run("1+2=12+2,1+2=14+2");
        assert_eq!(p.matches().len(), 2);
    }

    #[test]
    fn forgiven_unknown() {
        for (spec, oo, os, no, ns) in [("0+10=0+18", 0, 10, 0, 18), ("1+2=0+18", 1, 2, 0, 18), ("0+10=12+4", 0, 10, 12, 4)] {
            let (st, p) = run(spec);
            assert_eq!(st, ImposedParseStatus::Success);
            assert_eq!((p.num_identical(), p.matches().len(), p.bad_matches().len()), (0, 0, 1));
            assert_eq!(p.bad_matches()[0].old_element, Element::new(oo, os, ExecutableType::Unknown));
            assert_eq!(p.bad_matches()[0].new_element, Element::new(no, ns, ExecutableType::Unknown));
        }
    }

    #[test]
    fn errors() {
        for spec in ["1+2=12+4,4+2=5+2x", "1+2=12+4 4+2=5+2", "1+2=12+4,4+2=5+2 ", "1+2=12+4 "] {
            assert_eq!(run(spec).0, ImposedParseStatus::InvalidDelimiter, "{spec}");
        }
        for spec in [
            "x1+2=12+4,4+2=5+2,6+4=2+3", "x1+2=12+4,4+2=5+2,6+4=2+3x", ",", " ", "+2=12+4", "1+2+12+4",
            "1=2+12+4", " 1+2=12+4", "1+2= 12+4", "1", "1+2", "1+2=", "1+2=12", "1+2=12+", "4294967296+2=12+4",
            "1+2=12+4,", "-1+2=3+4", "1+99999999999999999999=3+4",
        ] {
            assert_eq!(run(spec).0, ImposedParseStatus::ParseError, "{spec}");
        }
        for spec in [
            "1+10=12+4", "1+2=12+7", "0+11=0+18", "0+12=0+17", "10+1=0+18", "0+10=18+1", "0+0=0+18", "0+10=0+0",
            "1000000000+1=0+1000000000",
        ] {
            assert_eq!(run(spec).0, ImposedParseStatus::OutOfBound, "{spec}");
        }
        for spec in ["1+2=12+4,4+2=5+2,6+4=2+4", "0+10=0+18,1+2=12+4", "6+4=2+10,3+2=5+2"] {
            assert_eq!(run(spec).0, ImposedParseStatus::OverlapInNew, "{spec}");
        }
        assert_eq!(run("1+2=2+3").0, ImposedParseStatus::TypeMismatch);
        assert_eq!(run("6+4=12+4").0, ImposedParseStatus::TypeMismatch);
    }

    #[test]
    fn matcher() {
        let mut m = ImposedEnsembleMatcher::new("1+2=12+4,4+2=5+2", detector);
        assert!(m.run_match(OLD, NEW));
        assert_eq!(m.num_identical(), 1);
        assert_eq!(m.matches().len(), 1);
        let mut m = ImposedEnsembleMatcher::new("1+2=2+3", detector);
        assert!(!m.run_match(OLD, NEW));
    }
}
