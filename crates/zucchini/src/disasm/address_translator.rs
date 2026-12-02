//! Port of `address_translator.{h,cc}`: translation between file offsets and
//! RVAs, with "fake offsets" for dangling RVAs.
//!
//! The C++ `OffsetToRvaCache` / `RvaToOffsetCache` only memoize the last
//! `Unit` found; since units are disjoint they are pure functions, so the
//! Rust port exposes plain methods on [`AddressTranslator`].

use crate::types::{range_covers, range_is_bounded, Offset, INVALID_OFFSET, OFFSET_BOUND};

/// Relative virtual address.
pub type Rva = u32;
/// Exclusive upper bound of valid RVAs.
pub const RVA_BOUND: Rva = u32::MAX / 2;
/// Sentinel for an invalid RVA.
pub const INVALID_RVA: Rva = u32::MAX - 1;

/// A basic unit for address translation, roughly one section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unit {
    pub offset_begin: Offset,
    pub offset_size: Offset,
    pub rva_begin: Rva,
    pub rva_size: Rva,
}

impl Unit {
    pub fn offset_end(&self) -> Offset {
        self.offset_begin.wrapping_add(self.offset_size)
    }
    pub fn rva_end(&self) -> Rva {
        self.rva_begin.wrapping_add(self.rva_size)
    }
    pub fn is_empty(&self) -> bool {
        self.rva_size == 0
    }
    pub fn covers_offset(&self, offset: Offset) -> bool {
        range_covers(self.offset_begin, self.offset_size, offset)
    }
    pub fn covers_rva(&self, rva: Rva) -> bool {
        range_covers(self.rva_begin, self.rva_size, rva)
    }
    pub fn covers_dangling_rva(&self, rva: Rva) -> bool {
        self.covers_rva(rva) && rva.wrapping_sub(self.rva_begin) >= self.offset_size
    }
    /// Assumes a valid (non-fake) `offset`.
    pub fn offset_to_rva_unsafe(&self, offset: Offset) -> Rva {
        offset.wrapping_sub(self.offset_begin).wrapping_add(self.rva_begin)
    }
    /// Assumes a valid `rva` (may be dangling).
    pub fn rva_to_offset_unsafe(&self, rva: Rva, fake_offset_begin: Offset) -> Offset {
        let delta = rva.wrapping_sub(self.rva_begin);
        if delta < self.offset_size {
            delta.wrapping_add(self.offset_begin)
        } else {
            fake_offset_begin.wrapping_add(rva)
        }
    }
    pub fn has_dangling_rva(&self) -> bool {
        self.rva_size > self.offset_size
    }
}

/// Result of [`AddressTranslator::initialize`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TranslatorStatus {
    Success,
    ErrorOverflow,
    ErrorBadOverlap,
    ErrorBadOverlapDanglingRva,
    ErrorFakeOffsetBeginTooLarge,
}

#[derive(Debug, Clone, Default)]
pub struct AddressTranslator {
    units_sorted_by_offset: Vec<Unit>,
    units_sorted_by_rva: Vec<Unit>,
    fake_offset_begin: Offset,
}

impl AddressTranslator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn fake_offset_begin(&self) -> Offset {
        self.fake_offset_begin
    }

    pub fn units_sorted_by_offset(&self) -> &[Unit] {
        &self.units_sorted_by_offset
    }

    pub fn units_sorted_by_rva(&self) -> &[Unit] {
        &self.units_sorted_by_rva
    }

    /// Consumes `units` to populate this translator, with consistency checks.
    pub fn initialize(&mut self, mut units: Vec<Unit>) -> TranslatorStatus {
        let mut i = 0;
        while i < units.len() {
            let unit = &mut units[i];
            i += 1;
            if !range_is_bounded(unit.offset_begin, unit.offset_size, OFFSET_BOUND as usize)
                || !range_is_bounded(unit.rva_begin, unit.rva_size, RVA_BOUND as usize)
            {
                return TranslatorStatus::ErrorOverflow;
            }
            // If rva_size < offset_size: shrink offset_size.
            unit.offset_size = unit.offset_size.min(unit.rva_size);
        }

        units.retain(|u| !u.is_empty());

        // Sort by RVA then uniquify.
        units.sort_by_key(|u| (u.rva_begin, u.rva_size));
        units.dedup();

        if units.len() > 1 {
            let mut slow = 0usize;
            let mut fast = 1usize;
            while fast < units.len() {
                let f = units[fast];
                let s = units[slow];
                if s.rva_end() < f.rva_begin {
                    // Disjoint.
                    slow += 1;
                    units[slow] = f;
                    fast += 1;
                    continue;
                }
                // Tangent (merge optional) or overlap (merge required).
                let merge_is_optional = s.rva_end() == f.rva_begin;
                if f.offset_begin < s.offset_begin
                    || f.offset_begin.wrapping_sub(s.offset_begin)
                        != f.rva_begin.wrapping_sub(s.rva_begin)
                {
                    if merge_is_optional {
                        slow += 1;
                        units[slow] = f;
                        fast += 1;
                        continue;
                    }
                    return TranslatorStatus::ErrorBadOverlap;
                }
                if (f.has_dangling_rva() && f.offset_end() < s.offset_end())
                    || (s.has_dangling_rva() && s.offset_end() < f.offset_end())
                {
                    if merge_is_optional {
                        slow += 1;
                        units[slow] = f;
                        fast += 1;
                        continue;
                    }
                    return TranslatorStatus::ErrorBadOverlapDanglingRva;
                }
                // Merge fast into slow.
                let slow_unit = &mut units[slow];
                slow_unit.rva_size =
                    slow_unit.rva_size.max(f.rva_end().wrapping_sub(slow_unit.rva_begin));
                slow_unit.offset_size = slow_unit
                    .offset_size
                    .max(f.offset_end().wrapping_sub(slow_unit.offset_begin));
                fast += 1;
            }
            units.truncate(slow + 1);
        }

        // After resolving RVA overlaps, any offset overlap is an error.
        units.sort_by_key(|u| u.offset_begin);

        if units.len() > 1 {
            let mut k = 1;
            while k < units.len() {
                if units[k - 1].offset_end() > units[k].offset_begin {
                    return TranslatorStatus::ErrorBadOverlap;
                }
                k += 1;
            }
        }

        let mut offset_bound: Offset = 0;
        let mut rva_bound: Rva = 0;
        let mut k = 0;
        while k < units.len() {
            offset_bound = offset_bound.max(units[k].offset_end());
            rva_bound = rva_bound.max(units[k].rva_end());
            k += 1;
        }
        if !range_is_bounded(offset_bound, rva_bound, OFFSET_BOUND as usize) {
            return TranslatorStatus::ErrorFakeOffsetBeginTooLarge;
        }

        self.units_sorted_by_offset = units.clone();
        units.sort_by_key(|u| u.rva_begin);
        self.units_sorted_by_rva = units;
        self.fake_offset_begin = offset_bound;
        TranslatorStatus::Success
    }

    /// The (possibly dangling) RVA for `offset`, or [`INVALID_RVA`].
    pub fn offset_to_rva(&self, offset: Offset) -> Rva {
        if offset >= self.fake_offset_begin {
            let rva = offset - self.fake_offset_begin;
            return match self.rva_to_unit(rva) {
                Some(u) if u.has_dangling_rva() && u.covers_dangling_rva(rva) => rva,
                _ => INVALID_RVA,
            };
        }
        match self.offset_to_unit(offset) {
            Some(u) => u.offset_to_rva_unsafe(offset),
            None => INVALID_RVA,
        }
    }

    /// The (possibly fake) offset for `rva`, or [`INVALID_OFFSET`].
    pub fn rva_to_offset(&self, rva: Rva) -> Offset {
        match self.rva_to_unit(rva) {
            Some(u) => u.rva_to_offset_unsafe(rva, self.fake_offset_begin),
            None => INVALID_OFFSET,
        }
    }

    /// `RvaToOffsetCache::IsValid`.
    pub fn is_rva_valid(&self, rva: Rva) -> bool {
        rva != INVALID_RVA && self.rva_to_unit(rva).is_some()
    }

    fn offset_to_unit(&self, offset: Offset) -> Option<&Unit> {
        // upper_bound on offset_begin, then step back one.
        let idx = super::std_partition_point(&self.units_sorted_by_offset, |u| u.offset_begin <= offset);
        if idx == 0 {
            return None;
        }
        let u = &self.units_sorted_by_offset[idx - 1];
        if u.covers_offset(offset) { Some(u) } else { None }
    }

    fn rva_to_unit(&self, rva: Rva) -> Option<&Unit> {
        let idx = super::std_partition_point(&self.units_sorted_by_rva, |u| u.rva_begin <= rva);
        if idx == 0 {
            return None;
        }
        let u = &self.units_sorted_by_rva[idx - 1];
        if u.covers_rva(rva) { Some(u) } else { None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use TranslatorStatus as S;

    fn u(offset_begin: u32, offset_size: u32, rva_begin: u32, rva_size: u32) -> Unit {
        Unit { offset_begin, offset_size, rva_begin, rva_size }
    }

    /// Parses "..AAA...|....aaaa"-style specs (see the C++ unit test).
    fn init_with_strings(t: &mut AddressTranslator, specs: &[&str]) -> TranslatorStatus {
        let mut units = Vec::new();
        for s in specs {
            let sep = s.find('|').unwrap();
            let (s1, s2) = (&s[..sep], &s[sep + 1..]);
            let first = |t: &str| t.bytes().position(|c| c != b'.').unwrap_or(t.len()) as u32;
            let count = |t: &str| t.bytes().filter(|&c| c != b'.' && c != b'!').count() as u32;
            units.push(u(first(s1), count(s1), first(s2), count(s2)));
        }
        t.initialize(units)
    }

    fn simple(specs: &[&str], expected: TranslatorStatus, name: &str) {
        let mut t = AddressTranslator::new();
        assert_eq!(init_with_strings(&mut t, specs), expected, "{name}");
    }

    fn two_unit(unit_str1: &str, cases: &[(&str, TranslatorStatus)]) {
        for (i, (s2, expected)) in cases.iter().enumerate() {
            let name = format!("Case #{i}: {s2}");
            simple(&[unit_str1, s2], *expected, &name);
            simple(&[s2, unit_str1], *expected, &name);
        }
    }

    #[test]
    fn empty() {
        let mut t = AddressTranslator::new();
        assert_eq!(t.initialize(vec![]), S::Success);
        let fake = t.fake_offset_begin();
        assert_eq!(t.offset_to_rva(0), INVALID_RVA);
        assert_eq!(t.offset_to_rva(100), INVALID_RVA);
        assert_eq!(t.rva_to_offset(0), INVALID_OFFSET);
        assert_eq!(t.rva_to_offset(100), INVALID_OFFSET);
        assert_eq!(t.offset_to_rva(fake), INVALID_RVA);
    }

    #[test]
    fn single() {
        let mut t = AddressTranslator::new();
        assert_eq!(t.initialize(vec![u(10, 20, 100, 20)]), S::Success);
        assert_eq!(t.fake_offset_begin(), 30);
        for (i, e) in [(0, INVALID_RVA), (9, INVALID_RVA), (10, 100), (20, 110), (29, 119), (30, INVALID_RVA)] {
            assert_eq!(t.offset_to_rva(i), e);
        }
        for (i, e) in [
            (0, INVALID_OFFSET),
            (99, INVALID_OFFSET),
            (100, 10),
            (110, 20),
            (119, 29),
            (120, INVALID_OFFSET),
        ] {
            assert_eq!(t.rva_to_offset(i), e);
        }
    }

    #[test]
    fn single_dangling_rva() {
        let mut t = AddressTranslator::new();
        assert_eq!(t.initialize(vec![u(10, 20, 100, 27)]), S::Success);
        let f = t.fake_offset_begin();
        assert_eq!(f, 30);
        for (i, e) in [
            (0, INVALID_RVA),
            (9, INVALID_RVA),
            (10, 100),
            (20, 110),
            (29, 119),
            (30, INVALID_RVA),
            (f + 100, INVALID_RVA),
            (f + 119, INVALID_RVA),
            (f + 120, 120),
            (f + 126, 126),
            (f + 127, INVALID_RVA),
        ] {
            assert_eq!(t.offset_to_rva(i), e, "{i}");
        }
        for (i, e) in [
            (0, INVALID_OFFSET),
            (99, INVALID_OFFSET),
            (100, 10),
            (110, 20),
            (119, 29),
            (120, f + 120),
            (126, f + 126),
            (127, INVALID_OFFSET),
        ] {
            assert_eq!(t.rva_to_offset(i), e, "{i}");
        }
    }

    #[test]
    fn basic_usage() {
        let mut t = AddressTranslator::new();
        let r = t.initialize(vec![
            u(10, 20, 200, 25),
            u(40, 30, 300, 20),
            u(50, 20, 310, 20),
            u(70, 40, 100, 20),
            u(90, 20, 120, 20),
        ]);
        assert_eq!(r, S::Success);
        let f = t.fake_offset_begin();
        assert_eq!(f, 110);
        for (i, e) in [
            (0, INVALID_RVA),
            (9, INVALID_RVA),
            (10, 200),
            (20, 210),
            (29, 219),
            (30, INVALID_RVA),
            (39, INVALID_RVA),
            (40, 300),
            (55, 315),
            (69, 329),
            (70, 100),
            (90, 120),
            (109, 139),
            (110, INVALID_RVA),
            (f + 220, 220),
            (f + 224, 224),
            (f + 225, INVALID_RVA),
        ] {
            assert_eq!(t.offset_to_rva(i), e, "{i}");
        }
        for (i, e) in [
            (0, INVALID_OFFSET),
            (99, INVALID_OFFSET),
            (100, 70),
            (120, 90),
            (139, 109),
            (140, INVALID_OFFSET),
            (199, INVALID_OFFSET),
            (200, 10),
            (210, 20),
            (219, 29),
            (225, INVALID_OFFSET),
            (299, INVALID_OFFSET),
            (300, 40),
            (315, 55),
            (329, 69),
            (330, INVALID_OFFSET),
            (220, f + 220),
            (224, f + 224),
            (225, INVALID_OFFSET),
        ] {
            assert_eq!(t.rva_to_offset(i), e, "{i}");
        }
    }

    #[test]
    fn overflow() {
        let mut t = AddressTranslator::new();
        assert_eq!(t.initialize(vec![u(0, 0xC000_0000, 0, 0xC000_0000)]), S::ErrorOverflow);
        let mut t = AddressTranslator::new();
        assert_eq!(t.initialize(vec![u(0, 0, 0, 0xC000_0000)]), S::ErrorOverflow);
        let mut t = AddressTranslator::new();
        assert_eq!(
            t.initialize(vec![u(32, 0, 32, 0x5000_0000), u(0x5000_0000, 16, 0, 16)]),
            S::ErrorFakeOffsetBeginTooLarge
        );
    }

    #[test]
    fn add_unit_as_string() {
        let mut t = AddressTranslator::new();
        assert_eq!(init_with_strings(&mut t, &["..A..|.aaa."]), S::Success);
        assert_eq!(t.units_sorted_by_offset()[0], u(2, 1, 1, 3));
        let mut t = AddressTranslator::new();
        assert_eq!(init_with_strings(&mut t, &[".....!...|.bbbbbb..."]), S::Success);
        assert_eq!(t.units_sorted_by_offset()[0], u(5, 0, 1, 6));
    }

    #[test]
    fn overlap_from_comment() {
        let ok = S::Success;
        let cases = [
            ("..ssssffff..", "..SSSSFFFF..", ok),
            ("..ssssffff..", "..SSSS..FFFF..", ok),
            ("..ssssffff..", "..FFFF..SSSS..", ok),
            ("..ssssffff..", "..SSOOFF..", S::ErrorBadOverlap),
            ("..sssooofff..", "..SSSOOOFFF..", ok),
            ("..sssooofff..", "..SSSSSOFFFFF..", S::ErrorBadOverlap),
            ("..sssooofff..", "..FFOOOOSS..", S::ErrorBadOverlap),
            ("..sssooofff..", "..SSSOOOF..", ok),
            ("..sssooosss..", "..SSSOOOS..", ok),
            ("..sssooofff..", "..SSSOO..", ok),
            ("..sssooofff..", "..SSSOFFF..", S::ErrorBadOverlapDanglingRva),
            ("..sssooosss..", "..SSSOOSSSS..", S::ErrorBadOverlapDanglingRva),
            ("..oooooo..", "..OOO..", ok),
        ];
        for (idx, (rva, off, expected)) in cases.iter().enumerate() {
            let base = format!("{off}|{rva}");
            let to_period = |s: &str, ch: char| s.replace(ch, ".");
            let s1 = to_period(&to_period(&base, 'S'), 's');
            let s2 = to_period(&to_period(&base, 'F'), 'f');
            simple(&[&s1, &s2], *expected, &format!("Case #{idx}"));
        }
    }

    #[test]
    fn overlap() {
        let ok = S::Success;
        let bad = S::ErrorBadOverlap;
        two_unit(
            "....AAA.......|.....aaa......",
            &[
                ("....BBB.......|.....bbb......", ok),
                ("..BBB.........|...bbb........", ok),
                ("......BBB.....|.......bbb....", ok),
                ("..BBBBBBBBB...|...bbb........", ok),
                ("......BBBBBBBB|.......bbb....", ok),
                ("....BBB.......|.......bbb....", bad),
                ("..BBB.........|.......bbb....", bad),
                (".......BBB....|.......bbb....", bad),
                ("....BBB.......|..........bbb.", bad),
                ("..........BBB.|.......bbb....", bad),
                ("......BBB.....|.....bbb......", bad),
                ("......BBB.....|..bbb.........", bad),
                ("......BBB.....|bbb...........", bad),
                ("BBB...........|bbb...........", ok),
                ("........BBB...|.........bbb..", ok),
                ("BBB...........|..........bbb.", ok),
                (".BBB..........|..bbb.........", ok),
                (".......BBB....|........bbb...", ok),
                (".BBB..........|........bbb...", ok),
                ("BBBBBB........|bbb...........", ok),
                ("........BBBB..|.........bbb..", ok),
                ("BBBBBB........|..........bbb.", ok),
                (".BBBBBB.......|..bbb.........", ok),
                (".......BBBBB..|........bbb...", ok),
                ("..BBB.........|........bbb...", bad),
                ("...BB.........|....bb........", ok),
                ("....BB........|.....bb.......", ok),
                (".......BB.....|........bb....", ok),
                ("...BBBBBB.....|....bbbbbb....", ok),
                ("..BBBBBB......|...bbbbbb.....", ok),
                ("......BBBBBB..|.......bbbbbb.", ok),
                ("BBBBBBBBBBBBBB|bbbbbbbbbbbbbb", bad),
                ("B.............|b.............", ok),
                ("B.............|.............b", ok),
                ("....B.........|.....b........", ok),
                ("....B.........|......b.......", bad),
                ("....BBB.......|.....bb.......", ok),
                ("....BBBB......|.....bbb......", ok),
                (".........BBBBB|.b............", ok),
                ("....AAA.......|.....!........", ok),
                ("....!.........|.....!........", ok),
                ("....!.........|..........!...", ok),
            ],
        );
    }

    #[test]
    fn overlap_offset_multiple() {
        simple(&["A..|a....", ".A.|..a..", "..A|....a"], S::Success, "0");
        simple(&["..A|a....", ".AA|..a..", "AAA|....a"], S::Success, "1");
        simple(&["A..|a....", ".A.|..a..", ".A.|....a"], S::ErrorBadOverlap, "2");
    }

    #[test]
    fn overlap_dangling() {
        let ok = S::Success;
        let dang = S::ErrorBadOverlapDanglingRva;
        let bad = S::ErrorBadOverlap;
        two_unit(
            "....AAA.......|.....aaaaaa...",
            &[
                ("....BBB.......|.....bbbbbb...", ok),
                ("....BBB.......|.....bbbbb....", ok),
                ("....BBB.......|.....bbbb.....", ok),
                ("....BBB.......|.....bbb......", ok),
                (".....BBB......|......bbb.....", dang),
                (".....BB.......|......bbb.....", ok),
                ("....BBB.......|.....bbbbbbbb.", ok),
                ("..BBBBB.......|...bbbbbbbb...", ok),
                ("......!.......|.bbb..........", bad),
                ("..BBBBB.......|...bbbbb......", ok),
                (".......BBB....|.bbb..........", ok),
                (".......BBB....|.bbbb.........", ok),
                (".......!......|.bbbb.........", ok),
                ("......!.......|.......!......", ok),
                ("......!.......|.......b......", dang),
                ("......B.......|.......b......", ok),
                ("......BBBB....|.......bbbb...", dang),
                ("......BB......|.......bb.....", dang),
                ("......BB......|bb............", bad),
            ],
        );
    }

    fn permutations(items: &mut Vec<&'static str>, k: usize, out: &mut Vec<Vec<&'static str>>) {
        if k == items.len() {
            out.push(items.clone());
            return;
        }
        for i in k..items.len() {
            items.swap(k, i);
            permutations(items, k + 1, out);
            items.swap(k, i);
        }
    }

    #[test]
    fn merge() {
        let mut c1 = vec![
            "AAA.......|.aaa......",
            "AA........|.aa.......",
            "..AAA.....|...aaa....",
            "....A.....|.....a....",
            ".....AAA..|......aaa.",
            "........A.|.........a",
        ];
        let mut perms = Vec::new();
        permutations(&mut c1, 0, &mut perms);
        assert_eq!(perms.len(), 720);
        for p in &perms {
            let mut t = AddressTranslator::new();
            assert_eq!(init_with_strings(&mut t, p), S::Success);
            assert_eq!(t.fake_offset_begin(), 9);
            let e = u(0, 9, 1, 9);
            assert_eq!(t.units_sorted_by_offset(), &[e]);
            assert_eq!(t.units_sorted_by_rva(), &[e]);
        }

        let mut c2 = vec![
            ".....A..|.a......",
            "......A.|..a.....",
            "A.......|...a....",
            ".A......|....a...",
            "..A.....|.....a..",
        ];
        let mut perms = Vec::new();
        permutations(&mut c2, 0, &mut perms);
        for p in &perms {
            let mut t = AddressTranslator::new();
            assert_eq!(init_with_strings(&mut t, p), S::Success);
            assert_eq!(t.fake_offset_begin(), 7);
            let e1 = u(0, 3, 3, 3);
            let e2 = u(5, 2, 1, 2);
            assert_eq!(t.units_sorted_by_offset(), &[e1, e2]);
            assert_eq!(t.units_sorted_by_rva(), &[e2, e1]);
        }
    }

    #[test]
    fn rva_validity() {
        let mut t = AddressTranslator::new();
        assert_eq!(t.initialize(vec![u(0, 8, 0x1000, 8), u(8, 8, 0x3000, 12)]), S::Success);
        assert!(t.is_rva_valid(0x1000));
        assert!(t.is_rva_valid(0x1007));
        assert!(!t.is_rva_valid(0x1008));
        assert!(t.is_rva_valid(0x300B));
        assert!(!t.is_rva_valid(INVALID_RVA));
    }
}
