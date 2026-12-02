//! Verified port of the x86 / x64 parts of `rel32_finder.{h,cc}`
//! (`Abs32GapFinder`, `Rel32Finder` + `Rel32FinderIntel`). C++ iterators are
//! offsets from the image start. T1: total, no panic, terminating; the
//! `measure()` / strict-progress postconditions give termination of the
//! callers' loops.

use vstd::prelude::*;

use super::address_translator::AddressTranslator;
use super::lower_bound;
use super::type_win_pe::read_u32;

verus! {

/// `Abs32GapFinder`: gaps between abs32 reference bodies in `[begin, end)`.
#[derive(Clone, Copy)]
pub struct Abs32GapFinder<'a> {
    pub region_end: usize,
    pub cur_lo: usize,
    pub abs32_locations: &'a [u32],
    pub abs32_cur: usize,
    pub abs32_width: usize,
    /// Cached gap `[gap_lo, gap_hi)` of the last successful `find_next`.
    pub gap_lo: usize,
    pub gap_hi: usize,
}

impl<'a> Abs32GapFinder<'a> {
    pub open spec fn wf(&self) -> bool {
        &&& self.abs32_cur <= self.abs32_locations.len()
        &&& self.abs32_width <= 8
    }

    /// Strictly decreases on every successful `find_next`.
    pub open spec fn measure(&self) -> int {
        2 * (self.abs32_locations.len() - self.abs32_cur) + if self.cur_lo < self.region_end {
            1int
        } else {
            0int
        }
    }

    /// `abs32_locations` must be sorted and non-overlapping (semantic only).
    pub fn new(begin: usize, end: usize, abs32_locations: &'a [u32], abs32_width: usize) -> (r: Self)
        requires
            abs32_width <= 8,
        ensures
            r.wf(),
            r.abs32_locations == abs32_locations,
            r.region_end == end,
            r.abs32_width == abs32_width,
    {
        let abs32_cur = lower_bound(abs32_locations, begin);
        let mut cur_lo = begin;
        if abs32_cur > 0 {
            let cand = abs32_locations[abs32_cur - 1] as usize + abs32_width;
            if cand > cur_lo {
                cur_lo = cand;
            }
        }
        Abs32GapFinder {
            region_end: end,
            cur_lo,
            abs32_locations,
            abs32_cur,
            abs32_width,
            gap_lo: begin,
            gap_hi: begin,
        }
    }

    /// Searches for the next gap, returning whether one was found.
    pub fn find_next(&mut self) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).abs32_locations == old(self).abs32_locations,
            final(self).region_end == old(self).region_end,
            final(self).abs32_width == old(self).abs32_width,
            r ==> final(self).gap_lo <= final(self).gap_hi,
            r ==> final(self).measure() < old(self).measure(),
    {
        while self.abs32_cur != self.abs32_locations.len()
            && (self.abs32_locations[self.abs32_cur] as usize) < self.region_end
            invariant
                self.wf(),
                self.abs32_locations == old(self).abs32_locations,
                self.region_end == old(self).region_end,
                self.abs32_width == old(self).abs32_width,
                self.abs32_cur >= old(self).abs32_cur,
                self.abs32_cur == old(self).abs32_cur ==> self.cur_lo == old(self).cur_lo,
            decreases self.abs32_locations.len() - self.abs32_cur,
        {
            let hi = self.abs32_locations[self.abs32_cur] as usize;
            // Locations are non-overlapping, so |hi >= cur_lo|; stay safe anyway.
            let gap_hi = if hi > self.cur_lo {
                hi
            } else {
                self.cur_lo
            };
            self.gap_lo = self.cur_lo;
            self.gap_hi = gap_hi;
            self.cur_lo = hi + self.abs32_width;
            self.abs32_cur += 1;
            if self.gap_lo != self.gap_hi {
                return true;
            }
        }
        // Emit final segment.
        if self.cur_lo < self.region_end {
            self.gap_lo = self.cur_lo;
            self.gap_hi = self.region_end;
            self.cur_lo = self.region_end;
            return true;
        }
        false
    }
}

/// `Rel32FinderIntel::Result`.
#[derive(Clone, Copy)]
pub struct Rel32IntelResult {
    pub location: u32,
    pub target_rva: u32,
    /// Whether the target may lie outside the section of the location.
    pub can_point_outside_section: bool,
}

/// `Rel32FinderX86` (`x64 == false`) / `Rel32FinderX64` (`x64 == true`): the
/// generic `Rel32Finder` loop with the Intel scanner inlined. The image and
/// translator are passed to each call (they are not stored).
#[derive(Clone, Copy)]
pub struct Rel32FinderIntel {
    pub x64: bool,
    pub region_begin: usize,
    pub region_end: usize,
    pub accept_it: usize,
    pub rel32: Rel32IntelResult,
}

impl Rel32FinderIntel {
    pub open spec fn wf(&self) -> bool {
        &&& self.region_begin <= self.region_end
        &&& self.accept_it <= self.region_end
    }

    pub fn new(x64: bool) -> (r: Self)
        ensures
            r.wf(),
            r.x64 == x64,
    {
        Rel32FinderIntel {
            x64,
            region_begin: 0,
            region_end: 0,
            accept_it: 0,
            rel32: Rel32IntelResult { location: 0, target_rva: 0, can_point_outside_section: false },
        }
    }

    /// Assigns the scan region `[begin, end)` (image offsets).
    pub fn set_region(&mut self, begin: usize, end: usize)
        requires
            old(self).wf(),
            begin <= end,
        ensures
            final(self).wf(),
            final(self).x64 == old(self).x64,
            final(self).region_begin == begin,
            final(self).region_end == end,
    {
        self.region_begin = begin;
        self.region_end = end;
        self.accept_it = begin;
    }

    /// `Rel32FinderIntel::SetResult`: records the rel32 at `cursor + opcode_size`
    /// and returns `(reject, accept)`.
    fn set_result(
        &mut self,
        image: &[u8],
        translator: &AddressTranslator,
        cursor: usize,
        opcode_size: usize,
        can_point_outside_section: bool,
    ) -> (r: Option<(usize, usize)>)
        requires
            opcode_size <= 2,
            cursor + opcode_size + 4 <= image.len(),
        ensures
            final(self).x64 == old(self).x64,
            final(self).region_begin == old(self).region_begin,
            final(self).region_end == old(self).region_end,
            final(self).accept_it == old(self).accept_it,
            r matches Some((rej, acc)) ==> rej == cursor + 1 && acc == cursor + opcode_size + 4,
    {
        let location = cursor + opcode_size;
        let loc32 = location as u32;
        let location_rva = translator.offset_to_rva(loc32);
        let disp = match read_u32(image, location) {
            Some(d) => d,
            None => {
                return None;
            },
        };
        let target_rva = location_rva.wrapping_add(4).wrapping_add(disp);
        self.rel32 = Rel32IntelResult { location: loc32, target_rva, can_point_outside_section };
        Some((cursor + 1, cursor + opcode_size + 4))
    }

    /// `Rel32FinderIntel::Scan` over `[region_begin, region_end)`.
    fn scan(&mut self, image: &[u8], translator: &AddressTranslator) -> (r: Option<(usize, usize)>)
        requires
            old(self).wf(),
        ensures
            final(self).x64 == old(self).x64,
            final(self).region_begin == old(self).region_begin,
            final(self).region_end == old(self).region_end,
            final(self).accept_it == old(self).accept_it,
            r matches Some((rej, acc)) ==> old(self).region_begin < rej && rej <= acc && acc
                <= old(self).region_end,
    {
        let end = if self.region_end < image.len() {
            self.region_end
        } else {
            image.len()
        };
        let mut cursor = self.region_begin;
        while cursor < end
            invariant
                self.x64 == old(self).x64,
                self.region_begin == old(self).region_begin,
                self.region_end == old(self).region_end,
                self.accept_it == old(self).accept_it,
                old(self).region_begin <= cursor,
                end <= image.len(),
                end <= self.region_end,
            decreases end - cursor,
        {
            // Heuristic rel32 detection by looking for opcodes that use them.
            if end - cursor >= 5 {
                let b0 = image[cursor];
                if b0 == 0xE8 || b0 == 0xE9 {
                    // JMP rel32; CALL rel32
                    return self.set_result(image, translator, cursor, 1, false);
                }
            }
            if end - cursor >= 6 {
                let b0 = image[cursor];
                let b1 = image[cursor + 1];
                if b0 == 0x0F && (b1 & 0xF0) == 0x80 {
                    // Jcc long form
                    return self.set_result(image, translator, cursor, 2, false);
                } else if self.x64 && ((b0 == 0xFF && (b1 == 0x15 || b1 == 0x25)) || ((b0 == 0x89
                    || b0 == 0x8B || b0 == 0x8D) && (b1 & 0xC7) == 0x05)) {
                    // 6-byte instructions with a [rip+disp32] operand (CALL/JMP
                    // QWORD PTR, MOV, LEA); these may point outside the section.
                    return self.set_result(image, translator, cursor, 2, true);
                }
            }
            cursor += 1;
        }
        None
    }

    /// `Rel32Finder::FindNext`. On `true`, `rel32` holds the result and the
    /// scan position strictly advanced.
    pub fn find_next(&mut self, image: &[u8], translator: &AddressTranslator) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).x64 == old(self).x64,
            final(self).region_end == old(self).region_end,
            r ==> final(self).region_begin > old(self).region_begin && final(self).accept_it
                >= final(self).region_begin,
            !r ==> final(self).region_begin == final(self).region_end,
    {
        match self.scan(image, translator) {
            None => {
                self.region_begin = self.region_end;
                false
            },
            Some((rej, acc)) => {
                self.region_begin = rej;
                self.accept_it = acc;
                true
            },
        }
    }

    /// Keeps the last result: the next scan resumes at the accept position.
    pub fn accept(&mut self)
        requires
            old(self).wf(),
            old(self).accept_it >= old(self).region_begin,
        ensures
            final(self).wf(),
            final(self).x64 == old(self).x64,
            final(self).region_end == old(self).region_end,
            final(self).region_begin >= old(self).region_begin,
            final(self).rel32 == old(self).rel32,
    {
        self.region_begin = self.accept_it;
    }
}

} // verus!
