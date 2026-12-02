//! Verified port of the ARM parts of `rel32_finder.{h,cc}`: `Rel32FinderArm`,
//! `Rel32FinderAArch32` (ARM and THUMB2 modes) and `Rel32FinderAArch64`, as one
//! monolithic finder (the generic `Rel32Finder` loop with the scanner inlined,
//! like `pe::rel32_finder::Rel32FinderIntel`). The gap finder is
//! `pe::rel32_finder::Abs32GapFinder`. T1: total, terminating, in-bounds.

use vstd::prelude::*;

use super::utils::*;
use crate::pe::address_translator::AddressTranslator;

verus! {

/// Which instruction set the finder scans.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ArmFinderMode {
    /// `Rel32FinderAArch32`, ARM mode (A24).
    AArch32Arm,
    /// `Rel32FinderAArch32`, THUMB2 mode (T8, T11, T20, T24).
    AArch32Thumb2,
    /// `Rel32FinderAArch64` (Immd14, Immd19, Immd26).
    AArch64,
}

/// `Rel32FinderArm::Result`; `addr_type == None` is `ADDR_NONE` (empty result).
#[derive(Clone, Copy)]
pub struct Rel32ArmResult {
    pub location: u32,
    pub target_rva: u32,
    pub addr_type: Option<ArmAddrType>,
}

/// `Rel32Finder` with an ARM scanner. The image and translator are passed to each call.
#[derive(Clone, Copy)]
pub struct Rel32FinderArm {
    pub mode: ArmFinderMode,
    pub region_begin: usize,
    pub region_end: usize,
    pub accept_it: usize,
    pub rel32: Rel32ArmResult,
}

/// `IncrementForAlignCeil2` / `Ceil4` (`align` is 2 or 4).
fn increment_for_align_ceil(pos: usize, align: usize) -> (r: usize)
    requires
        align == 2 || align == 4,
    ensures
        r < align,
        (pos + r) % (align as int) == 0,
        pos + r < pos + align,
{
    if align == 4 {
        (4 - pos % 4) % 4
    } else {
        pos % 2
    }
}

/// `Rel32FinderArm::Scan` result: `Some((next_pos))` (reject == accept), `None` for the
/// empty result.
fn empty() -> (r: Rel32ArmResult) {
    Rel32ArmResult { location: 0xFFFF_FFFE, target_rva: 0xFFFF_FFFE, addr_type: None }
}

impl Rel32FinderArm {
    pub open spec fn wf(&self) -> bool {
        &&& self.region_begin <= self.region_end
        &&& self.accept_it <= self.region_end
    }

    pub fn new(mode: ArmFinderMode) -> (r: Self)
        ensures
            r.wf(),
            r.mode == mode,
    {
        Rel32FinderArm {
            mode,
            region_begin: 0,
            region_end: 0,
            accept_it: 0,
            rel32: empty(),
        }
    }

    /// Assigns the scan region `[begin, end)` (image offsets).
    pub fn set_region(&mut self, begin: usize, end: usize)
        requires
            old(self).wf(),
            begin <= end,
        ensures
            final(self).wf(),
            final(self).mode == old(self).mode,
            final(self).region_begin == begin,
            final(self).region_end == end,
    {
        self.region_begin = begin;
        self.region_end = end;
        self.accept_it = begin;
    }

    /// `Rel32FinderAArch32::Scan` in ARM mode over `[begin, end)` (`end <= image.len()`).
    /// `Some(next)`: result stored, `begin < next <= end`.
    fn scan_a32(&mut self, image: &[u8], translator: &AddressTranslator, begin: usize, end: usize)
        -> (r: Option<usize>)
        requires
            end <= image.len(),
        ensures
            final(self).mode == old(self).mode,
            final(self).region_begin == old(self).region_begin,
            final(self).region_end == old(self).region_end,
            final(self).accept_it == old(self).accept_it,
            r matches Some(n) ==> begin < n && n <= end,
    {
        // Guard against alignment potentially causing |cursor > region.end()|.
        if end < begin || end - begin < 4 {
            self.rel32 = empty();
            return None;
        }
        let mut cursor = begin + increment_for_align_ceil(begin, 4);
        while cursor <= end && end - cursor >= 4
            invariant
                self.mode == old(self).mode,
                self.region_begin == old(self).region_begin,
                self.region_end == old(self).region_end,
                self.accept_it == old(self).accept_it,
                begin <= cursor,
                end <= image.len(),
                begin < end,
            decreases end - cursor,
        {
            let offset = cursor as u32;
            let instr_rva = translator.offset_to_rva(offset);
            let code32 = match fetch_arm_code32(image, cursor) {
                Some(c) => c,
                None => {
                    break ;
                },
            };
            if let Some(target_rva) = read_a24(instr_rva, code32) {
                self.rel32 = Rel32ArmResult {
                    location: offset,
                    target_rva,
                    addr_type: Some(ArmAddrType::A24),
                };
                return Some(cursor + 4);
            }
            cursor += 4;
        }
        self.rel32 = empty();
        None
    }

    /// `Rel32FinderAArch32::Scan` in THUMB2 mode.
    fn scan_t32(&mut self, image: &[u8], translator: &AddressTranslator, begin: usize, end: usize)
        -> (r: Option<usize>)
        requires
            end <= image.len(),
        ensures
            final(self).mode == old(self).mode,
            final(self).region_begin == old(self).region_begin,
            final(self).region_end == old(self).region_end,
            final(self).accept_it == old(self).accept_it,
            r matches Some(n) ==> begin < n && n <= end,
    {
        if end < begin || end - begin < 2 {
            self.rel32 = empty();
            return None;
        }
        let mut cursor = begin + increment_for_align_ceil(begin, 2);
        while cursor <= end && end - cursor >= 2
            invariant
                self.mode == old(self).mode,
                self.region_begin == old(self).region_begin,
                self.region_end == old(self).region_end,
                self.accept_it == old(self).accept_it,
                begin <= cursor,
                end <= image.len(),
                begin < end,
            decreases end - cursor,
        {
            let offset = cursor as u32;
            let mut addr_type: Option<ArmAddrType> = None;
            let instr_rva = translator.offset_to_rva(offset);
            let code16 = match fetch_thumb2_code16(image, cursor) {
                Some(c) => c,
                None => {
                    break ;
                },
            };
            let instr_size = get_thumb2_instruction_size(code16);
            let mut target_rva: u32 = 0xFFFF_FFFE;
            if instr_size == 2 {
                // 16-bit THUMB2 instruction.
                if let Some(t) = read_t8(instr_rva, code16) {
                    target_rva = t;
                    addr_type = Some(ArmAddrType::T8);
                } else if let Some(t) = read_t11(instr_rva, code16) {
                    target_rva = t;
                    addr_type = Some(ArmAddrType::T11);
                }
            } else if end - cursor >= 4 {
                // 32-bit THUMB2 instruction.
                if let Some(code32) = fetch_thumb2_code32(image, cursor) {
                    if let Some(t) = read_t20(instr_rva, code32) {
                        target_rva = t;
                        addr_type = Some(ArmAddrType::T20);
                    } else if let Some(t) = read_t24(instr_rva, code32) {
                        target_rva = t;
                        addr_type = Some(ArmAddrType::T24);
                    }
                }
            }
            if addr_type.is_some() {
                self.rel32 = Rel32ArmResult { location: offset, target_rva, addr_type };
                return Some(cursor + instr_size);
            }
            if end - cursor >= instr_size {
                cursor += instr_size;
            } else {
                break;
            }
        }
        self.rel32 = empty();
        None
    }

    /// `Rel32FinderAArch64::Scan`.
    fn scan_a64(&mut self, image: &[u8], translator: &AddressTranslator, begin: usize, end: usize)
        -> (r: Option<usize>)
        requires
            end <= image.len(),
        ensures
            final(self).mode == old(self).mode,
            final(self).region_begin == old(self).region_begin,
            final(self).region_end == old(self).region_end,
            final(self).accept_it == old(self).accept_it,
            r matches Some(n) ==> begin < n && n <= end,
    {
        if end < begin || end - begin < 4 {
            self.rel32 = empty();
            return None;
        }
        let mut cursor = begin + increment_for_align_ceil(begin, 4);
        while cursor <= end && end - cursor >= 4
            invariant
                self.mode == old(self).mode,
                self.region_begin == old(self).region_begin,
                self.region_end == old(self).region_end,
                self.accept_it == old(self).accept_it,
                begin <= cursor,
                end <= image.len(),
                begin < end,
            decreases end - cursor,
        {
            let offset = cursor as u32;
            let instr_rva = translator.offset_to_rva(offset);
            let code32 = match fetch_arm_code32(image, cursor) {
                Some(c) => c,
                None => {
                    break ;
                },
            };
            let mut found: Option<(u32, ArmAddrType)> = None;
            if let Some(t) = read_immd14(instr_rva, code32) {
                found = Some((t, ArmAddrType::Immd14));
            } else if let Some(t) = read_immd19(instr_rva, code32) {
                found = Some((t, ArmAddrType::Immd19));
            } else if let Some(t) = read_immd26(instr_rva, code32) {
                found = Some((t, ArmAddrType::Immd26));
            }
            if let Some((target_rva, addr_type)) = found {
                self.rel32 = Rel32ArmResult {
                    location: offset,
                    target_rva,
                    addr_type: Some(addr_type),
                };
                return Some(cursor + 4);
            }
            cursor += 4;
        }
        self.rel32 = empty();
        None
    }

    /// `Rel32Finder::FindNext` with the mode's scanner. On `true`, `rel32` holds
    /// the result and the scan position strictly advanced; on `false`, `rel32` is empty.
    pub fn find_next(&mut self, image: &[u8], translator: &AddressTranslator) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).mode == old(self).mode,
            final(self).region_end == old(self).region_end,
            r ==> final(self).region_begin > old(self).region_begin && final(self).accept_it
                >= final(self).region_begin,
            !r ==> final(self).region_begin == final(self).region_end,
    {
        let end = if self.region_end < image.len() {
            self.region_end
        } else {
            image.len()
        };
        let begin = self.region_begin;
        let next = match self.mode {
            ArmFinderMode::AArch32Arm => self.scan_a32(image, translator, begin, end),
            ArmFinderMode::AArch32Thumb2 => self.scan_t32(image, translator, begin, end),
            ArmFinderMode::AArch64 => self.scan_a64(image, translator, begin, end),
        };
        match next {
            None => {
                self.region_begin = self.region_end;
                false
            },
            Some(n) => {
                self.region_begin = n;
                self.accept_it = n;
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
            final(self).mode == old(self).mode,
            final(self).region_end == old(self).region_end,
            final(self).region_begin >= old(self).region_begin,
            final(self).rel32 == old(self).rel32,
    {
        self.region_begin = self.accept_it;
    }
}

} // verus!
