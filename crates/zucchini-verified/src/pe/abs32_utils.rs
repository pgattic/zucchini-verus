//! Verified port of `abs32_utils.{h,cc}`: absolute-address ("abs32")
//! reference helpers for Win32 PE (T1: total, no panic).

use vstd::prelude::*;

use super::address_translator::{AddressTranslator, INVALID_OFFSET, INVALID_RVA, RVA_BOUND};
use super::type_win_pe::{read_u32, read_u64};
use super::{lower_bound, Fatal};
use crate::disasm_model::Reference;

verus! {

/// `Bitness`: the value is the width in bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Bitness {
    Bit32,
    Bit64,
}

impl Bitness {
    /// `WidthOf`.
    pub fn width(self) -> (r: u32)
        ensures
            r == 4 || r == 8,
            self is Bit32 ==> r == 4,
            self is Bit64 ==> r == 8,
    {
        match self {
            Bitness::Bit32 => 4,
            Bitness::Bit64 => 8,
        }
    }
}

/// `AbsoluteAddress`: a 32- or 64-bit virtual address with an image base.
#[derive(Clone, Copy)]
pub struct AbsoluteAddress {
    pub bitness: Bitness,
    pub image_base: u64,
    pub value: u64,
}

impl AbsoluteAddress {
    pub open spec fn wspec(&self) -> int {
        if self.bitness is Bit32 { 4 } else { 8 }
    }

    /// Fails (C++ `CHECK`) if a 32-bit image base does not fit in 32 bits.
    pub fn new(bitness: Bitness, image_base: u64) -> (r: Result<Self, Fatal>) {
        if bitness == Bitness::Bit32 && image_base >= 0x1_0000_0000u64 {
            return Err(Fatal {});
        }
        Ok(AbsoluteAddress { bitness, image_base, value: image_base })
    }

    pub fn width(&self) -> (r: u32) {
        self.bitness.width()
    }

    pub fn value(&self) -> (r: u64) {
        self.value
    }

    /// Exposed for testing (`mutable_value`).
    pub fn set_value(&mut self, v: u64) {
        self.value = v;
    }

    /// Translates `rva` to an address; on failure `value` is left unchanged.
    pub fn from_rva(&mut self, rva: u32) -> (r: bool) {
        if rva >= RVA_BOUND {
            return false;
        }
        let value = self.image_base.wrapping_add(rva as u64);
        let cmp = if self.bitness == Bitness::Bit32 {
            value & 0xFFFF_FFFFu64
        } else {
            value
        };
        if cmp < self.image_base {
            return false;
        }
        self.value = value;
        true
    }

    /// The RVA for `value`, or [`INVALID_RVA`].
    pub fn to_rva(&self) -> (r: u32) {
        if self.value < self.image_base {
            return INVALID_RVA;
        }
        let raw = self.value - self.image_base;
        if raw >= RVA_BOUND as u64 {
            return INVALID_RVA;
        }
        raw as u32
    }

    /// Reads the address at `image[offset]` into `value`.
    pub fn read(&mut self, offset: u32, image: &[u8]) -> (r: bool)
        ensures
            r <==> offset as int + old(self).wspec() <= image@.len(),
    {
        let v = match self.bitness {
            Bitness::Bit32 => match read_u32(image, offset as usize) {
                Some(x) => Some(x as u64),
                None => None,
            },
            Bitness::Bit64 => read_u64(image, offset as usize),
        };
        match v {
            Some(v) => {
                self.value = v;
                true
            },
            None => false,
        }
    }

    /// Writes `value` to `image[offset]`; only `image[offset .. offset+width]`
    /// is modified.
    pub fn write(&self, offset: u32, image: &mut [u8]) -> (r: bool)
        ensures
            final(image)@.len() == old(image)@.len(),
            r <==> offset as int + self.wspec() <= old(image)@.len(),
            forall|j: int|
                0 <= j < old(image)@.len() && !(offset <= j < offset as int + self.wspec())
                    ==> #[trigger] final(image)@[j] == old(image)@[j],
    {
        let off = offset as usize;
        let w = self.bitness.width() as usize;
        if off > image.len() || image.len() - off < w {
            return false;
        }
        let v = self.value;
        image[off] = (v & 0xFF) as u8;
        image[off + 1] = ((v >> 8u64) & 0xFF) as u8;
        image[off + 2] = ((v >> 16u64) & 0xFF) as u8;
        image[off + 3] = ((v >> 24u64) & 0xFF) as u8;
        if let Bitness::Bit64 = self.bitness {
            image[off + 4] = ((v >> 32u64) & 0xFF) as u8;
            image[off + 5] = ((v >> 40u64) & 0xFF) as u8;
            image[off + 6] = ((v >> 48u64) & 0xFF) as u8;
            image[off + 7] = ((v >> 56u64) & 0xFF) as u8;
        }
        true
    }
}

/// A unit of [`Abs32RvaExtractorWin32`].
#[derive(Clone, Copy)]
pub struct Abs32Unit {
    pub location: u32,
    pub target_rva: u32,
}

/// `Abs32RvaExtractorWin32`: visits sorted abs32 `locations[cur..end]`.
#[derive(Clone, Copy)]
pub struct Abs32RvaExtractorWin32<'a> {
    pub image: &'a [u8],
    pub addr: AbsoluteAddress,
    pub locations: &'a [u32],
    pub cur: usize,
    pub end: usize,
}

impl<'a> Abs32RvaExtractorWin32<'a> {
    pub open spec fn wf(&self) -> bool {
        &&& self.cur <= self.locations.len()
        &&& self.end <= self.locations.len()
    }

    /// `lo > hi`, or `lo` / `hi` straddling a reference body, are C++
    /// `CHECK`s (`Err`).
    pub fn new(
        image: &'a [u8],
        addr: AbsoluteAddress,
        locations: &'a [u32],
        lo: u32,
        hi: u32,
    ) -> (r: Result<Self, Fatal>)
        ensures
            r matches Ok(x) ==> x.wf() && x.image == image && x.locations == locations,
    {
        if lo > hi {
            return Err(Fatal {});
        }
        let width = addr.width();
        let cur = lower_bound(locations, lo as usize);
        if !(cur == 0 || lo.wrapping_sub(locations[cur - 1]) >= width) {
            return Err(Fatal {});
        }
        let end = lower_bound(locations, hi as usize);
        if !(end == 0 || hi.wrapping_sub(locations[end - 1]) >= width) {
            return Err(Fatal {});
        }
        Ok(Abs32RvaExtractorWin32 { image, addr, locations, cur, end })
    }

    pub fn get_next(&mut self) -> (r: Option<Abs32Unit>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).image == old(self).image,
            final(self).locations == old(self).locations,
            final(self).end == old(self).end,
            final(self).cur >= old(self).cur,
            r is Some ==> final(self).cur > old(self).cur,
    {
        while self.cur < self.end
            invariant
                self.wf(),
                self.image == old(self).image,
                self.locations == old(self).locations,
                self.end == old(self).end,
                self.cur >= old(self).cur,
            decreases self.end - self.cur,
        {
            let location = self.locations[self.cur];
            self.cur += 1;
            if !self.addr.read(location, self.image) {
                continue ;
            }
            let target_rva = self.addr.to_rva();
            if target_rva == INVALID_RVA {
                continue ;
            }
            return Some(Abs32Unit { location, target_rva });
        }
        None
    }
}

/// `Abs32ReaderWin32`.
#[derive(Clone, Copy)]
pub struct Abs32ReaderWin32<'a> {
    pub extractor: Abs32RvaExtractorWin32<'a>,
    pub translator: &'a AddressTranslator,
}

impl<'a> Abs32ReaderWin32<'a> {
    pub open spec fn wf(&self) -> bool {
        self.extractor.wf()
    }

    pub fn new(extractor: Abs32RvaExtractorWin32<'a>, translator: &'a AddressTranslator) -> (r: Self)
        ensures
            r.extractor == extractor,
    {
        Abs32ReaderWin32 { extractor, translator }
    }

    pub fn get_next(&mut self) -> (r: Option<Reference>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).extractor.cur >= old(self).extractor.cur,
            final(self).extractor.locations == old(self).extractor.locations,
            r is Some ==> final(self).extractor.cur > old(self).extractor.cur,
    {
        loop
            invariant
                self.wf(),
                self.extractor.locations == old(self).extractor.locations,
                self.extractor.cur >= old(self).extractor.cur,
            decreases self.extractor.locations.len() - self.extractor.cur,
        {
            match self.extractor.get_next() {
                None => {
                    return None;
                },
                Some(unit) => {
                    let target = self.translator.rva_to_offset(unit.target_rva);
                    if target != INVALID_OFFSET {
                        return Some(Reference { location: unit.location, target });
                    }
                },
            }
        }
    }
}

/// `Abs32WriterWin32`. Stateful like C++ (`AbsoluteAddress::value_` persists
/// across calls, so a failed `FromRva` writes the previous value).
pub struct Abs32WriterWin32 {
    pub addr: AbsoluteAddress,
    pub translator: AddressTranslator,
}

impl Abs32WriterWin32 {
    pub fn new(addr: AbsoluteAddress, translator: AddressTranslator) -> (r: Self) {
        Abs32WriterWin32 { addr, translator }
    }

    /// Out-of-range writes are silently ignored (as in C++). Only
    /// `image[location .. location+width]` is modified.
    pub fn put_next(&mut self, image: &mut [u8], r: Reference)
        ensures
            final(image)@.len() == old(image)@.len(),
            forall|j: int|
                0 <= j < old(image)@.len() && !(r.location <= j < r.location as int + 8)
                    ==> #[trigger] final(image)@[j] == old(image)@[j],
    {
        let target_rva = self.translator.offset_to_rva(r.target);
        if target_rva != INVALID_RVA {
            let _ = self.addr.from_rva(target_rva);
            let _ = self.addr.write(r.location, image);
        }
    }
}

/// `RemoveUntranslatableAbs32`: keeps only locations whose target is a valid
/// RVA translatable to an offset; returns the number removed.
pub fn remove_untranslatable_abs32(
    image: &[u8],
    addr: AbsoluteAddress,
    translator: &AddressTranslator,
    locations: &mut Vec<u32>,
) -> (r: Result<usize, Fatal>)
    ensures
        r matches Ok(n) ==> final(locations)@.len() + n == old(locations)@.len(),
        r is Err ==> final(locations)@ == old(locations)@,
{
    if image.len() > 0xFFFF_FFFF {
        return Err(Fatal {});
    }
    let size = image.len() as u32;
    let mut kept: Vec<u32> = Vec::new();
    {
        let extractor = match Abs32RvaExtractorWin32::new(image, addr, locations.as_slice(), 0, size) {
            Ok(e) => e,
            Err(e) => {
                return Err(e);
            },
        };
        let mut reader = Abs32ReaderWin32::new(extractor, translator);
        let ghost p0 = reader.extractor.cur;
        loop
            invariant
                reader.wf(),
                reader.extractor.locations@.len() == old(locations)@.len(),
                kept@.len() + p0 <= reader.extractor.cur,
            decreases reader.extractor.locations.len() - reader.extractor.cur,
        {
            match reader.get_next() {
                None => {
                    break ;
                },
                Some(r) => {
                    kept.push(r.location);
                },
            }
        }
    }
    let removed = locations.len() - kept.len();
    *locations = kept;
    Ok(removed)
}

/// `RemoveOverlappingAbs32Locations`: `locations` must be sorted. Returns the
/// number of removed entries.
pub fn remove_overlapping_abs32_locations(width: u32, locations: &mut Vec<u32>) -> (r: usize)
    ensures
        final(locations)@.len() + r == old(locations)@.len(),
{
    let n = locations.len();
    if n <= 1 {
        return 0;
    }
    let mut slow: usize = 0;
    let mut fast: usize = 1;
    loop
        invariant_except_break
            slow < fast,
        invariant
            n == locations.len(),
            slow <= fast,
            fast <= n,
        decreases n - fast,
    {
        // Find next good location.
        let ghost f0 = fast;
        while fast != n && locations[fast].wrapping_sub(locations[slow]) < width
            invariant
                n == locations.len(),
                slow < fast,
                fast <= n,
                fast >= f0,
            decreases n - fast,
        {
            fast += 1;
        }
        // Advance |slow|. For the last iteration this becomes the new sentinel.
        slow += 1;
        if fast == n {
            break ;
        }
        // Compactify good locations (potentially overwrite bad locations).
        if slow != fast {
            let v = locations[fast];
            locations.set(slow, v);
        }
        fast += 1;
    }
    let removed = n - slow;
    locations.truncate(slow);
    removed
}

} // verus!
