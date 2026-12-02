//! Verified port of the ARM parts of `rel32_utils.{h,cc}`: `Rel32ReaderArm`,
//! `Rel32WriterArm`, `ArmCopyDisp` and `Rel32MixerArm`. T1: total, no panic,
//! terminating. Writers only modify `[location, location + width)`.

use vstd::prelude::*;

use super::utils::*;
use crate::disasm_model::Reference;
use crate::pe::address_translator::{AddressTranslator, INVALID_OFFSET};
use crate::pe::lower_bound;
use crate::pe::Fatal;

verus! {

/// `Rel32ReaderArm`: reads ARM rel32 references at sorted `locations` in
/// `[lo, hi)` (by location start only, as in C++). Locations whose code cannot
/// be fetched, cannot be read, or whose target does not translate to an offset
/// are skipped.
#[derive(Clone, Copy)]
pub struct Rel32ReaderArm<'a> {
    pub t: ArmAddrType,
    pub image: &'a [u8],
    pub translator: &'a AddressTranslator,
    pub hi: u32,
    pub locations: &'a [u32],
    pub current: usize,
}

impl<'a> Rel32ReaderArm<'a> {
    pub open spec fn wf(&self) -> bool {
        self.current <= self.locations.len()
    }

    pub fn new(
        t: ArmAddrType,
        image: &'a [u8],
        lo: u32,
        hi: u32,
        locations: &'a [u32],
        translator: &'a AddressTranslator,
    ) -> (r: Self)
        ensures
            r.wf(),
            r.t == t,
    {
        let current = lower_bound(locations, lo as usize);
        Rel32ReaderArm { t, image, translator, hi, locations, current }
    }

    pub fn get_next(&mut self) -> (r: Option<Reference>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).locations == old(self).locations,
            final(self).t == old(self).t,
            final(self).current >= old(self).current,
            r is Some ==> final(self).current > old(self).current,
    {
        while self.current < self.locations.len() && self.locations[self.current] < self.hi
            invariant
                self.wf(),
                self.locations == old(self).locations,
                self.hi == old(self).hi,
                self.t == old(self).t,
                self.current >= old(self).current,
            decreases self.locations.len() - self.current,
        {
            let location = self.locations[self.current];
            self.current += 1;
            // C++ would CHECK on an out-of-image location; skip instead.
            let code = match fetch(self.t, self.image, location as usize) {
                Some(c) => c,
                None => {
                    continue ;
                },
            };
            let instr_rva = self.translator.offset_to_rva(location);
            if let Some(target_rva) = read(self.t, instr_rva, code) {
                let target = self.translator.rva_to_offset(target_rva);
                if target != INVALID_OFFSET {
                    return Some(Reference { location, target });
                }
            }
        }
        None
    }
}

/// `Rel32WriterArm`. Owns its translator; the image is passed to `put_next`.
pub struct Rel32WriterArm {
    pub t: ArmAddrType,
    pub translator: AddressTranslator,
}

impl Rel32WriterArm {
    pub fn new(t: ArmAddrType, translator: AddressTranslator) -> (r: Self)
        ensures
            r.t == t,
    {
        Rel32WriterArm { t, translator }
    }

    /// Writes `r`. `Ok(true)` if the code was updated, `Ok(false)` if `write`
    /// rejected the target (C++ logs an error and leaves the code untouched),
    /// `Err` where C++ would abort (location outside the image). Only
    /// `image[location .. location + width)` is modified, and nothing on
    /// `Ok(false)` / `Err`.
    pub fn put_next_checked(&mut self, image: &mut [u8], r: Reference) -> (res: Result<bool, Fatal>)
        ensures
            final(image)@.len() == old(image)@.len(),
            forall|j: int|
                0 <= j < old(image)@.len() && !(r.location <= j < r.location as int
                    + code_width_spec(old(self).t)) ==> #[trigger] final(image)@[j]
                    == old(image)@[j],
            !(res matches Ok(true)) ==> final(image)@ == old(image)@,
    {
        let loc = r.location as usize;
        let code = match fetch(self.t, image, loc) {
            Some(c) => c,
            None => {
                return Err(Fatal {});
            },
        };
        let instr_rva = self.translator.offset_to_rva(r.location);
        let target_rva = self.translator.offset_to_rva(r.target);
        match write(self.t, instr_rva, target_rva, code) {
            Some(new_code) => {
                if store(self.t, image, loc, new_code) {
                    Ok(true)
                } else {
                    Err(Fatal {})
                }
            },
            None => Ok(false),
        }
    }

    /// `PutNext`: a rejected write is not an error.
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> (res: Result<(), Fatal>)
        ensures
            final(image)@.len() == old(image)@.len(),
            forall|j: int|
                0 <= j < old(image)@.len() && !(r.location <= j < r.location as int
                    + code_width_spec(old(self).t)) ==> #[trigger] final(image)@[j]
                    == old(image)@[j],
    {
        match self.put_next_checked(image, r) {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// `ArmCopyDisp`: copies the displacement of the instruction at `src[src_idx]`
/// into the instruction at `dst[dst_idx]`, keeping the destination's other
/// bits. Returns `false` (leaving `dst` unmodified) if either instruction does
/// not match `t`, the displacement does not fit, or either index is out of
/// bounds (C++ would `CHECK`). Only `dst[dst_idx .. dst_idx + width)` changes.
pub fn arm_copy_disp(t: ArmAddrType, src: &[u8], src_idx: usize, dst: &mut [u8], dst_idx: usize)
    -> (r: bool)
    ensures
        final(dst)@.len() == old(dst)@.len(),
        forall|j: int|
            0 <= j < old(dst)@.len() && !(dst_idx <= j < dst_idx as int + code_width_spec(t))
                ==> #[trigger] final(dst)@[j] == old(dst)@[j],
        !r ==> final(dst)@ == old(dst)@,
{
    let src_code = match fetch(t, src, src_idx) {
        Some(c) => c,
        None => {
            return false;
        },
    };
    let disp = match decode(t, src_code) {
        Some((_a, d)) => d,
        None => {
            return false;
        },
    };
    let dst_code = match fetch(t, dst, dst_idx) {
        Some(c) => c,
        None => {
            return false;
        },
    };
    match encode(t, disp, dst_code) {
        Some(new_code) => store(t, dst, dst_idx, new_code),
        None => false,
    }
}

/// The bytes returned by a mixer: `len` (the code width, at most 4) bytes in
/// `bytes[..len]`; the rest is zero.
#[derive(Clone, Copy)]
pub struct MixedReference {
    pub bytes: [u8; 4],
    pub len: usize,
}

/// `Rel32MixerArm`: copies the displacement from the old (src) instruction
/// into the new (dst) instruction's other bits. If that fails (e.g. a BL whose
/// payload has `disp % 4 == 2` turning into a BLX), falls back to the plain
/// new bytes.
#[derive(Clone, Copy)]
pub struct Rel32MixerArm<'a> {
    pub t: ArmAddrType,
    pub src_image: &'a [u8],
    pub dst_image: &'a [u8],
}

impl<'a> Rel32MixerArm<'a> {
    pub fn new(t: ArmAddrType, src_image: &'a [u8], dst_image: &'a [u8]) -> (r: Self)
        ensures
            r.t == t,
    {
        Rel32MixerArm { t, src_image, dst_image }
    }

    /// `Mix`. `Err` where C++ would read out of bounds.
    pub fn mix(&self, src_offset: u32, dst_offset: u32) -> (r: Result<MixedReference, Fatal>)
        ensures
            r matches Ok(m) ==> m.len == code_width_spec(self.t),
    {
        let width = code_width(self.t);
        let d = dst_offset as usize;
        let s = src_offset as usize;
        if d > self.dst_image.len() || self.dst_image.len() - d < width {
            return Err(Fatal {});
        }
        if s > self.src_image.len() || self.src_image.len() - s < width {
            return Err(Fatal {});
        }
        let mut bytes: [u8; 4] = [0u8, 0u8, 0u8, 0u8];
        let mut i: usize = 0;
        while i < width
            invariant
                width == code_width_spec(self.t),
                width <= 4,
                d + width <= self.dst_image.len(),
                i <= width,
            decreases width - i,
        {
            bytes[i] = self.dst_image[d + i];
            i += 1;
        }
        let dst_code = match fetch(self.t, self.dst_image, d) {
            Some(c) => c,
            None => {
                return Err(Fatal {});
            },
        };
        let src_code = match fetch(self.t, self.src_image, s) {
            Some(c) => c,
            None => {
                return Err(Fatal {});
            },
        };
        if let Some((_a, disp)) = decode(self.t, src_code) {
            if let Some(new_code) = encode(self.t, disp, dst_code) {
                bytes = code_bytes(self.t, new_code);
            }
        }
        Ok(MixedReference { bytes, len: width })
    }
}

/// The image bytes `store` would write for `code` (zero padded to 4).
pub fn code_bytes(t: ArmAddrType, code: u32) -> (r: [u8; 4]) {
    match t {
        ArmAddrType::A24 | ArmAddrType::Immd14 | ArmAddrType::Immd19 | ArmAddrType::Immd26 => [
            (code & 0xFFu32) as u8,
            ((code >> 8u32) & 0xFFu32) as u8,
            ((code >> 16u32) & 0xFFu32) as u8,
            ((code >> 24u32) & 0xFFu32) as u8,
        ],
        ArmAddrType::T8 | ArmAddrType::T11 => [
            (code & 0xFFu32) as u8,
            ((code >> 8u32) & 0xFFu32) as u8,
            0u8,
            0u8,
        ],
        ArmAddrType::T20 | ArmAddrType::T24 => [
            ((code >> 16u32) & 0xFFu32) as u8,
            ((code >> 24u32) & 0xFFu32) as u8,
            (code & 0xFFu32) as u8,
            ((code >> 8u32) & 0xFFu32) as u8,
        ],
    }
}

} // verus!
