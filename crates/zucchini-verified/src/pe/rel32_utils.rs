//! Verified port of the x86 parts of `rel32_utils.{h,cc}`
//! (`Rel32ReaderX86`, `Rel32WriterX86`). T1: total, no panic, terminating.

use vstd::prelude::*;

use super::address_translator::AddressTranslator;
use super::lower_bound;
use super::type_win_pe::read_u32;
use super::Fatal;
use crate::disasm_model::Reference;

verus! {

/// `Rel32ReaderX86`: reads rel32 references at sorted `locations` in
/// `[lo, hi)` (by location start only, as in C++).
#[derive(Clone, Copy)]
pub struct Rel32ReaderX86<'a> {
    pub image: &'a [u8],
    pub translator: &'a AddressTranslator,
    pub hi: u32,
    pub locations: &'a [u32],
    pub current: usize,
}

impl<'a> Rel32ReaderX86<'a> {
    pub open spec fn wf(&self) -> bool {
        self.current <= self.locations.len()
    }

    pub fn new(
        image: &'a [u8],
        lo: u32,
        hi: u32,
        locations: &'a [u32],
        translator: &'a AddressTranslator,
    ) -> (r: Self)
        ensures
            r.wf(),
    {
        let current = lower_bound(locations, lo as usize);
        Rel32ReaderX86 { image, translator, hi, locations, current }
    }

    pub fn get_next(&mut self) -> (r: Option<Reference>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).locations == old(self).locations,
            final(self).current >= old(self).current,
            r is Some ==> final(self).current > old(self).current,
    {
        while self.current < self.locations.len() && self.locations[self.current] < self.hi
            invariant
                self.wf(),
                self.locations == old(self).locations,
                self.hi == old(self).hi,
                self.current >= old(self).current,
            decreases self.locations.len() - self.current,
        {
            let loc_offset = self.locations[self.current];
            self.current += 1;
            // Locations are valid by assumption; C++ would abort otherwise.
            let disp = match read_u32(self.image, loc_offset as usize) {
                Some(d) => d,
                None => {
                    continue ;
                },
            };
            let loc_rva = self.translator.offset_to_rva(loc_offset);
            let target_rva = loc_rva.wrapping_add(4).wrapping_add(disp);
            let target_offset = self.translator.rva_to_offset(target_rva);
            return Some(Reference { location: loc_offset, target: target_offset });
        }
        None
    }
}

/// `Rel32WriterX86`. Owns its translator; the image is passed to `put_next`.
pub struct Rel32WriterX86 {
    pub translator: AddressTranslator,
}

impl Rel32WriterX86 {
    pub fn new(translator: AddressTranslator) -> (r: Self) {
        Rel32WriterX86 { translator }
    }

    /// `Err` where C++ would abort (location outside the image). Only
    /// `image[location .. location + 4]` is modified.
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> (res: Result<(), Fatal>)
        ensures
            final(image)@.len() == old(image)@.len(),
            forall|j: int|
                0 <= j < old(image)@.len() && !(r.location <= j < r.location as int + 4)
                    ==> #[trigger] final(image)@[j] == old(image)@[j],
    {
        let target_rva = self.translator.offset_to_rva(r.target);
        let loc_rva = self.translator.offset_to_rva(r.location);
        // Subtraction underflow is okay.
        let code = target_rva.wrapping_sub(loc_rva.wrapping_add(4));
        let loc = r.location as usize;
        if loc > image.len() || image.len() - loc < 4 {
            return Err(Fatal {});
        }
        image[loc] = (code & 0xFF) as u8;
        image[loc + 1] = ((code >> 8u32) & 0xFF) as u8;
        image[loc + 2] = ((code >> 16u32) & 0xFF) as u8;
        image[loc + 3] = ((code >> 24u32) & 0xFF) as u8;
        Ok(())
    }
}

} // verus!
