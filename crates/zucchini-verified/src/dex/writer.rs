//! DEX reference writers (`ReferenceWriterAdaptor` over `MakeWriteIndex*`,
//! `MakeWriteAbs32`, `MakeWriteRel*`). Stateless; the image is passed per call.
//! A write only touches `[location, location + width)`.

use vstd::prelude::*;

use super::MapItem;
use crate::disasm_model::Reference;
use crate::pe::Fatal;

verus! {

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WriterKind {
    /// Index of a target item written as u16 / u32 (`WriteTargetIndex`).
    Index16,
    Index32,
    Abs32,
    Rel8,
    Rel16,
    Rel32,
    /// Unknown type tag: every write fails.
    Invalid,
}

/// Number of bytes a writer of `kind` modifies.
pub open spec fn kind_width(kind: WriterKind) -> int {
    match kind {
        WriterKind::Index16 => 2,
        WriterKind::Index32 => 4,
        WriterKind::Abs32 => 4,
        WriterKind::Rel8 => 1,
        WriterKind::Rel16 => 2,
        WriterKind::Rel32 => 4,
        WriterKind::Invalid => 0,
    }
}

/// `image[location] = v` or `Err` if out of bounds; only that byte changes.
fn write_u8(image: &mut [u8], location: u32, v: u8) -> (r: Result<(), Fatal>)
    ensures
        final(image)@.len() == old(image)@.len(),
        forall|j: int|
            0 <= j < old(image)@.len() && !(location <= j < location as int + 1)
                ==> #[trigger] final(image)@[j] == old(image)@[j],
{
    let loc = location as usize;
    if loc >= image.len() {
        return Err(Fatal {});
    }
    image[loc] = v;
    Ok(())
}

/// Little-endian `u16` at `[location, location + 2)`.
fn write_u16(image: &mut [u8], location: u32, v: u16) -> (r: Result<(), Fatal>)
    ensures
        final(image)@.len() == old(image)@.len(),
        forall|j: int|
            0 <= j < old(image)@.len() && !(location <= j < location as int + 2)
                ==> #[trigger] final(image)@[j] == old(image)@[j],
{
    let loc = location as usize;
    if loc > image.len() || image.len() - loc < 2 {
        return Err(Fatal {});
    }
    image[loc] = (v & 0xFF) as u8;
    image[loc + 1] = (v >> 8u16) as u8;
    Ok(())
}

/// Little-endian `u32` at `[location, location + 4)`.
fn write_u32(image: &mut [u8], location: u32, v: u32) -> (r: Result<(), Fatal>)
    ensures
        final(image)@.len() == old(image)@.len(),
        forall|j: int|
            0 <= j < old(image)@.len() && !(location <= j < location as int + 4)
                ==> #[trigger] final(image)@[j] == old(image)@[j],
{
    let loc = location as usize;
    if loc > image.len() || image.len() - loc < 4 {
        return Err(Fatal {});
    }
    image[loc] = (v & 0xFF) as u8;
    image[loc + 1] = ((v >> 8u32) & 0xFF) as u8;
    image[loc + 2] = ((v >> 16u32) & 0xFF) as u8;
    image[loc + 3] = ((v >> 24u32) & 0xFF) as u8;
    Ok(())
}

/// A DEX `ReferenceWriter`.
#[derive(Clone, Copy)]
pub struct DexWriter {
    pub kind: WriterKind,
    pub map_item: MapItem,
    pub item_size: usize,
}

impl DexWriter {
    /// `PutNext`. `Err` where C++ would abort (`checked_cast` failure or a
    /// write outside `image`); silently ignored writes (out-of-range index,
    /// relative delta that does not fit) return `Ok`.
    pub fn put_next(&mut self, image: &mut [u8], r: Reference) -> (res: Result<(), Fatal>)
        ensures
            final(image)@.len() == old(image)@.len(),
            forall|j: int|
                0 <= j < old(image)@.len() && !(r.location <= j < r.location as int + kind_width(
                    old(self).kind,
                )) ==> #[trigger] final(image)@[j] == old(image)@[j],
    {
        match self.kind {
            WriterKind::Index16 => {
                if self.item_size == 0 {
                    return Err(Fatal {});
                }
                let idx = (r.target.wrapping_sub(self.map_item.offset) as usize) / self.item_size;
                if idx >= self.map_item.size as usize {
                    // "Target index out of bounds": logged, nothing written.
                    return Ok(());
                }
                if idx > 0xFFFF {
                    return Err(Fatal {});
                }
                write_u16(image, r.location, idx as u16)
            },
            WriterKind::Index32 => {
                if self.item_size == 0 {
                    return Err(Fatal {});
                }
                let idx = (r.target.wrapping_sub(self.map_item.offset) as usize) / self.item_size;
                if idx >= self.map_item.size as usize {
                    return Ok(());
                }
                write_u32(image, r.location, idx as u32)
            },
            WriterKind::Abs32 => write_u32(image, r.location, r.target),
            WriterKind::Rel8 => {
                // DCHECK_EQ(0, byte_diff % kInstrUnitSize) only in C++ debug builds.
                let delta: i64 = ((r.target as i64) - (r.location as i64)) / 2 + 1;
                if -128 <= delta && delta <= 127 {
                    write_u8(image, r.location, delta as u8)
                } else {
                    Ok(())
                }
            },
            WriterKind::Rel16 => {
                let delta: i64 = ((r.target as i64) - (r.location as i64)) / 2 + 1;
                if -32768 <= delta && delta <= 32767 {
                    write_u16(image, r.location, delta as u16)
                } else {
                    Ok(())
                }
            },
            WriterKind::Rel32 => {
                let delta: i64 = ((r.target as i64) - (r.location as i64)) / 2 + 1;
                if -2147483648 <= delta && delta <= 2147483647 {
                    write_u32(image, r.location, delta as u32)
                } else {
                    Ok(())
                }
            },
            WriterKind::Invalid => Err(Fatal {}),
        }
    }
}

} // verus!
