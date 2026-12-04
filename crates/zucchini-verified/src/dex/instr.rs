//! The Dalvik instruction table (`dex::kByteCode`, as a `match` over opcode
//! ranges) and `InstructionParser` (reads the instructions of one code item).

use vstd::prelude::*;

use super::cursor::{align_on4, get_sleb128, get_uleb128, skip, skip_leb128};
use super::{read_u32, read_u8, CODE_ITEM_SIZE, TRY_ITEM_SIZE};
use crate::pe::type_win_pe::read_u16;

verus! {

/// `dex::FormatId` (only `C` and `T` matter to the readers).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fmt {
    B,
    C,
    H,
    I,
    L,
    N,
    S,
    T,
    X,
}

/// `dex::Instruction` (without `variant`): `opcode` is the *first* opcode of
/// the table entry that covers the instruction.
#[derive(Clone, Copy, Debug)]
pub struct Instr {
    pub opcode: u8,
    pub layout: u8,
    pub format: Fmt,
}

/// `FindDalvikInstruction`; `None` for unknown opcodes.
pub fn find_instruction(op: u8) -> (r: Option<Instr>)
    ensures
        r matches Some(i) ==> i.layout >= 1,
{
    match op {
        0x00 => Some(Instr { opcode: 0x00, layout: 1, format: Fmt::X }),
        0x01 => Some(Instr { opcode: 0x01, layout: 1, format: Fmt::X }),
        0x02 => Some(Instr { opcode: 0x02, layout: 2, format: Fmt::X }),
        0x03 => Some(Instr { opcode: 0x03, layout: 3, format: Fmt::X }),
        0x04 => Some(Instr { opcode: 0x04, layout: 1, format: Fmt::X }),
        0x05 => Some(Instr { opcode: 0x05, layout: 2, format: Fmt::X }),
        0x06 => Some(Instr { opcode: 0x06, layout: 3, format: Fmt::X }),
        0x07 => Some(Instr { opcode: 0x07, layout: 1, format: Fmt::X }),
        0x08 => Some(Instr { opcode: 0x08, layout: 2, format: Fmt::X }),
        0x09 => Some(Instr { opcode: 0x09, layout: 3, format: Fmt::X }),
        0x0A => Some(Instr { opcode: 0x0A, layout: 1, format: Fmt::X }),
        0x0B => Some(Instr { opcode: 0x0B, layout: 1, format: Fmt::X }),
        0x0C => Some(Instr { opcode: 0x0C, layout: 1, format: Fmt::X }),
        0x0D => Some(Instr { opcode: 0x0D, layout: 1, format: Fmt::X }),
        0x0E => Some(Instr { opcode: 0x0E, layout: 1, format: Fmt::X }),
        0x0F => Some(Instr { opcode: 0x0F, layout: 1, format: Fmt::X }),
        0x10 => Some(Instr { opcode: 0x10, layout: 1, format: Fmt::X }),
        0x11 => Some(Instr { opcode: 0x11, layout: 1, format: Fmt::X }),
        0x12 => Some(Instr { opcode: 0x12, layout: 1, format: Fmt::N }),
        0x13 => Some(Instr { opcode: 0x13, layout: 2, format: Fmt::S }),
        0x14 => Some(Instr { opcode: 0x14, layout: 3, format: Fmt::I }),
        0x15 => Some(Instr { opcode: 0x15, layout: 2, format: Fmt::H }),
        0x16 => Some(Instr { opcode: 0x16, layout: 2, format: Fmt::S }),
        0x17 => Some(Instr { opcode: 0x17, layout: 3, format: Fmt::I }),
        0x18 => Some(Instr { opcode: 0x18, layout: 5, format: Fmt::L }),
        0x19 => Some(Instr { opcode: 0x19, layout: 2, format: Fmt::H }),
        0x1A => Some(Instr { opcode: 0x1A, layout: 2, format: Fmt::C }),
        0x1B => Some(Instr { opcode: 0x1B, layout: 3, format: Fmt::C }),
        0x1C => Some(Instr { opcode: 0x1C, layout: 2, format: Fmt::C }),
        0x1D => Some(Instr { opcode: 0x1D, layout: 1, format: Fmt::X }),
        0x1E => Some(Instr { opcode: 0x1E, layout: 1, format: Fmt::X }),
        0x1F => Some(Instr { opcode: 0x1F, layout: 2, format: Fmt::C }),
        0x20 => Some(Instr { opcode: 0x20, layout: 2, format: Fmt::C }),
        0x21 => Some(Instr { opcode: 0x21, layout: 1, format: Fmt::X }),
        0x22 => Some(Instr { opcode: 0x22, layout: 2, format: Fmt::C }),
        0x23 => Some(Instr { opcode: 0x23, layout: 2, format: Fmt::C }),
        0x24 => Some(Instr { opcode: 0x24, layout: 3, format: Fmt::C }),
        0x25 => Some(Instr { opcode: 0x25, layout: 3, format: Fmt::C }),
        0x26 => Some(Instr { opcode: 0x26, layout: 3, format: Fmt::T }),
        0x27 => Some(Instr { opcode: 0x27, layout: 1, format: Fmt::X }),
        0x28 => Some(Instr { opcode: 0x28, layout: 1, format: Fmt::T }),
        0x29 => Some(Instr { opcode: 0x29, layout: 2, format: Fmt::T }),
        0x2A => Some(Instr { opcode: 0x2A, layout: 3, format: Fmt::T }),
        0x2B => Some(Instr { opcode: 0x2B, layout: 3, format: Fmt::T }),
        0x2C => Some(Instr { opcode: 0x2C, layout: 3, format: Fmt::T }),
        0x2D..=0x31 => Some(Instr { opcode: 0x2D, layout: 2, format: Fmt::X }),
        0x32..=0x37 => Some(Instr { opcode: 0x32, layout: 2, format: Fmt::T }),
        0x38..=0x3D => Some(Instr { opcode: 0x38, layout: 2, format: Fmt::T }),
        0x44..=0x51 => Some(Instr { opcode: 0x44, layout: 2, format: Fmt::X }),
        0x52..=0x5F => Some(Instr { opcode: 0x52, layout: 2, format: Fmt::C }),
        0x60..=0x6D => Some(Instr { opcode: 0x60, layout: 2, format: Fmt::C }),
        0x6E..=0x72 => Some(Instr { opcode: 0x6E, layout: 3, format: Fmt::C }),
        0x74..=0x78 => Some(Instr { opcode: 0x74, layout: 3, format: Fmt::C }),
        0x7B..=0x8F => Some(Instr { opcode: 0x7B, layout: 1, format: Fmt::X }),
        0x90..=0xAF => Some(Instr { opcode: 0x90, layout: 2, format: Fmt::X }),
        0xB0..=0xCF => Some(Instr { opcode: 0xB0, layout: 1, format: Fmt::X }),
        0xD0..=0xD7 => Some(Instr { opcode: 0xD0, layout: 2, format: Fmt::S }),
        0xD8..=0xE2 => Some(Instr { opcode: 0xD8, layout: 2, format: Fmt::B }),
        0xFA => Some(Instr { opcode: 0xFA, layout: 4, format: Fmt::C }),
        0xFB => Some(Instr { opcode: 0xFB, layout: 4, format: Fmt::C }),
        0xFC => Some(Instr { opcode: 0xFC, layout: 3, format: Fmt::C }),
        0xFD => Some(Instr { opcode: 0xFD, layout: 3, format: Fmt::C }),
        0xFE => Some(Instr { opcode: 0xFE, layout: 2, format: Fmt::C }),
        0xFF => Some(Instr { opcode: 0xFF, layout: 2, format: Fmt::C }),
        _ => None,
    }
}

/// `InstructionParser` state (the image is passed to each call).
/// `pos <= end <= image.len()` and `payload_boundary <= end` hold throughout.
pub struct InstructionParser {
    pub pos: usize,
    pub end: usize,
    pub payload_boundary: usize,
}

impl InstructionParser {
    pub open spec fn wf(&self, len: int) -> bool {
        self.pos <= self.end && self.end <= len && self.payload_boundary <= self.end
    }

    /// `InstructionParser(image, base_offset)` with `GetCodeItemInsns`; the
    /// instruction range is clamped to the image (C++ reads out of bounds).
    pub fn new(image: &[u8], code_item_offset: u32) -> (r: Self)
        ensures
            r.wf(image.len() as int),
    {
        let off = code_item_offset as usize;
        let insns_size = match read_u32(image, off + 12) {
            Some(v) => v,
            None => 0,
        };
        let s = off + CODE_ITEM_SIZE;
        let start = if s < image.len() {
            s
        } else {
            image.len()
        };
        // `insns_size * kInstrUnitSize` is a 32-bit unsigned product in C++.
        let bytes = insns_size.wrapping_mul(2) as usize;
        let end = if bytes > image.len() - start {
            image.len()
        } else {
            start + bytes
        };
        InstructionParser { pos: start, end, payload_boundary: end }
    }

    /// `(instr_offset, instruction)` of the next instruction, or `None` at the
    /// end / on an unknown or truncated instruction.
    pub fn read_next(&mut self, image: &[u8]) -> (r: Option<(u32, Instr)>)
        requires
            old(self).wf(image.len() as int),
        ensures
            final(self).wf(image.len() as int),
            final(self).end == old(self).end,
            r is Some ==> final(self).pos > old(self).pos,
    {
        if self.pos >= self.payload_boundary {
            return None;
        }
        let instr_offset = self.pos;
        let op = match read_u8(image, instr_offset) {
            Some(o) => o,
            None => {
                return None;
            },
        };
        let instr = match find_instruction(op) {
            Some(i) => i,
            None => {
                return None;
            },
        };
        let units = instr.layout as usize;
        let len_bytes = units * 2;
        let size = self.end - self.pos;
        if size < len_bytes {
            return None;
        }
        // Instructions with variable-length payload (31t).
        if instr.opcode == 0x26 || instr.opcode == 0x2B || instr.opcode == 0x2C {
            let rel = match read_u32(image, instr_offset + 2) {
                Some(v) => v as i32,
                None => {
                    return None;
                },
            };
            if rel < units as i32 || (rel as u32 as usize) >= size / 2 {
                return None;
            }
            let payload = instr_offset + (rel as u32 as usize) * 2;
            if payload < self.payload_boundary {
                self.payload_boundary = payload;
            }
        }
        self.pos = self.pos + len_bytes;
        Some((instr_offset as u32, instr))
    }
}

/// `CodeItemParser::GetNext` at cursor `pos`: the code item's offset and the
/// cursor after its variable-length data (tries and catch handlers).
pub fn parse_code_item(img: &[u8], pos: usize) -> (r: Option<(u32, usize)>)
    requires
        pos <= img.len(),
    ensures
        r matches Some((_, p)) ==> p <= img.len(),
{
    let len = img.len();
    let pos = match align_on4(len, pos) {
        Some(p) => p,
        None => {
            return None;
        },
    };
    let code_item_offset = pos;
    if len - pos < CODE_ITEM_SIZE {
        return None;
    }
    let tries_size = match read_u16(img, pos + 6) {
        Some(v) => v as usize,
        None => {
            return None;
        },
    };
    let insns_size = match read_u32(img, pos + 12) {
        Some(v) => v as usize,
        None => {
            return None;
        },
    };
    let mut pos = pos + CODE_ITEM_SIZE;
    // C++ TODO: fail if insns_size == 0.
    pos = match skip(len, pos, insns_size * 2) {
        Some(p) => p,
        None => {
            return None;
        },
    };
    if tries_size > 0 {
        pos = match align_on4(len, pos) {
            Some(p) => p,
            None => {
                return None;
            },
        };
        pos = match skip(len, pos, tries_size * TRY_ITEM_SIZE) {
            Some(p) => p,
            None => {
                return None;
            },
        };
        let (handlers_size, p) = match get_uleb128(img, pos) {
            Some(x) => x,
            None => {
                return None;
            },
        };
        pos = p;
        if len - pos < handlers_size as usize {
            return None;
        }
        let mut h: u32 = 0;
        while h < handlers_size
            invariant
                pos <= len,
                len == img.len(),
                h <= handlers_size,
            decreases handlers_size - h,
        {
            let (size, p) = match get_sleb128(img, pos) {
                Some(x) => x,
                None => {
                    return None;
                },
            };
            pos = p;
            // std::abs(INT_MIN) stays INT_MIN, then converts to a huge size_t.
            let abs_size: usize = if size >= 0 {
                size as usize
            } else if size == i32::MIN {
                0xFFFF_FFFF_8000_0000usize
            } else {
                (-size) as usize
            };
            if len - pos < abs_size {
                return None;
            }
            let mut j: usize = 0;
            while j < abs_size
                invariant
                    pos <= len,
                    len == img.len(),
                    j <= abs_size,
                decreases abs_size - j,
            {
                pos = match skip_leb128(img, pos) {
                    Some(p) => p,
                    None => {
                        return None;
                    },
                };
                pos = match skip_leb128(img, pos) {
                    Some(p) => p,
                    None => {
                        return None;
                    },
                };
                j += 1;
            }
            if size <= 0 {
                pos = match skip_leb128(img, pos) {
                    Some(p) => p,
                    None => {
                        return None;
                    },
                };
            }
            h += 1;
        }
    }
    Some((code_item_offset as u32, pos))
}

} // verus!
