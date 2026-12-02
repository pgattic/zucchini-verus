//! Port of `image_utils.h` (offsets, references, equivalences, executable types,
//! elements), `algorithm.h` (range helpers) and `BufferRegion::FitsIn`.

/// Offset in an image. Files bigger than 4GB are not supported.
pub type Offset = u32;

/// Upper bound for offsets (label marking uses the most significant bit).
pub const OFFSET_BOUND: Offset = u32::MAX / 2;
/// Sentinel for an invalid offset (0xFFFFFFFE; 0xFFFFFFFF is used by Dex).
pub const INVALID_OFFSET: Offset = u32::MAX - 1;

/// Identifies a reference type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypeTag(pub u8);

/// Identifies a pool of targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PoolTag(pub u8);

/// Typically identifies raw data.
pub const NO_TYPE_TAG: TypeTag = TypeTag(0xFF);
/// Invalid pool tag.
pub const NO_POOL_TAG: PoolTag = PoolTag(0xFF);

impl TypeTag {
    pub const fn value(self) -> u8 {
        self.0
    }
}

impl PoolTag {
    pub const fn value(self) -> u8 {
        self.0
    }
}

/// A reference: a location in the image pointing to a target. Defined in the
/// verified crate (`disasm_model`) so the trusted disassembler boundary can use it.
pub use zucchini_verified::disasm_model::Reference;

/// A mapping of a region of "old" onto a region of "new".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Equivalence {
    pub src_offset: Offset,
    pub dst_offset: Offset,
    pub length: Offset,
}

impl Equivalence {
    /// `src_offset + length` with C++ unsigned wraparound.
    pub fn src_end(&self) -> Offset {
        self.src_offset.wrapping_add(self.length)
    }

    /// `dst_offset + length` with C++ unsigned wraparound.
    pub fn dst_end(&self) -> Offset {
        self.dst_offset.wrapping_add(self.length)
    }
}

/// An [`Equivalence`] with a similarity score (generation only).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct EquivalenceCandidate {
    pub eq: Equivalence,
    pub similarity: f64,
}

/// Version constant for patch headers (from `version_info.h`).
pub const MAJOR_VERSION: u16 = 2;
pub const MINOR_VERSION: u16 = 0;
pub const INVALID_VERSION: u16 = 0xFFFF;

/// Packs 4 ASCII chars little-endian (`ExeTypeToUint32`).
pub const fn exe_type_to_u32(s: &[u8; 4]) -> u32 {
    (s[3] as u32) << 24 | (s[2] as u32) << 16 | (s[1] as u32) << 8 | s[0] as u32
}

/// Supported executable types. Values must never change (patch compatibility).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ExecutableType {
    Unknown,
    #[default]
    NoOp,
    Win32X86,
    Win32X64,
    ElfX86,
    ElfX64,
    ElfAArch32,
    ElfAArch64,
    Dex,
    Ztf,
}

impl ExecutableType {
    /// Serialized 32-bit value of this type.
    pub const fn to_u32(self) -> u32 {
        match self {
            ExecutableType::Unknown => u32::MAX,
            ExecutableType::NoOp => exe_type_to_u32(b"NoOp"),
            ExecutableType::Win32X86 => exe_type_to_u32(b"Px86"),
            ExecutableType::Win32X64 => exe_type_to_u32(b"Px64"),
            ExecutableType::ElfX86 => exe_type_to_u32(b"Ex86"),
            ExecutableType::ElfX64 => exe_type_to_u32(b"Ex64"),
            ExecutableType::ElfAArch32 => exe_type_to_u32(b"EA32"),
            ExecutableType::ElfAArch64 => exe_type_to_u32(b"EA64"),
            ExecutableType::Dex => exe_type_to_u32(b"DEX "),
            ExecutableType::Ztf => exe_type_to_u32(b"ZTF "),
        }
    }

    /// `CastToExecutableType`: unrecognized values map to `Unknown`.
    pub fn from_u32(v: u32) -> ExecutableType {
        const ALL: [ExecutableType; 9] = [
            ExecutableType::NoOp,
            ExecutableType::Win32X86,
            ExecutableType::Win32X64,
            ExecutableType::ElfX86,
            ExecutableType::ElfX64,
            ExecutableType::ElfAArch32,
            ExecutableType::ElfAArch64,
            ExecutableType::Dex,
            ExecutableType::Ztf,
        ];
        let mut i = 0;
        while i < ALL.len() {
            if ALL[i].to_u32() == v {
                return ALL[i];
            }
            i += 1;
        }
        ExecutableType::Unknown
    }
}

/// `DisassemblerVersionOfType`: every known type is version 1; `Unknown`
/// yields [`INVALID_VERSION`].
pub fn disassembler_version_of_type(exe_type: ExecutableType) -> u16 {
    match exe_type {
        ExecutableType::Unknown => INVALID_VERSION,
        _ => 1,
    }
}

/// `BufferRegion`: a byte range given by offset and size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BufferRegion {
    pub offset: usize,
    pub size: usize,
}

impl BufferRegion {
    /// First offset (`lo()`).
    pub fn lo(&self) -> usize {
        self.offset
    }

    /// One past the last offset (`hi()`), saturating on overflow.
    pub fn hi(&self) -> usize {
        self.offset.saturating_add(self.size)
    }

    /// Whether the region fits in `[0, container_size)`. A size-0 region
    /// starting at `container_size` fits.
    pub fn fits_in(&self, container_size: usize) -> bool {
        self.offset <= container_size && container_size - self.offset >= self.size
    }
}

/// A region of an image with an executable type. `NoOp` means raw data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Element {
    pub offset: usize,
    pub size: usize,
    pub exe_type: ExecutableType,
}

impl Element {
    pub fn new(offset: usize, size: usize, exe_type: ExecutableType) -> Self {
        Element { offset, size, exe_type }
    }

    pub fn region(&self) -> BufferRegion {
        BufferRegion { offset: self.offset, size: self.size }
    }

    pub fn lo(&self) -> usize {
        self.region().lo()
    }

    pub fn hi(&self) -> usize {
        self.region().hi()
    }

    pub fn fits_in(&self, container_size: usize) -> bool {
        self.region().fits_in(container_size)
    }

    /// `BeginOffset()`; saturates to `u32::MAX` instead of panicking.
    pub fn begin_offset(&self) -> Offset {
        u32::try_from(self.lo()).unwrap_or(u32::MAX)
    }

    /// `EndOffset()`; saturates to `u32::MAX` instead of panicking.
    pub fn end_offset(&self) -> Offset {
        u32::try_from(self.hi()).unwrap_or(u32::MAX)
    }
}

/// A matched pair of elements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ElementMatch {
    pub old_element: Element,
    pub new_element: Element,
}

impl ElementMatch {
    pub fn is_valid(&self) -> bool {
        self.old_element.exe_type == self.new_element.exe_type
    }

    pub fn exe_type(&self) -> ExecutableType {
        self.old_element.exe_type
    }
}

/// `RangeIsBounded`: `begin < bound && size <= bound - begin`.
pub fn range_is_bounded(begin: u32, size: u32, bound: usize) -> bool {
    let begin = begin as usize;
    begin < bound && (size as usize) <= bound - begin
}

/// `RangeCovers`: whether `value` lies in `[begin, begin + size)` (no overflow).
pub fn range_covers(begin: u32, size: u32, value: u32) -> bool {
    begin <= value && value - begin < size
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exe_type_values() {
        assert_eq!(
            ExecutableType::Win32X86.to_u32(),
            b'P' as u32 | (b'x' as u32) << 8 | (b'8' as u32) << 16 | (b'6' as u32) << 24
        );
        assert_eq!(ExecutableType::Unknown.to_u32(), 0xFFFF_FFFF);
        assert_eq!(ExecutableType::from_u32(0x1234_5678), ExecutableType::Unknown);
        for t in [
            ExecutableType::NoOp,
            ExecutableType::Win32X86,
            ExecutableType::Win32X64,
            ExecutableType::ElfX86,
            ExecutableType::ElfX64,
            ExecutableType::ElfAArch32,
            ExecutableType::ElfAArch64,
            ExecutableType::Dex,
            ExecutableType::Ztf,
        ] {
            assert_eq!(ExecutableType::from_u32(t.to_u32()), t);
            assert_eq!(disassembler_version_of_type(t), 1);
        }
        assert_eq!(disassembler_version_of_type(ExecutableType::Unknown), INVALID_VERSION);
    }

    #[test]
    fn ranges() {
        assert!(range_is_bounded(0, 5, 5));
        assert!(!range_is_bounded(5, 0, 5));
        assert!(!range_is_bounded(0, 6, 5));
        assert!(range_is_bounded(4, 1, 5));
        assert!(!range_is_bounded(u32::MAX, u32::MAX, 10));
        assert!(range_covers(3, 2, 4));
        assert!(!range_covers(3, 2, 5));
        assert!(!range_covers(3, 2, 2));
    }

    #[test]
    fn fits_in() {
        let r = BufferRegion { offset: 5, size: 0 };
        assert!(r.fits_in(5));
        assert!(!r.fits_in(4));
        let r = BufferRegion { offset: 2, size: 3 };
        assert!(r.fits_in(5));
        assert!(!r.fits_in(4));
        let e = Element::new(usize::MAX, 2, ExecutableType::NoOp);
        assert_eq!(e.hi(), usize::MAX);
        assert!(!e.fits_in(10));
    }

    #[test]
    fn equivalence_ends() {
        let e = Equivalence { src_offset: 1, dst_offset: 2, length: 3 };
        assert_eq!((e.src_end(), e.dst_end()), (4, 5));
    }
}
