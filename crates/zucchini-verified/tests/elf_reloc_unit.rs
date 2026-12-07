//! Ports of the unit tests of the former unverified `reloc_elf.rs`
//! (`reloc_elf_unittest.cc`) running against the Verus-verified
//! `zucchini_verified::elf::reloc_elf`.

use zucchini_verified::disasm_model::Reference;
use zucchini_verified::elf::reloc_elf::{RelocReaderElf, RelocWriterElf, SectionDimensionsElf};
use zucchini_verified::pe::abs32_utils::Bitness;
use zucchini_verified::pe::address_translator::{AddressTranslator, Unit};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace().map(|b| u8::from_str_radix(b, 16).unwrap()).collect()
}

fn key(d: &SectionDimensionsElf) -> (usize, usize, u32) {
    (d.region.offset, d.region.size, d.entry_size)
}

#[test]
fn resolve_overlaps() {
    // |mask| has one char per input region: '1' = kept.
    let run = |mask: &str, regions: &[(usize, usize)]| {
        assert_eq!(mask.len(), regions.len());
        let dims: Vec<_> = regions.iter().map(|&(o, s)| SectionDimensionsElf::new(o, s, 4)).collect();
        let expected: Vec<_> =
            dims.iter().zip(mask.chars()).filter(|(_, c)| *c == '1').map(|(d, _)| key(d)).collect();
        let got: Vec<_> = SectionDimensionsElf::resolve_overlaps(&dims).iter().map(key).collect();
        assert_eq!(expected, got, "{mask} {regions:?}");
    };
    run("", &[]);
    run("1", &[(0, 100)]);
    run("0", &[(100, 0)]);
    run("00", &[(100, 0), (100, 0)]);
    run("110", &[(100, 10), (110, 10), (110, 0)]);
    run("11", &[(0, 100), (200, 100)]);
    run("111", &[(100, 100), (200, 300), (500, 20)]);
    run("101", &[(101, 100), (200, 300), (500, 20)]);
    run("1101", &[(50, 20), (100, 100), (100, 100), (300, 40)]);
    run("10100", &[(1, 4), (1, 4), (7, 4), (7, 4), (7, 4)]);
    run("1101", &[(50, 20), (100, 100), (100, 40), (300, 40)]);
    run("1101", &[(50, 20), (100, 100), (170, 53), (300, 40)]);
    run("1101", &[(50, 20), (100, 100), (101, 98), (300, 40)]);
    run("101", &[(100, 50), (120, 70), (150, 100)]);
    run("100", &[(100, 100), (120, 100), (150, 100)]);
    run(
        "1000011",
        &[(100, 100), (110, 20), (130, 20), (160, 20), (190, 20), (205, 5), (210, 20)],
    );
    run("101010", &[(100, 10), (105, 95), (200, 10), (205, 95), (300, 10), (305, 95)]);
    run("010000", &[(90, 0), (100, 10), (100, 0), (104, 0), (110, 0), (120, 0)]);

}

struct Fake {
    data: Vec<u8>,
    dims: Vec<SectionDimensionsElf>,
    regions: Vec<(usize, usize)>,
    translator: AddressTranslator,
    bitness: Bitness,
}

impl Fake {
    fn new(bitness: Bitness, image_size: usize, base_rva: u32, specs: &[(usize, Vec<u8>)]) -> Self {
        let mut data = vec![0xFFu8; image_size];
        let mut translator = AddressTranslator::new();
        translator.initialize(vec![Unit {
            offset_begin: 0,
            offset_size: image_size as u32,
            rva_begin: base_rva,
            rva_size: image_size as u32,
        }]);
        let mut dims = Vec::new();
        let mut regions = Vec::new();
        for (start, d) in specs {
            data[*start..*start + d.len()].copy_from_slice(d);
            // As in the C++ test, the entry size is kVAWidth.
            dims.push(SectionDimensionsElf::new(*start, d.len(), bitness.width()));
            regions.push((*start, *start + d.len()));
        }
        Fake { data, dims, regions, translator, bitness }
    }

    fn extract(&self) -> Vec<(u32, u32)> {
        let mut r = RelocReaderElf::new(
            &self.data,
            self.bitness,
            &self.dims,
            8, // R_386_RELATIVE / R_X86_64_RELATIVE
            0,
            self.data.len() as u32,
            &self.translator,
        )
        .unwrap();
        let mut out = Vec::new();
        while let Some(x) = r.get_next().unwrap() {
            out.push((x.location, x.target));
        }
        out
    }
}

fn refs(v: &[(u32, u32)]) -> Vec<(u32, u32)> {
    v.to_vec()
}

#[test]
fn read_write_32() {
    let d0 = hex("C0 10 04 00 08 00 00 00 F8 10 04 00 08 AB CD EF 00 10 04 00 00 AB CD EF 00 10 04 00 07 AB CD EF");
    let d1 = hex("BC 20 04 00 08 00 00 00 A0 20 04 00 08 AB CD EF");
    let mut f = Fake::new(Bitness::Bit32, 0x3000, 0x40000, &[(0x600, d0), (0x620, d1)]);
    assert_eq!(f.extract(), refs(&[(0x600, 0x10C0), (0x608, 0x10F8), (0x620, 0x20BC), (0x628, 0x20A0)]));

    let mut w = RelocWriterElf::new(f.bitness, f.translator.clone_translator());
    w.put_next(&mut f.data, Reference { location: 0x608, target: 0x1F83 }).unwrap();
    let exp0 = hex("C0 10 04 00 08 00 00 00 83 1F 04 00 08 AB CD EF 00 10 04 00 00 AB CD EF 00 10 04 00 07 AB CD EF");
    assert_eq!(&f.data[f.regions[0].0..f.regions[0].1], &exp0[..]);
    w.put_next(&mut f.data, Reference { location: 0x628, target: 0x2950 }).unwrap();
    let exp1 = hex("BC 20 04 00 08 00 00 00 50 29 04 00 08 AB CD EF");
    assert_eq!(&f.data[f.regions[1].0..f.regions[1].1], &exp1[..]);
    // Out-of-bounds writes are errors, not panics.
    assert!(w.put_next(&mut f.data, Reference { location: 0x2FFE, target: 0x10 }).is_err());
    assert!(w.put_next(&mut f.data, Reference { location: u32::MAX, target: 0x10 }).is_err());
}

#[test]
fn limit_32() {
    let d = hex(
        "00 00 04 00 08 00 00 00 00 10 04 00 08 00 00 00 F0 2F 04 00 08 00 00 00 \
         F8 2F 04 00 08 00 00 00 FC 2F 04 00 08 00 00 00 FD 2F 04 00 08 00 00 00 \
         FE 2F 04 00 08 00 00 00 FF 2F 04 00 08 00 00 00 00 30 04 00 08 00 00 00 \
         01 30 04 00 08 00 00 00 FC FF FF 7F 08 00 00 00 FE FF FF 7F 08 00 00 00 \
         00 00 00 80 08 00 00 00 FC FF FF FF 08 00 00 00 FF FF FF FF 08 00 00 00 \
         34 12 04 00 08 00 00 00",
    );
    let f = Fake::new(Bitness::Bit32, 0x3000, 0x40000, &[(0x600, d)]);
    assert_eq!(
        f.extract(),
        refs(&[(0x600, 0), (0x608, 0x1000), (0x610, 0x2FF0), (0x618, 0x2FF8), (0x620, 0x2FFC), (0x678, 0x1234)])
    );
}

#[test]
fn limit_64() {
    let d = hex(
        "00 00 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
         00 10 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
         F0 2F 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
         F4 2F 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
         F8 2F 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
         F9 2F 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
         FC 2F 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
         FF 2F 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
         00 30 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
         01 30 04 00 00 00 00 00 08 00 00 00 00 00 00 00 \
         FC FF FF 7F 00 00 00 00 08 00 00 00 00 00 00 00 \
         FE FF FF 7F 00 00 00 00 08 00 00 00 00 00 00 00 \
         00 00 00 80 00 00 00 00 08 00 00 00 00 00 00 00 \
         FC FF FF FF 00 00 00 00 08 00 00 00 00 00 00 00 \
         FF FF FF FF 00 00 00 00 08 00 00 00 00 00 00 00 \
         00 00 04 00 01 00 00 00 08 00 00 00 00 00 00 00 \
         FF FF FF FF FF FF FF FF 08 00 00 00 00 00 00 00 \
         F8 FF FF FF FF FF FF FF 08 00 00 00 00 00 00 00 \
         34 12 04 00 00 00 00 00 08 00 00 00 00 00 00 00",
    );
    let f = Fake::new(Bitness::Bit64, 0x3000, 0x40000, &[(0x600, d)]);
    assert_eq!(
        f.extract(),
        refs(&[(0x600, 0), (0x610, 0x1000), (0x620, 0x2FF0), (0x630, 0x2FF4), (0x640, 0x2FF8), (0x720, 0x1234)])
    );
}
