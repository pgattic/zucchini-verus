//! Patch format: header structs, reader and writer (bit-exact with format 2.0).

pub mod header;
pub mod reader;
pub mod writer;

#[cfg(test)]
mod tests {
    use super::header::*;
    use super::reader::*;
    use super::writer::*;
    use crate::buffer_source::BufferSource;
    use crate::status::Error;
    use crate::types::*;

    /// `PatchHeader` of a header parsed by the verified parser.
    fn header_of(h: zucchini_verified::patch_spec::SPatchHeader) -> PatchHeader {
        PatchHeader {
            magic: h.magic,
            major_version: h.major_version,
            minor_version: h.minor_version,
            old_size: h.old_size,
            old_crc: h.old_crc,
            new_size: h.new_size,
            new_crc: h.new_crc,
        }
    }

    /// `ElementMatch` of an element parsed by the verified parser.
    fn match_of(m: zucchini_verified::patch_spec::SElementMatch) -> ElementMatch {
        let exe = ExecutableType::from_u32(m.exe_type);
        ElementMatch {
            old_element: Element::new(m.old_offset as usize, m.old_length as usize, exe),
            new_element: Element::new(m.new_offset as usize, m.new_length as usize, exe),
        }
    }
    type ByteVector = Vec<u8>;

    fn test_serialize(
        expected: &[u8],
        size: usize,
        f: impl FnOnce(&mut Vec<u8>) -> Result<(), Error>,
    ) {
        assert_eq!(expected.len(), size);
        let mut buf = Vec::new();
        f(&mut buf).unwrap();
        assert_eq!(expected, &buf[..]);
    }

    /// Parses with `f`, asserting success and full consumption.
    fn test_initialize<'a, T>(
        data: &'a [u8],
        f: impl FnOnce(&mut BufferSource<'a>) -> Result<T, Error>,
    ) -> T {
        let mut s = BufferSource::new(data);
        let v = f(&mut s).unwrap();
        assert!(s.is_empty());
        v
    }

    fn test_invalid_initialize<'a, T>(
        data: &'a [u8],
        f: impl FnOnce(&mut BufferSource<'a>) -> Result<T, Error>,
    ) {
        let mut s = BufferSource::new(data);
        assert!(f(&mut s).is_err());
    }

    fn create_patch_element() -> ByteVector {
        vec![
            // PatchElementHeader
            0x01, 0, 0, 0, // old_offset
            0x51, 0, 0, 0, // old_length
            0x03, 0, 0, 0, // new_offset
            0x13, 0, 0, 0, // new_length
            b'P', b'x', b'8', b'6', // exe_type = EXE_TYPE_WIN32_X86
            0x01, 0x00, // element version
            // EquivalenceSource
            1, 0, 0, 0, // src_skip size
            0x10, // src_skip content
            1, 0, 0, 0, // dst_skip size
            0x00, // dst_skip content
            1, 0, 0, 0, // copy_count size
            0x12, // copy_count content
            // ExtraDataSource
            1, 0, 0, 0, // extra_data size
            0x13, // extra_data content
            // RawDeltaSource
            1, 0, 0, 0, // raw_delta_skip size
            0x14, // raw_delta_skip content
            1, 0, 0, 0, // raw_delta_diff size
            0x15, // raw_delta_diff content
            // ReferenceDeltaSource
            1, 0, 0, 0, // reference_delta size
            0x16, // reference_delta content
            // PatchElementReader
            2, 0, 0, 0, // pool count
            0, // pool_tag
            1, 0, 0, 0, // extra_targets size
            0x17, // extra_targets content
            2, // pool_tag
            1, 0, 0, 0, // extra_targets size
            0x18, // extra_targets content
        ]
    }

    fn create_element_match() -> ByteVector {
        vec![
            // PatchElementHeader
            0x01, 0, 0, 0, // old_offset
            0x02, 0, 0, 0, // old_length
            0x03, 0, 0, 0, // new_offset
            0x04, 0, 0, 0, // new_length
            b'D', b'E', b'X', b' ', // exe_type = kExeTypeDex
            0x01, 0x00, // element version
        ]
    }

    // Byte offsets of PatchElementHeader fields.
    const OFF_OLD_LENGTH: usize = 4;
    const OFF_NEW_LENGTH: usize = 12;
    const OFF_VERSION: usize = 20;

    fn modify_byte(idx: usize, from_val: u8, to_val: u8, data: &mut [u8]) {
        assert_eq!(from_val, data[idx]);
        data[idx] = to_val;
    }

    #[test]
    fn parse_serialize_element_match() {
        let data = create_element_match();
        let mut s = BufferSource::new(&data);
        let em = parse_element_match(&mut s).unwrap();
        assert_eq!(ExecutableType::Dex, em.exe_type());
        assert_eq!(ExecutableType::Dex, em.old_element.exe_type);
        assert_eq!(ExecutableType::Dex, em.new_element.exe_type);
        assert_eq!(0x1, em.old_element.offset);
        assert_eq!(0x2, em.old_element.size);
        assert_eq!(0x3, em.new_element.offset);
        assert_eq!(0x4, em.new_element.size);

        test_serialize(&data, serialized_element_match_size(&em), |b| {
            serialize_element_match(&em, b)
        });
    }

    #[test]
    fn parse_element_match_too_small() {
        let data = [4u8];
        let mut s = BufferSource::new(&data);
        assert!(parse_element_match(&mut s).is_err());
    }

    #[test]
    fn parse_element_match_no_length() {
        for (a, b) in [(true, false), (false, true), (true, true)] {
            let mut data = create_element_match();
            if a {
                modify_byte(OFF_OLD_LENGTH, 0x02, 0x00, &mut data);
            }
            if b {
                modify_byte(OFF_NEW_LENGTH, 0x04, 0x00, &mut data);
            }
            let mut s = BufferSource::new(&data);
            assert!(parse_element_match(&mut s).is_err());
        }
    }

    #[test]
    fn serialize_element_match_exe_mismatch() {
        let em = ElementMatch {
            old_element: Element::new(1, 2, ExecutableType::NoOp),
            new_element: Element::new(3, 4, ExecutableType::Win32X86),
        };
        let mut buf = Vec::new();
        assert!(serialize_element_match(&em, &mut buf).is_err());
    }

    // C++ `SerializeElementMatchTooSmall` and `SerializeBufferTooSmall` test
    // fixed-size BufferSink exhaustion; Vec sinks cannot run out of space, so
    // they have no Rust counterpart.

    #[test]
    fn parse_serialize_buffer() {
        let test_serialize_buf = |expected: &[u8], value: &[u8]| {
            assert_eq!(expected.len(), serialized_buffer_size(value));
            let mut buf = Vec::new();
            serialize_buffer(value, &mut buf).unwrap();
            assert_eq!(expected, &buf[..]);
        };

        let data = vec![0u8, 0, 0, 0];
        let mut s = BufferSource::new(&data);
        let buffer = parse_buffer(&mut s).unwrap();
        assert!(s.is_empty());
        assert!(buffer.is_empty());
        test_serialize_buf(&data, &[]);

        let data = vec![3u8, 0, 0, 0, 1, 2, 3];
        let mut s = BufferSource::new(&data);
        let buffer = parse_buffer(&mut s).unwrap();
        assert!(s.is_empty());
        assert_eq!(3, buffer.remaining());
        assert_eq!(&[1u8, 2, 3], buffer.as_slice());
        test_serialize_buf(&data, &[1, 2, 3]);

        // Ill-formed input.
        let data = vec![3u8, 0, 0, 0, 1, 2];
        let mut s = BufferSource::new(&data);
        assert!(parse_buffer(&mut s).is_err());
    }

    #[test]
    fn equivalence_empty() {
        let data = vec![
            // EquivalenceSource
            0, 0, 0, 0, // src_skip size
            0, 0, 0, 0, // dst_skip size
            0, 0, 0, 0, // copy_count size
        ];
        let mut src = test_initialize(&data, EquivalenceSource::parse);
        assert!(src.get_next().is_none());
        assert!(src.done());

        let sink = EquivalenceSink::new();
        test_serialize(&data, sink.serialized_size(), |b| sink.serialize_into(b));
    }

    #[test]
    fn equivalence_normal() {
        let data = vec![
            // EquivalenceSource
            2, 0, 0, 0, // src_skip size
            6, 7, // src_skip content
            2, 0, 0, 0, // dst_skip size
            7, 1, // dst_skip content
            2, 0, 0, 0, // copy_count size
            2, 1, // copy_count content
        ];
        let mut src = test_initialize(&data, EquivalenceSource::parse);
        let eq = src.get_next();
        assert!(!src.done());
        assert_eq!(Some(Equivalence { src_offset: 3, dst_offset: 7, length: 2 }), eq);

        let eq = src.get_next();
        assert!(src.done());
        assert_eq!(Some(Equivalence { src_offset: 1, dst_offset: 10, length: 1 }), eq);

        assert!(src.get_next().is_none());

        let mut sink = EquivalenceSink::new();
        sink.put_next(Equivalence { src_offset: 3, dst_offset: 7, length: 2 });
        sink.put_next(Equivalence { src_offset: 1, dst_offset: 10, length: 1 });
        test_serialize(&data, sink.serialized_size(), |b| sink.serialize_into(b));
    }

    #[test]
    fn extra_data_empty() {
        let data = vec![0, 0, 0, 0];
        let mut src = test_initialize(&data, ExtraDataSource::parse);
        assert!(src.get_next(2).is_none());
        assert!(src.done());

        let sink = ExtraDataSink::new();
        test_serialize(&data, sink.serialized_size(), |b| sink.serialize_into(b));
    }

    #[test]
    fn extra_data_normal() {
        let data = vec![
            5, 0, 0, 0, // extra_data size
            1, 2, 3, 4, 5, // extra_data content
        ];
        let mut src = test_initialize(&data, ExtraDataSource::parse);
        assert!(!src.done());

        let d = src.get_next(3);
        assert!(!src.done());
        assert_eq!(Some(&[1u8, 2, 3][..]), d);

        let d = src.get_next(2);
        assert!(src.done());
        assert_eq!(Some(&[4u8, 5][..]), d);

        assert!(src.get_next(2).is_none());

        let mut sink = ExtraDataSink::new();
        sink.put_next(&[1, 2, 3]);
        sink.put_next(&[4, 5]);
        test_serialize(&data, sink.serialized_size(), |b| sink.serialize_into(b));
    }

    #[test]
    fn raw_delta_empty() {
        let data = vec![
            0, 0, 0, 0, // raw_delta_skip size
            0, 0, 0, 0, // raw_delta_diff size
        ];
        let mut src = test_initialize(&data, RawDeltaSource::parse);
        assert!(src.get_next().is_none());
        assert!(src.done());

        let sink = RawDeltaSink::new();
        test_serialize(&data, sink.serialized_size(), |b| sink.serialize_into(b));
    }

    #[test]
    fn raw_delta_normal() {
        let data = vec![
            3, 0, 0, 0, // raw_delta_skip size
            1, 3, 0, // raw_delta_skip content
            3, 0, 0, 0, // raw_delta_diff size
            42, 24, 235, // raw_delta_diff content
        ];
        let mut src = test_initialize(&data, RawDeltaSource::parse);
        assert!(!src.done());

        let d = src.get_next().unwrap();
        assert!(!src.done());
        assert_eq!((1, 42), (d.copy_offset, d.diff));

        let d = src.get_next().unwrap();
        assert!(!src.done());
        assert_eq!((5, 24), (d.copy_offset, d.diff));

        let d = src.get_next().unwrap();
        assert!(src.done());
        assert_eq!((6, -21), (d.copy_offset, d.diff));

        assert!(src.get_next().is_none());
        assert!(src.done());

        let mut sink = RawDeltaSink::new();
        sink.put_next(RawDeltaUnit { copy_offset: 1, diff: 42 });
        sink.put_next(RawDeltaUnit { copy_offset: 5, diff: 24 });
        sink.put_next(RawDeltaUnit { copy_offset: 6, diff: -21 });
        test_serialize(&data, sink.serialized_size(), |b| sink.serialize_into(b));
    }

    #[test]
    fn raw_delta_invalid_content() {
        let data = vec![
            2, 0, 0, 0, // raw_delta_skip size
            1, 3, // raw_delta_skip content
            2, 0, 0, 0, // raw_delta_diff size
            0, 4, // raw_delta_diff content
        ];
        let mut src = test_initialize(&data, RawDeltaSource::parse);
        assert!(src.get_next().is_none());
        assert!(!src.done());
    }

    #[test]
    fn reference_delta_empty() {
        let data = vec![0, 0, 0, 0];
        let mut src = test_initialize(&data, ReferenceDeltaSource::parse);
        assert!(src.get_next().is_none());
        assert!(src.done());

        let sink = ReferenceDeltaSink::new();
        test_serialize(&data, sink.serialized_size(), |b| sink.serialize_into(b));
    }

    #[test]
    fn reference_delta_normal() {
        let data = vec![
            2, 0, 0, 0, // reference_delta size
            84, 47, // reference_delta content
        ];
        let mut src = test_initialize(&data, ReferenceDeltaSource::parse);
        assert!(!src.done());

        assert_eq!(Some(42), src.get_next());
        assert!(!src.done());
        assert_eq!(Some(-24), src.get_next());
        assert!(src.done());
        assert!(src.get_next().is_none());
        assert!(src.done());

        let mut sink = ReferenceDeltaSink::new();
        sink.put_next(42);
        sink.put_next(-24);
        test_serialize(&data, sink.serialized_size(), |b| sink.serialize_into(b));
    }

    #[test]
    fn target_empty() {
        let data = vec![0, 0, 0, 0];
        let mut src = test_initialize(&data, TargetSource::parse);
        assert!(src.get_next().is_none());
        assert!(src.done());

        let sink = TargetSink::new();
        test_serialize(&data, sink.serialized_size(), |b| sink.serialize_into(b));
    }

    #[test]
    fn target_normal() {
        let data = vec![
            2, 0, 0, 0, // extra_targets size
            3, 1, // extra_targets content
        ];
        let mut src = test_initialize(&data, TargetSource::parse);
        assert!(!src.done());
        assert_eq!(Some(3), src.get_next());
        assert!(!src.done());
        assert_eq!(Some(5), src.get_next());
        assert!(src.done());
        assert!(src.get_next().is_none());
        assert!(src.done());

        let mut sink = TargetSink::new();
        sink.put_next(3);
        sink.put_next(5);
        test_serialize(&data, sink.serialized_size(), |b| sink.serialize_into(b));
    }

    #[test]
    fn patch_element_normal() {
        let data = create_patch_element();
        let reader = test_initialize(&data, PatchElementReader::parse);

        let em = *reader.element_match();
        assert_eq!(ExecutableType::Win32X86, em.exe_type());
        assert_eq!(ExecutableType::Win32X86, em.old_element.exe_type);
        assert_eq!(ExecutableType::Win32X86, em.new_element.exe_type);
        assert_eq!(0x1, em.old_element.offset);
        assert_eq!(0x51, em.old_element.size);
        assert_eq!(0x3, em.new_element.offset);
        assert_eq!(0x13, em.new_element.size);

        let eq = reader.equivalence_source();
        assert_eq!(&[0x10], eq.src_skip());
        assert_eq!(&[0x00], eq.dst_skip());
        assert_eq!(&[0x12], eq.copy_count());
        assert_eq!(&[0x13], reader.extra_data_source().extra_data());
        let rd = reader.raw_delta_source();
        assert_eq!(&[0x14], rd.raw_delta_skip());
        assert_eq!(&[0x15], rd.raw_delta_diff());
        assert_eq!(&[0x16], reader.reference_delta_source().reference_delta());
        assert_eq!(&[0x17], reader.extra_target_source(PoolTag(0)).extra_targets());
        assert_eq!(&[] as &[u8], reader.extra_target_source(PoolTag(1)).extra_targets());
        assert_eq!(&[0x18], reader.extra_target_source(PoolTag(2)).extra_targets());

        let mut w = PatchElementWriter::new(em);
        w.set_equivalence_sink(EquivalenceSink::from_parts(vec![0x10], vec![0x00], vec![0x12]));
        w.set_extra_data_sink(ExtraDataSink::from_parts(vec![0x13]));
        w.set_raw_delta_sink(RawDeltaSink::from_parts(vec![0x14], vec![0x15]));
        w.set_reference_delta_sink(ReferenceDeltaSink::from_parts(vec![0x16]));
        w.set_target_sink(PoolTag(0), TargetSink::from_parts(vec![0x17]));
        w.set_target_sink(PoolTag(2), TargetSink::from_parts(vec![0x18]));
        test_serialize(&data, w.serialized_size(), |b| w.serialize_into(b));
    }

    #[test]
    fn patch_element_bad_equivalence() {
        // "old" too small.
        let mut data = create_patch_element();
        modify_byte(OFF_OLD_LENGTH, 0x51, 0x04, &mut data);
        test_invalid_initialize(&data, PatchElementReader::parse);

        // "new" too small.
        let mut data = create_patch_element();
        modify_byte(OFF_NEW_LENGTH, 0x13, 0x05, &mut data);
        test_invalid_initialize(&data, PatchElementReader::parse);
    }

    #[test]
    fn patch_element_wrong_extra_data() {
        // "new" too large: insufficient extra data.
        let mut data = create_patch_element();
        modify_byte(OFF_NEW_LENGTH, 0x13, 0x14, &mut data);
        test_invalid_initialize(&data, PatchElementReader::parse);

        // "new" too small: too much extra data.
        let mut data = create_patch_element();
        modify_byte(OFF_NEW_LENGTH, 0x13, 0x12, &mut data);
        test_invalid_initialize(&data, PatchElementReader::parse);
    }

    #[test]
    fn patch_element_wrong_version() {
        let mut data = create_patch_element();
        modify_byte(OFF_VERSION, 0x01, 0x02, &mut data);
        test_invalid_initialize(&data, PatchElementReader::parse);

        let mut data = create_patch_element();
        modify_byte(OFF_VERSION, 0x01, 0x00, &mut data);
        test_invalid_initialize(&data, PatchElementReader::parse);
    }

    #[test]
    fn ensemble_raw_patch() {
        let data = vec![
            // PatchHeader
            0x5A, 0x75, 0x63, 0x63, // magic
            0x02, 0x00, 0x00, 0x00, // major/minor version
            0x10, 0x32, 0x54, 0x76, // old_size
            0x00, 0x11, 0x22, 0x33, // old_crc
            0x01, 0, 0, 0, // new_size
            0x44, 0x55, 0x66, 0x77, // new_crc
            1, 0, 0, 0, // number of element
            // PatchElementHeader
            0x01, 0, 0, 0, // old_offset
            0x02, 0, 0, 0, // old_length
            0x00, 0, 0, 0, // new_offset
            0x01, 0, 0, 0, // new_length
            b'P', b'x', b'8', b'6', // exe_type = EXE_TYPE_WIN32_X8
            0x01, 0x00, // element version
            // EquivalenceSource
            0, 0, 0, 0, // src_skip size
            0, 0, 0, 0, // dst_skip size
            0, 0, 0, 0, // copy_count size
            // ExtraDataSource
            0x01, 0, 0, 0, // extra_data size
            0x04, // extra_data content
            // RawDeltaSource
            0, 0, 0, 0, // raw_delta_skip size
            0, 0, 0, 0, // raw_delta_diff size
            // ReferenceDeltaSource
            0, 0, 0, 0, // reference_delta size
            // PatchElementReader
            0, 0, 0, 0, // pool count
        ];
        let reader = zucchini_verified::patch::parse_patch(&data).unwrap();
        let header = header_of(reader.header);
        assert_eq!(MAGIC, header.magic);
        assert_eq!(MAJOR_VERSION, header.major_version);
        assert_eq!(MINOR_VERSION, header.minor_version);
        assert_eq!(0x7654_3210, header.old_size);
        assert_eq!(0x3322_1100, header.old_crc);
        assert_eq!(0x01, header.new_size);
        assert_eq!(0x7766_5544, header.new_crc);
        assert_eq!(1, reader.elements.len());

        let mut w = EnsemblePatchWriter::from_header(header);
        let mut pw = PatchElementWriter::new(match_of(reader.elements[0].em));
        pw.set_equivalence_sink(EquivalenceSink::new());
        pw.set_extra_data_sink(ExtraDataSink::from_parts(vec![0x04]));
        pw.set_raw_delta_sink(RawDeltaSink::new());
        pw.set_reference_delta_sink(ReferenceDeltaSink::new());
        w.add_element(pw);
        test_serialize(&data, w.serialized_size(), |b| w.serialize_into(b));
    }

    #[test]
    fn ensemble_check_file() {
        let data = vec![
            // PatchHeader
            0x5A, 0x75, 0x63, 0x63, // magic
            0x02, 0x00, 0x00, 0x00, // major/minor version
            0x05, 0x00, 0x00, 0x00, // old_size
            0xDF, 0x13, 0xE4, 0x10, // old_crc
            0x03, 0x00, 0x00, 0x00, // new_size
            0xDC, 0xF7, 0x00, 0x40, // new_crc
            1, 0, 0, 0, // number of element
            // PatchElementHeader
            0x01, 0, 0, 0, // old_offset
            0x02, 0, 0, 0, // old_length
            0x00, 0, 0, 0, // new_offset
            0x03, 0, 0, 0, // new_length
            b'P', b'x', b'8', b'6', // exe_type = EXE_TYPE_WIN32_X86
            0x01, 0x00, // element version
            // EquivalenceSource
            0, 0, 0, 0, // src_skip size
            0, 0, 0, 0, // dst_skip size
            0, 0, 0, 0, // copy_count size
            // ExtraDataSource
            0x03, 0, 0, 0, // extra_data size
            b'A', b'B', b'C', // extra_data content
            // RawDeltaSource
            0, 0, 0, 0, // raw_delta_skip size
            0, 0, 0, 0, // raw_delta_diff size
            // ReferenceDeltaSource
            0, 0, 0, 0, // reference_delta size
            // PatchElementReader
            0, 0, 0, 0, // pool count
        ];
        let reader = zucchini_verified::patch::parse_patch(&data).unwrap();
        let h = reader.header;
        let check_old = |f: &[u8]| f.len() == h.old_size as usize && crate::crc32::calculate_crc32(f) == h.old_crc;
        let check_new = |f: &[u8]| f.len() == h.new_size as usize && crate::crc32::calculate_crc32(f) == h.new_crc;
        let old_file = [0x10u8, 0x32, 0x54, 0x76, 0x98];
        let new_file = [0xBAu8, 0xDC, 0xFE];
        assert!(check_old(&old_file));
        assert!(check_new(&new_file));
        assert!(!check_old(&new_file));
        assert!(!check_new(&old_file));
    }

    fn invalid_header_patch(magic: [u8; 4], major: u8) -> ByteVector {
        let mut v = vec![];
        v.extend_from_slice(&magic);
        v.extend_from_slice(&[major, 0x00, 0x00, 0x00]); // major/minor version
        v.extend_from_slice(&[
            0x10, 0x32, 0x54, 0x76, // old_size
            0x00, 0x11, 0x22, 0x33, // old_crc
            0x03, 0x00, 0x00, 0x00, // new_size
            0x44, 0x55, 0x66, 0x77, // new_crc
            1, 0, 0, 0, // number of element
            // PatchElementHeader
            0x01, 0, 0, 0, // old_offset
            0x02, 0, 0, 0, // old_length
            0x00, 0, 0, 0, // new_offset
            0x03, 0, 0, 0, // new_length
            b'P', b'x', b'8', b'6', // exe_type = EXE_TYPE_WIN32_X86
            0x01, 0x00, // element version
            // EquivalenceSource
            0, 0, 0, 0, // src_skip size
            0, 0, 0, 0, // dst_skip size
            0, 0, 0, 0, // copy_count size
            // ExtraDataSource
            0, 0, 0, 0, // extra_data size
            // RawDeltaSource
            0, 0, 0, 0, // raw_delta_skip size
            0, 0, 0, 0, // raw_delta_diff size
            // ReferenceDeltaSource
            0, 0, 0, 0, // reference_delta size
            // PatchElementReader
            0, 0, 0, 0, // pool count
        ]);
        v
    }

    #[test]
    fn ensemble_invalid_magic() {
        let data = invalid_header_patch([0x42, 0x42, 0x42, 0x42], 0x02);
        assert!(zucchini_verified::patch::parse_patch(&data).is_none());
    }

    #[test]
    fn ensemble_invalid_version() {
        let data = invalid_header_patch([0x5A, 0x75, 0x63, 0x63], 0x01);
        assert!(zucchini_verified::patch::parse_patch(&data).is_none());
    }

    // --- Additional tests beyond the C++ suite ---

    /// Tiny xorshift64* PRNG for randomized tests.
    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    #[test]
    fn randomized_round_trip() {
        let mut rng = XorShift(0x1234_5678_9ABC_DEF1);
        for _ in 0..200 {
            let old_size = 64 + rng.below(200) as usize;
            let old: Vec<u8> = (0..old_size).map(|_| rng.next() as u8).collect();
            // 1..=3 elements tiling "new".
            let n_elems = 1 + rng.below(3) as usize;
            let mut new: Vec<u8> = Vec::new();
            let mut elems = Vec::new(); // (match, eqs, extra, deltas, refs, targets)
            for _ in 0..n_elems {
                let new_off = new.len();
                let new_len = 20 + rng.below(100) as usize;
                let old_off = rng.below(20) as usize;
                let old_len = 20 + rng.below((old_size - old_off - 20) as u64) as usize;
                // Random sorted, non-overlapping equivalences in dst.
                let mut eqs = Vec::new();
                let mut dst = 0usize;
                let mut total = 0usize;
                while dst < new_len && rng.below(4) != 0 {
                    dst += rng.below(5) as usize;
                    if dst >= new_len {
                        break;
                    }
                    let len = 1 + rng.below((new_len - dst).min(10) as u64) as usize;
                    let len = len.min(old_len);
                    let src = rng.below((old_len - len + 1) as u64) as usize;
                    eqs.push(Equivalence {
                        src_offset: src as u32,
                        dst_offset: dst as u32,
                        length: len as u32,
                    });
                    dst += len;
                    total += len;
                }
                let extra: Vec<u8> = (0..new_len - total).map(|_| rng.next() as u8).collect();
                let mut deltas = Vec::new();
                let mut off = 0u32;
                for _ in 0..rng.below(8) {
                    off += rng.below(50) as u32;
                    let mut d = rng.next() as i8;
                    if d == 0 {
                        d = 1;
                    }
                    deltas.push(RawDeltaUnit { copy_offset: off, diff: d });
                    off += 1;
                }
                let refs: Vec<i32> = (0..rng.below(8)).map(|_| rng.next() as i32).collect();
                let mut pools: Vec<(u8, Vec<u32>)> = Vec::new();
                for tag in 0..4u8 {
                    if rng.below(2) == 0 {
                        let mut t = 0u32;
                        let mut v = Vec::new();
                        for _ in 0..rng.below(6) {
                            t += rng.below(1000) as u32;
                            v.push(t);
                            t += 1;
                        }
                        pools.push((tag, v));
                    }
                }
                let exe = [ExecutableType::NoOp, ExecutableType::Win32X86, ExecutableType::Dex]
                    [rng.below(3) as usize];
                let em = ElementMatch {
                    old_element: Element::new(old_off, old_len, exe),
                    new_element: Element::new(new_off, new_len, exe),
                };
                new.extend((0..new_len).map(|_| rng.next() as u8));
                elems.push((em, eqs, extra, deltas, refs, pools));
            }

            let mut w = EnsemblePatchWriter::new(&old, &new);
            for (em, eqs, extra, deltas, refs, pools) in &elems {
                let mut pw = PatchElementWriter::new(*em);
                let mut es = EquivalenceSink::new();
                for e in eqs {
                    es.put_next(*e);
                }
                pw.set_equivalence_sink(es);
                pw.set_extra_data_sink(ExtraDataSink::from_parts(extra.clone()));
                let mut rs = RawDeltaSink::new();
                for d in deltas {
                    rs.put_next(*d);
                }
                pw.set_raw_delta_sink(rs);
                let mut rf = ReferenceDeltaSink::new();
                for r in refs {
                    rf.put_next(*r);
                }
                pw.set_reference_delta_sink(rf);
                for (tag, targets) in pools {
                    let mut ts = TargetSink::new();
                    for t in targets {
                        ts.put_next(*t);
                    }
                    pw.set_target_sink(PoolTag(*tag), ts);
                }
                w.add_element(pw);
            }
            let mut patch = Vec::new();
            w.serialize_into(&mut patch).unwrap();
            assert_eq!(patch.len(), w.serialized_size());

            let r = zucchini_verified::patch::parse_patch(&patch).unwrap();
            let h = r.header;
            assert!(old.len() == h.old_size as usize && crate::crc32::calculate_crc32(&old) == h.old_crc);
            assert!(new.len() == h.new_size as usize && crate::crc32::calculate_crc32(&new) == h.new_crc);
            assert_eq!(r.elements.len(), elems.len());
            for (er, (em, eqs, extra, deltas, refs, pools)) in r.elements.iter().zip(&elems) {
                assert_eq!(&match_of(er.em), em);
                let mut s = er.equivalence_source();
                for e in eqs {
                    let g = s.get_next().unwrap();
                    assert_eq!((g.src_offset, g.dst_offset, g.length), (e.src_offset, e.dst_offset, e.length));
                }
                assert!(s.get_next().is_none());
                assert!(s.done());
                let mut s = er.extra_data_source();
                assert_eq!(s.get_next(extra.len() as u32), Some(&extra[..]));
                assert!(s.done());
                let mut s = er.raw_delta_source();
                for d in deltas {
                    let g = s.get_next().unwrap();
                    assert_eq!((g.copy_offset, g.diff), (d.copy_offset, d.diff));
                }
                assert!(s.done());
                let mut s = er.reference_delta_source();
                for v in refs {
                    assert_eq!(s.get_next(), Some(*v));
                }
                assert!(s.done());
                for tag in 0..4u8 {
                    let expected = pools.iter().find(|(t, _)| *t == tag);
                    let Some(i) = er.pools.iter().position(|p| p.tag == tag) else {
                        // An absent pool is only legal when no targets were written.
                        assert!(expected.is_none_or(|(_, t)| t.is_empty()));
                        continue;
                    };
                    let mut s = er.target_source(i);
                    if let Some((_, targets)) = expected {
                        for t in targets {
                            assert_eq!(s.get_next(), Some(*t));
                        }
                    }
                    assert!(s.done());
                }
            }

            // Truncated patches must be rejected, never panic.
            for cut in [0, 1, 10, patch.len() / 2, patch.len() - 1] {
                assert!(zucchini_verified::patch::parse_patch(&patch[..cut]).is_none());
            }
            // Trailing garbage is rejected.
            let mut longer = patch.clone();
            longer.push(0);
            assert!(zucchini_verified::patch::parse_patch(&longer).is_none());
        }
    }
}
