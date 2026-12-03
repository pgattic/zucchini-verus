//! Port of the formatting helpers of `io_utils.h` and `CastExecutableTypeToString`
//! (`image_utils.h`) used by the diagnostic tools.

use crate::types::ExecutableType;

/// `operator<<(AsHex<N, T>)`: the low `n` hex digits of `value`, uppercase,
/// zero padded. If `value` does not fit in `n` digits, `"..."` is prepended
/// to flag the truncation (C++ does the same with its shifted copy of `value`).
pub fn as_hex(n: u32, value: u64) -> String {
    let mut s = String::new();
    if n < 16 && (value >> (4 * n)) != 0 {
        s.push_str("...");
    }
    let mut i = n;
    while i > 0 {
        i -= 1;
        let shift = 4 * i;
        let digit = if shift >= 64 { 0 } else { ((value >> shift) & 0xF) as u8 };
        s.push(char::from(b"0123456789ABCDEF"[digit as usize]));
    }
    s
}

/// `AsHex<8>` on an `offset_t`/`size_t`.
pub fn as_hex8(value: u64) -> String {
    as_hex(8, value)
}

/// `CastExecutableTypeToString`: the four ASCII characters of the type tag
/// (e.g. `"Px86"`), little-endian order. Non-UTF-8 bytes (only possible for
/// `Unknown`) are replaced.
pub fn cast_executable_type_to_string(exe_type: ExecutableType) -> String {
    let v = exe_type.to_u32();
    let bytes = [v as u8, (v >> 8) as u8, (v >> 16) as u8, (v >> 24) as u8];
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex() {
        assert_eq!(as_hex(8, 0), "00000000");
        assert_eq!(as_hex(8, 0xABCDEF), "00ABCDEF");
        assert_eq!(as_hex(8, 0xFFFF_FFFF), "FFFFFFFF");
        assert_eq!(as_hex(8, 0x1_2345_6789), "...23456789");
        assert_eq!(as_hex(2, 0x1FF), "...FF");
        assert_eq!(as_hex(16, u64::MAX), "FFFFFFFFFFFFFFFF");
    }

    #[test]
    fn type_strings() {
        assert_eq!(cast_executable_type_to_string(ExecutableType::Win32X86), "Px86");
        assert_eq!(cast_executable_type_to_string(ExecutableType::ElfAArch64), "EA64");
        assert_eq!(cast_executable_type_to_string(ExecutableType::NoOp), "NoOp");
        assert_eq!(cast_executable_type_to_string(ExecutableType::Dex), "DEX ");
    }
}
