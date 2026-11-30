//! Port of `crc32.cc`: minimal CRC-32 (reflected, poly 0xEDB88320).

const fn make_table() -> [u32; 256] {
    const POLY: u32 = 0xEDB8_8320;
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut r = i as u32;
        let mut j = 0;
        while j < 8 {
            r = (r >> 1) ^ (POLY & !((r & 1).wrapping_sub(1)));
            j += 1;
        }
        table[i] = r;
        i += 1;
    }
    table
}

static TABLE: [u32; 256] = make_table();

/// Computes the CRC-32 of `data`.
pub fn calculate_crc32(data: &[u8]) -> u32 {
    let mut ret: u32 = 0xFFFF_FFFF;
    let mut i = 0;
    while i < data.len() {
        ret = TABLE[((ret ^ data[i] as u32) & 0xFF) as usize] ^ (ret >> 8);
        i += 1;
    }
    ret ^ 0xFFFF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    const BYTES: [u8; 10] = [0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 0x10, 0x00];

    #[test]
    fn all() {
        assert_eq!(calculate_crc32(&BYTES[..0]), 0x0000_0000);
        assert_eq!(calculate_crc32(&BYTES[..1]), 0xCFB5_FFE9);
        assert_eq!(calculate_crc32(&BYTES[8..9]), 0xCFB5_FFE9);
        assert_eq!(calculate_crc32(&BYTES[9..]), 0xD202_EF8D);
        assert_eq!(calculate_crc32(&BYTES), 0xA86F_D7D6);
        assert_eq!(calculate_crc32(&BYTES[..9]), 0x0762_F38B);
    }
}
