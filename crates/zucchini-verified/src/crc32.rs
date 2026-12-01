//! CRC-32 (reflected, polynomial 0xEDB88320), matching `crc32.cc`.
//!
//! The spec is the bitwise definition; the exec code uses a 256-entry table
//! that is built (and proven correct) at run time.

use vstd::prelude::*;

verus! {

pub const POLY: u32 = 0xEDB8_8320;

/// One bitwise round: `(r >> 1) ^ (POLY & mask)` where mask is all ones iff
/// the low bit of `r` is set.
pub open spec fn crc_round(r: u32) -> u32 {
    (r >> 1u32) ^ (if r & 1u32 == 1u32 { 0xEDB8_8320u32 } else { 0u32 })
}

/// `n` bitwise rounds.
pub open spec fn crc_rounds(x: u32, n: nat) -> u32
    decreases n,
{
    if n == 0 {
        x
    } else {
        crc_round(crc_rounds(x, (n - 1) as nat))
    }
}

/// Bitwise processing of one byte: xor into the register, then 8 rounds.
pub open spec fn crc_byte_step(crc: u32, b: u8) -> u32 {
    crc_rounds(crc ^ (b as u32), 8)
}

/// Register after processing `s` from the initial value `0xFFFFFFFF`.
pub open spec fn crc_fold(s: Seq<u8>) -> u32
    decreases s.len(),
{
    if s.len() == 0 {
        0xFFFF_FFFFu32
    } else {
        crc_byte_step(crc_fold(s.drop_last()), s.last())
    }
}

/// The CRC-32 of `s` (final xor with `0xFFFFFFFF`).
pub open spec fn crc32_spec(s: Seq<u8>) -> u32 {
    crc_fold(s) ^ 0xFFFF_FFFFu32
}

/// `crc_round` is linear over xor.
proof fn lemma_round_xor(a: u32, b: u32)
    ensures
        crc_round(a ^ b) == crc_round(a) ^ crc_round(b),
{
    assert(crc_round(a ^ b) == crc_round(a) ^ crc_round(b)) by (bit_vector);
}

proof fn lemma_rounds_xor(a: u32, b: u32, n: nat)
    ensures
        crc_rounds(a ^ b, n) == crc_rounds(a, n) ^ crc_rounds(b, n),
    decreases n,
{
    if n > 0 {
        lemma_rounds_xor(a, b, (n - 1) as nat);
        lemma_round_xor(crc_rounds(a, (n - 1) as nat), crc_rounds(b, (n - 1) as nat));
    }
}

/// If the low `8 - k` ... bits: when the low 8 bits of `x` are zero, `k < 8`
/// rounds just shift right.
proof fn lemma_rounds_hi(x: u32, k: nat)
    requires
        x & 0xFFu32 == 0u32,
        k <= 8,
    ensures
        crc_rounds(x, k) == x >> (k as u32),
    decreases k,
{
    if k == 0 {
        assert(x >> 0u32 == x) by (bit_vector);
    } else {
        lemma_rounds_hi(x, (k - 1) as nat);
        let kk = (k - 1) as u32;
        let y = x >> kk;
        assert(kk < 8);
        assert(y & 1u32 == 0u32) by (bit_vector)
            requires
                x & 0xFFu32 == 0u32,
                kk < 8u32,
                y == x >> kk,
        ;
        assert((y >> 1u32) ^ 0u32 == x >> (kk + 1)) by (bit_vector)
            requires
                y == x >> kk,
                kk < 8u32,
        ;
        assert(crc_rounds(x, k) == crc_round(y));
        assert(crc_round(y) == (y >> 1u32) ^ 0u32);
        assert(k as u32 == kk + 1);
    }
}

/// The table-driven byte step equals the bitwise one:
/// `rounds(x, 8) == rounds(x & 0xFF, 8) ^ (x >> 8)`.
pub proof fn lemma_table_step(x: u32)
    ensures
        crc_rounds(x, 8) == crc_rounds(x & 0xFFu32, 8) ^ (x >> 8u32),
{
    let lo = x & 0xFFu32;
    let hi = x & 0xFFFF_FF00u32;
    assert(x == lo ^ hi) by (bit_vector)
        requires
            lo == x & 0xFFu32,
            hi == x & 0xFFFF_FF00u32,
    ;
    assert(hi & 0xFFu32 == 0u32) by (bit_vector)
        requires
            hi == x & 0xFFFF_FF00u32,
    ;
    lemma_rounds_xor(lo, hi, 8);
    lemma_rounds_hi(hi, 8);
    assert(hi >> 8u32 == x >> 8u32) by (bit_vector)
        requires
            hi == x & 0xFFFF_FF00u32,
    ;
}

/// Builds the 256-entry table; entry `i` is 8 bitwise rounds of `i`.
pub fn make_table() -> (t: [u32; 256])
    ensures
        forall|i: int| 0 <= i < 256 ==> t[i] == crc_rounds(i as u32, 8),
{
    let mut t = [0u32; 256];
    let mut i: usize = 0;
    while i < 256
        invariant
            i <= 256,
            forall|k: int| 0 <= k < i ==> t[k] == crc_rounds(k as u32, 8),
        decreases 256 - i,
    {
        let mut r: u32 = i as u32;
        let mut j: u32 = 0;
        while j < 8
            invariant
                j <= 8,
                i < 256,
                r == crc_rounds(i as u32, j as nat),
            decreases 8 - j,
        {
            r = (r >> 1) ^ (if r & 1 == 1 { POLY } else { 0 });
            j += 1;
        }
        t[i] = r;
        i += 1;
    }
    t
}

/// CRC-32 of `data`, equal to `crc32_spec(data@)`.
pub fn calculate_crc32(data: &[u8]) -> (r: u32)
    ensures
        r == crc32_spec(data@),
{
    let table = make_table();
    let mut ret: u32 = 0xFFFF_FFFF;
    let mut i: usize = 0;
    while i < data.len()
        invariant
            i <= data.len(),
            ret == crc_fold(data@.subrange(0, i as int)),
            forall|k: int| 0 <= k < 256 ==> table[k] == crc_rounds(k as u32, 8),
        decreases data.len() - i,
    {
        let bb = data[i];
        let x = ret ^ (bb as u32);
        proof {
            lemma_table_step(x);
            assert(data@.subrange(0, i as int + 1).drop_last() =~= data@.subrange(0, i as int));
            assert(x & 0xFFu32 < 256) by (bit_vector);
            // x >> 8 == ret >> 8 because the byte only touches the low 8 bits.
            assert((ret ^ (bb as u32)) >> 8u32 == ret >> 8u32) by (bit_vector)
                requires
                    bb as u32 <= 0xFFu32,
            ;
            assert(data@.subrange(0, i as int + 1).last() == bb);
        }
        ret = table[(x & 0xFF) as usize] ^ (ret >> 8);
        i += 1;
    }
    proof {
        assert(data@.subrange(0, data.len() as int) =~= data@);
    }
    ret ^ 0xFFFF_FFFF
}

} // verus!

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
        // Standard check value.
        assert_eq!(calculate_crc32(b"123456789"), 0xCBF4_3926);
    }
}
