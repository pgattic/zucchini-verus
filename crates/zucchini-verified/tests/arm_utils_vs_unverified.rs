//! Differential tests of `zucchini_verified::arm::utils` against the unverified
//! port (`zucchini::disasm::arm_utils`): decode / encode / read / write for all
//! eight address types over millions of random codes (biased to the valid
//! opcode spaces), random displacements and RVAs, plus fetch / store, and the
//! port's unit-test expectations run on the verified code.

mod arm_common;

use arm_common::*;
use zucchini_verified::arm::utils as v;
use zucchini_verified::arm::utils::{ArmAddrType as T, ArmAlign};

const ITERS: usize = 600_000;

/// (value, mask): opcode patterns in which the type's valid space lives.
fn templates(t: T) -> &'static [(u32, u32)] {
    match t {
        T::A24 => &[(0x0A00_0000, 0x0F00_0000), (0x0B00_0000, 0x0F00_0000)],
        T::T8 => &[(0xD000, 0xF000), (0xDE00, 0xFF00), (0xDF00, 0xFF00)],
        T::T11 => &[(0xE000, 0xF800)],
        T::T20 => &[(0xF000_8000, 0xF800_D000), (0xF3C0_8000, 0xFFC0_D000)],
        T::T24 => &[(0xF000_9000, 0xF800_D000), (0xF000_D000, 0xF800_D000), (0xF000_C000, 0xF800_D000)],
        T::Immd14 => &[(0x3600_0000, 0x7F00_0000), (0x3700_0000, 0x7F00_0000)],
        T::Immd19 => &[(0x5400_0000, 0xFF00_0010), (0x3400_0000, 0x7F00_0000), (0x3500_0000, 0x7F00_0000)],
        T::Immd26 => &[(0x1400_0000, 0xFC00_0000), (0x9400_0000, 0xFC00_0000)],
    }
}

fn gen_code(rng: &mut Rng, t: T) -> u32 {
    let w16 = width(t) == 2;
    let r = rng.val();
    let mut c = if rng.below(4) == 0 {
        r
    } else {
        let tp = templates(t);
        let (val, mask) = tp[rng.below(tp.len() as u64) as usize];
        // Mostly keep the other bits random; sometimes all-zero / all-one payloads.
        let other = match rng.below(6) {
            0 => 0,
            1 => u32::MAX,
            _ => r,
        };
        (other & !mask) | val
    };
    if w16 {
        c &= 0xFFFF;
    }
    c
}

fn gen_disp(rng: &mut Rng) -> i32 {
    match rng.below(8) {
        0 => (rng.val() as i32) >> rng.below(32),
        1 => ((rng.u32() & 0xFFFF) as i32 - 0x8000) << rng.below(14),
        2 => (rng.below(0x200) as i32 - 0x100) << rng.below(4),
        3 => {
            // Around signed-fit boundaries.
            let k = 8 + rng.below(20) as u32;
            (1i32 << k).wrapping_add(rng.below(9) as i32 - 4) * if rng.below(2) == 0 { 1 } else { -1 }
        }
        _ => rng.u32() as i32,
    }
}

fn gen_rva(rng: &mut Rng) -> u32 {
    let r = rng.val();
    match rng.below(4) {
        0 => r & !3,
        1 => r & !1,
        _ => r,
    }
}

#[test]
fn decode_encode_read_write_random() {
    let mut rng = Rng::new(0x1234_5678_9ABC_DEF1);
    let mut decoded = 0usize;
    let mut encoded = 0usize;
    let mut read_ok = 0usize;
    let mut write_ok = 0usize;
    for &t in ALL.iter() {
        for _ in 0..ITERS {
            let code = gen_code(&mut rng, t);
            let d = v_decode(t, code);
            assert_eq!(d, p_decode(t, code), "decode {t:?} {code:#x}");
            decoded += d.is_some() as usize;

            let disp = gen_disp(&mut rng);
            let e = v::encode(t, disp, code);
            assert_eq!(e, p_encode(t, disp, code), "encode {t:?} {disp:#x} {code:#x}");
            encoded += e.is_some() as usize;
            // encode(decode(x)) == x where decode succeeds.
            if let Some((_, dd)) = d {
                assert_eq!(v::encode(t, dd, code), Some(code), "roundtrip {t:?} {code:#x}");
            }

            let rva = gen_rva(&mut rng);
            let r = v::read(t, rva, code);
            assert_eq!(r, p_read(t, rva, code), "read {t:?} {rva:#x} {code:#x}");
            read_ok += r.is_some() as usize;

            // Write: biased so that the target is near the instruction.
            let target = match rng.below(3) {
                0 => rva.wrapping_add(gen_disp(&mut rng) as u32),
                1 => gen_rva(&mut rng),
                _ => r.unwrap_or(rva),
            };
            let w = v::write(t, rva, target, code);
            assert_eq!(w, p_write(t, rva, target, code), "write {t:?} {rva:#x} {target:#x} {code:#x}");
            write_ok += w.is_some() as usize;

            if let Some(nc) = w {
                assert_eq!(v::read(t, rva, nc), Some(target), "read(write) {t:?} {rva:#x} {target:#x} {code:#x}");
            }
        }
    }
    eprintln!("decoded {decoded} encoded {encoded} read {read_ok} write {write_ok}");
    assert!(decoded > 1_000_000 && encoded > 500_000 && read_ok > 500_000 && write_ok > 200_000);
}

#[test]
fn exhaustive_16_bit() {
    let mut rng = Rng::new(77);
    for &t in &[T::T8, T::T11] {
        for code in 0..=0xFFFFu32 {
            assert_eq!(v_decode(t, code), p_decode(t, code));
            for _ in 0..4 {
                let disp = gen_disp(&mut rng);
                assert_eq!(v::encode(t, disp, code), p_encode(t, disp, code));
                let rva = gen_rva(&mut rng);
                assert_eq!(v::read(t, rva, code), p_read(t, rva, code));
                let tg = rva.wrapping_add((rng.below(0x400) as u32) << 1).wrapping_sub(0x200);
                assert_eq!(v::write(t, rva, tg, code), p_write(t, rva, tg, code));
            }
        }
    }
    // Systematic displacements for every valid code type.
    for &t in &[T::T8, T::T11] {
        for disp in -0x1200i32..0x1200 {
            for &code in &[0xD000u32, 0xD5AB, 0xDE00, 0xE000, 0xE7FF, 0xE123] {
                assert_eq!(v::encode(t, disp, code), p_encode(t, disp, code));
            }
        }
    }
}

#[test]
fn systematic_displacements() {
    // Every displacement in a window and around power-of-two boundaries.
    let codes: [(T, u32); 6] = [
        (T::A24, 0xEA00_0000),
        (T::A24, 0xFA00_0000),
        (T::T20, 0xF000_8000),
        (T::T24, 0xF000_9000),
        (T::T24, 0xF000_C000),
        (T::Immd26, 0x1400_0000),
    ];
    let mut disps: Vec<i32> = (-5000..5000).collect();
    for k in 1..32 {
        for d in -6i64..=6 {
            disps.push(((1i64 << k) + d) as i32);
            disps.push((-(1i64 << k) + d) as i32);
        }
    }
    for (t, code) in codes {
        for &d in &disps {
            assert_eq!(v::encode(t, d, code), p_encode(t, d, code), "{t:?} {d:#x}");
        }
    }
    for &(t, code) in &[(T::Immd14, 0x3600_0000u32), (T::Immd19, 0x5400_0000), (T::Immd26, 0x9400_0000)] {
        for &d in &disps {
            assert_eq!(v::encode(t, d, code), p_encode(t, d, code), "{t:?} {d:#x}");
        }
    }
}

#[test]
fn thumb2_instruction_size_exhaustive() {
    for c in 0..=0xFFFFu16 {
        assert_eq!(v::get_thumb2_instruction_size(c), zucchini::disasm::arm_utils::get_thumb2_instruction_size(c));
    }
}

#[test]
fn rva_helpers() {
    use zucchini::disasm::arm_utils as pa;
    let mut rng = Rng::new(5);
    for _ in 0..500_000 {
        let (a, b) = (rng.val(), rng.val());
        let d = rng.val() as i32;
        for (va, pa_) in [(ArmAlign::Align2, pa::ArmAlign::Align2), (ArmAlign::Align4, pa::ArmAlign::Align4)] {
            assert_eq!(v::get_arm_target_rva_from_disp(a, d, va), pa::get_arm_target_rva_from_disp(a, d, pa_));
            assert_eq!(v::get_thumb2_target_rva_from_disp(a, d, va), pa::get_thumb2_target_rva_from_disp(a, d, pa_));
            assert_eq!(v::get_arm_disp_from_target_rva(a, b, va), pa::get_arm_disp_from_target_rva(a, b, pa_));
            assert_eq!(v::get_thumb2_disp_from_target_rva(a, b, va), pa::get_thumb2_disp_from_target_rva(a, b, pa_));
        }
        assert_eq!(v::get_aarch64_target_rva_from_disp(a, d), pa::get_aarch64_target_rva_from_disp(a, d));
        assert_eq!(v::get_aarch64_disp_from_target_rva(a, b), pa::get_aarch64_disp_from_target_rva(a, b));
    }
}

#[test]
fn fetch_store_random() {
    let mut rng = Rng::new(99);
    for _ in 0..200_000 {
        let n = rng.below(14) as usize;
        let img: Vec<u8> = (0..n).map(|_| rng.u32() as u8).collect();
        let t = ALL[rng.below(8) as usize];
        let idx = match rng.below(6) {
            0 => usize::MAX - rng.below(3) as usize,
            _ => rng.below(16) as usize,
        };
        assert_eq!(v::fetch(t, &img, idx), p_fetch(t, &img, idx));
        let code = rng.u32() & if width(t) == 2 { 0xFFFF } else { u32::MAX };
        let mut a = img.clone();
        let mut b = img.clone();
        let ra = v::store(t, &mut a, idx, code);
        let rb = p_store(t, &mut b, idx, code);
        assert_eq!(ra, rb);
        assert_eq!(a, b);
        if ra {
            // Only [idx, idx + width) modified, and fetch reads back the code.
            for j in 0..img.len() {
                if !(idx <= j && j < idx + width(t)) {
                    assert_eq!(a[j], img[j]);
                }
            }
            assert_eq!(v::fetch(t, &a, idx), Some(code));
        } else {
            assert_eq!(a, img);
        }
    }
}

// ---- Port unit-test expectations (arm_utils/tests.rs) on the verified code ----

const CS_B_T2: u16 = 0xE000;
const CS_BAL_A1: u32 = 0x0A00_0000 | (0xE << 28);
const CS_BL_T1: u32 = 0xF000_D000 | 0x0000_2800;
const CS_B_T4: u32 = 0xF000_9000 | 0x0000_2800;
const CS_BLX_T2: u32 = 0xF000_C000 | 0x0000_2800;
const CS64_B: u32 = 0x1400_0000;

#[test]
fn unit_fetch_store() {
    let bytes = [0x10u8, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE];
    assert_eq!(Some(0x76543210), v::fetch_arm_code32(&bytes, 0));
    assert_eq!(Some(0xFEDCBA98), v::fetch_arm_code32(&bytes, 4));
    assert_eq!(Some(0x3210), v::fetch_thumb2_code16(&bytes, 0));
    assert_eq!(Some(0xFEDC), v::fetch_thumb2_code16(&bytes, 6));
    assert_eq!(Some(0x32107654), v::fetch_thumb2_code32(&bytes, 0));
    assert_eq!(Some(0xBA98FEDC), v::fetch_thumb2_code32(&bytes, 4));
    assert_eq!(None, v::fetch_arm_code32(&bytes, 5));
    assert_eq!(None, v::fetch_thumb2_code16(&bytes, 7));
    assert_eq!(None, v::fetch_thumb2_code32(&bytes, 5));
    assert_eq!(None, v::fetch_arm_code32(&bytes, usize::MAX));

    let expected = [
        0xFFu8, 0xFF, 0xFF, 0xFF, 0x10, 0x32, 0x54, 0x76, 0xFF, 0xFF, 0x42, 0x86, 0xFF, 0xFF, 0xDC, 0xFE, 0x98, 0xBA,
        0xFF, 0xFF, 0xFF, 0xFF,
    ];
    let mut bytes = vec![0xFFu8; 4 * 2 + 2 * 3 + 4 * 2];
    assert!(v::store_arm_code32(&mut bytes, 4, 0x76543210));
    assert!(v::store_thumb2_code16(&mut bytes, 10, 0x8642));
    assert!(v::store_thumb2_code32(&mut bytes, 14, 0xFEDCBA98));
    assert_eq!(&expected[..], &bytes[..]);
    let len = bytes.len();
    assert!(!v::store_arm_code32(&mut bytes, len - 3, 0));
    assert!(!v::store_thumb2_code32(&mut bytes, len - 3, 0));
    assert_eq!(&expected[..], &bytes[..]);

    let mut bytes = [0x10u8, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE];
    assert!(v::store_arm_code32(&mut bytes, 0, 0x112233AB));
    assert!(v::store_arm_code32(&mut bytes, 4, 0x00FF5A69));
    assert_eq!([0xAB, 0x33, 0x22, 0x11, 0x69, 0x5A, 0xFF, 0x00], bytes);
}

#[test]
fn unit_main() {
    let a4 = ArmAlign::Align4;
    let a2 = ArmAlign::Align2;
    {
        let instr_rva = 0x00103050;
        let code = v::fetch_arm_code32(&[0x00, 0x01, 0x02, 0xEA], 0).unwrap();
        assert_eq!(0xEA020100, code);
        assert_eq!(Some((a4, 0x00080400)), v::decode_a24(code));
        assert_eq!(Some(code), v::encode_a24(0x00080400, CS_BAL_A1));
        let target = v::read_a24(instr_rva, code).unwrap();
        assert_eq!(0x00183458, target);
        assert_eq!(Some(code), v::write_a24(instr_rva, target, CS_BAL_A1));
    }
    {
        let instr_rva = 0x001030A2;
        let code = v::fetch_thumb2_code16(&[0xF3, 0xE7], 0).unwrap();
        assert_eq!(0xE7F3, code);
        assert_eq!(Some((a2, -0x1A)), v::decode_t11(code));
        assert_eq!(Some(code), v::encode_t11(-0x1A, CS_B_T2));
        let target = v::read_t11(instr_rva, code).unwrap();
        assert_eq!(0x0010308C, target);
        assert_eq!(Some(code), v::write_t11(instr_rva, target, CS_B_T2));
    }
    {
        let instr_rva = 0x001030A2;
        let code = v::fetch_thumb2_code32(&[0x00, 0xF0, 0x01, 0xFA], 0).unwrap();
        assert_eq!(0xF000FA01, code);
        assert_eq!(Some((a2, 0x402)), v::decode_t24(code));
        assert_eq!(Some(code), v::encode_t24(0x402, CS_BL_T1));
        let target = v::read_t24(instr_rva, code).unwrap();
        assert_eq!(0x001034A8, target);
        assert_eq!(Some(code), v::write_t24(instr_rva, target, CS_BL_T1));
    }
    {
        let instr_rva = 0x00103050;
        let code = v::fetch_arm_code32(&[0x02, 0x01, 0x02, 0x14], 0).unwrap();
        assert_eq!(0x14020102, code);
        assert_eq!(Some((a4, 0x00080408)), v::decode_immd26(code));
        assert_eq!(Some(code), v::encode_immd26(0x00080408, CS64_B));
        let target = v::read_immd26(instr_rva, code).unwrap();
        assert_eq!(0x00183458, target);
        assert_eq!(Some(code), v::write_immd26(instr_rva, target, CS64_B));
    }
}

#[test]
fn unit_blx_complication() {
    let run = |instr_rva: u32, bytes: [u8; 4], exp_code: u32, exp_disp: i32, clean: u32, exp_target: u32| {
        let code = v::fetch_thumb2_code32(&bytes, 0).unwrap();
        assert_eq!(exp_code, code);
        let (_, disp) = v::decode_t24(code).unwrap();
        assert_eq!(exp_disp, disp);
        assert_eq!(Some(code), v::encode_t24(disp, clean));
        let target = v::read_t24(instr_rva, code).unwrap();
        assert_eq!(exp_target, target);
        assert_eq!(Some(code), v::write_t24(instr_rva, target, clean));
    };
    run(0x001030A0, [0x01, 0xF0, 0x06, 0xB0], 0xF001B006, 0x0040100C, CS_B_T4, 0x005040B0);
    run(0x001030A2, [0x01, 0xF0, 0x06, 0xB0], 0xF001B006, 0x0040100C, CS_B_T4, 0x005040B2);
    run(0x001030A0, [0x01, 0xF0, 0x06, 0xE0], 0xF001E006, 0x0040100C, CS_BLX_T2, 0x005040B0);
    run(0x001030A2, [0x01, 0xF0, 0x06, 0xE0], 0xF001E006, 0x0040100C, CS_BLX_T2, 0x005040B0);
}

#[test]
fn unit_thumb2_instruction_size() {
    assert_eq!(2, v::get_thumb2_instruction_size(0xDE00));
    assert_eq!(2, v::get_thumb2_instruction_size(0xE000));
    assert_eq!(4, v::get_thumb2_instruction_size(0xE800));
    assert_eq!(4, v::get_thumb2_instruction_size(0xF000));
    assert_eq!(4, v::get_thumb2_instruction_size(0xFFFF));
    assert_eq!(2, v::get_thumb2_instruction_size(0x0B00));
}

/// Port of the `aarch32_encode_decode` / `aarch64_encode_decode` field sweeps:
/// every cond (A24) and a sweep of payload bits, compared to the port.
#[test]
fn unit_field_sweeps() {
    for cond in 0..=0xFu32 {
        for hbit in 0..2u32 {
            for p in [0u32, 1, 2, 0x7F_FFFF, 0x80_0000, 0xFF_FFFF, 0x12_3456] {
                let code = (cond << 28) | (0xA << 24) | (hbit << 24) | p;
                assert_eq!(v_decode(T::A24, code), p_decode(T::A24, code));
            }
        }
    }
    for bit in 0..32 {
        for &t in ALL.iter() {
            let c = 1u32 << bit;
            if width(t) == 2 && bit >= 16 {
                continue;
            }
            assert_eq!(v_decode(t, c), p_decode(t, c));
        }
    }
}
