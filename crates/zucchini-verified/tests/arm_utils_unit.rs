//! Ports of `arm_utils_unittest.cc` (and the property tests of the former
//! unverified port) running against the Verus-verified implementation
//! `zucchini_verified::arm::utils`. The generic `ArmAddrTraits` of the port is
//! the `ArmAddrType` dispatch of the verified crate (`decode` / `encode` /
//! `read` / `write` take the address type first; 16-bit codes are widened).

use std::collections::BTreeMap;

use zucchini_verified::arm::utils::ArmAddrType;
use zucchini_verified::arm::utils::*;

type Rva = u32;
type ArmDisp = i32;

const INVALID_RVA: Rva = u32::MAX - 1;

// "Clean slate" codes for branch encodings with disp = 0 (and cond = 0).
const CS_B_A1: u32 = 0x0A00_0000;
const CS_BL_A1: u32 = 0x0B00_0000;
const CS_BLX_A2: u32 = 0xFA00_0000;
const CS_B_T1: u32 = 0xD000;
const CS_B_T2: u32 = 0xE000;
const CS_B_T3: u32 = 0xF000_8000;
const CS_B_T4: u32 = 0xF000_9000 | 0x0000_2800;
const CS_BL_T1: u32 = 0xF000_D000 | 0x0000_2800;
const CS_BLX_T2: u32 = 0xF000_C000 | 0x0000_2800;

const CS64_TBZW: u32 = 0x3600_0000;
const CS64_TBZZ: u32 = 0xB600_0000;
const CS64_TBNZW: u32 = 0x3700_0000;
const CS64_TBNZZ: u32 = 0xB700_0000;
const CS64_BCOND: u32 = 0x5400_0000;
const CS64_CBZW: u32 = 0x3400_0000;
const CS64_CBZZ: u32 = 0xB400_0000;
const CS64_CBNZW: u32 = 0x3500_0000;
const CS64_CBNZZ: u32 = 0xB500_0000;
const CS64_B: u32 = 0x1400_0000;
const CS64_BL: u32 = 0x9400_0000;

const CS_BAL_A1: u32 = CS_B_A1 | (0xE << 28);

/// Port of the test helper `SplitBits`.
fn split_bits(pattern: &str, value: u32) -> Option<BTreeMap<String, u32>> {
    let mut tokens: Vec<String> = Vec::new();
    let mut bracket: Option<usize> = None;
    for (i, ch) in pattern.char_indices() {
        match bracket {
            None => {
                if ch == '(' {
                    bracket = Some(i + 1);
                } else if ch != ' ' {
                    tokens.push(ch.to_string());
                }
            }
            Some(start) => {
                if ch == ')' {
                    tokens.push(pattern[start..i].to_string());
                    bracket = None;
                }
            }
        }
    }
    assert!(bracket.is_none());
    let n = tokens.len();
    assert!(n == 32 || (n == 16 && value <= 0xFFFF));
    let mut comps: BTreeMap<String, u32> = BTreeMap::new();
    for (i, tok) in tokens.iter().enumerate() {
        assert!(!tok.is_empty());
        let bit = (value >> (n - 1 - i)) & 1;
        let first = tok.chars().next().unwrap();
        if tok == "0" || tok == "1" {
            if first as u32 != '0' as u32 + bit {
                return None;
            }
        } else if first.is_ascii_uppercase() {
            if let Some(&v) = comps.get(tok) {
                if v != bit {
                    return None;
                }
            } else {
                comps.insert(tok.clone(), bit);
            }
        } else if first.is_ascii_lowercase() {
            let e = comps.entry(tok.clone()).or_insert(0);
            *e = (*e << 1) | bit;
        } else if tok != "." {
            return None;
        }
    }
    Some(comps)
}

#[test]
fn split_bits_helper() {
    let run = |expected: &str, pattern: &str, value: u32| {
        let r = split_bits(pattern, value);
        if expected == "BAD" {
            assert!(r.is_none(), "{pattern}");
        } else {
            let c = r.unwrap_or_else(|| panic!("{pattern}"));
            let s: Vec<String> = c.iter().map(|(k, v)| format!("{k}={v:X}")).collect();
            assert_eq!(expected, s.join(","));
        }
    };
    run("a=ABCD0123", "aaaaaaaa aaaaaaaa aaaaaaaa aaaaaaaa", 0xABCD0123);
    run("a=ABCD,b=123", "aaaaaaaa aaaaaaaa bbbbbbbb bbbbbbbb", 0xABCD0123);
    run("a=23,b=1,c=CD,d=AB", "dddddddd cccccccc bbbbbbbb aaaaaaaa", 0xABCD0123);
    run("", "........ ........ ........ ........", 0xABCD0123);
    run("t=AC02", " tttt.... tt tt.... tttt....tttt....  ", 0xABCD0123);
    run("a=8,b=C,c=E,d1=F", "aaaabbbb cccc(d1)(d1)(d1)(d1)", 0x8CEF);
    run("a=F,b=7,c=3,d1=1", "abc(d1)abc(d1) abc(d1)abc(d1)", 0x8CEF);
    run("A1=0,X=1", "(A1)XX(A1) X(A1)(A1)(A1)   (X)(A1)(X)X(X)(X)X(A1)", 0x68BE);
    run("BAD", "(A1)XX(A1) X(A1)(A1)(A1)   (X)(A1)(X)X(X)(X)X(A1)", 0x68BF);
    run("BAD", "(A1)XX(A1) X(A1)(A1)(A1)   (X)(A1)(X)X(X)(X)X(A1)", 0x683E);
    run("A=1,B=0,a=C", "AAAAaaaa BBBB01..", 0xFC06);
    run("A=1,B=0,a=4", "AAAAaaaa BBBB01..", 0xF406);
    run("A=0,B=1,a=C", "AAAAaaaa BBBB01..", 0x0CF5);
    run("BAD", "AAAAaaaa BBBB01..", 0xEC06);
    run("BAD", "AAAAaaaa BBBB01..", 0xFC16);
    run("BAD", "AAAAaaaa BBBB01..", 0xFC02);
}

/// `ArmTranslatorEncodeDecodeTest::Run`.
fn enc_dec_run(
    t: ArmAddrType,
    disp_pattern: &str,
    toks: &[&str],
    instrs: &[(String, u32)],
    good: &[ArmDisp],
    bad: &[ArmDisp],
) {
    for (pattern, clean) in instrs {
        let clean_u = *clean;
        assert!(split_bits(pattern, clean_u).is_some());
        for &disp in good {
            let code = encode(t, disp, *clean).unwrap_or_else(|| panic!("encode {disp}"));
            let disp_c = split_bits(disp_pattern, disp as u32).unwrap();
            let code_c = split_bits(pattern, code).unwrap();
            for tok in toks {
                assert_eq!(disp_c[*tok], code_c[*tok], "{tok}");
            }
            let (_, out) = decode(t, code).unwrap();
            assert_eq!(disp, out);
            // Re-encode: no change.
            assert_eq!(Some(code), encode(t, disp, code));
            // Encode 0: clean slate back.
            assert_eq!(Some(*clean), encode(t, 0, code));
        }
        for &disp in bad {
            assert_eq!(None, encode(t, disp, *clean), "{disp}");
        }
    }
}

fn s(x: &str) -> String {
    x.to_string()
}

#[test]
fn aarch32_fetch() {
    let bytes = [0x10u8, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE];
    assert_eq!(Some(0x76543210), fetch_arm_code32(&bytes, 0));
    assert_eq!(Some(0xFEDCBA98), fetch_arm_code32(&bytes, 4));
    assert_eq!(Some(0x3210), fetch_thumb2_code16(&bytes, 0));
    assert_eq!(Some(0xFEDC), fetch_thumb2_code16(&bytes, 6));
    assert_eq!(Some(0x32107654), fetch_thumb2_code32(&bytes, 0));
    assert_eq!(Some(0xBA98FEDC), fetch_thumb2_code32(&bytes, 4));
    // Out of bounds.
    assert_eq!(None, fetch_arm_code32(&bytes, 5));
    assert_eq!(None, fetch_thumb2_code16(&bytes, 7));
    assert_eq!(None, fetch_thumb2_code32(&bytes, 5));
    assert_eq!(None, fetch_arm_code32(&bytes, usize::MAX));
}

#[test]
fn aarch32_store() {
    let expected = [
        0xFFu8, 0xFF, 0xFF, 0xFF, 0x10, 0x32, 0x54, 0x76, 0xFF, 0xFF, 0x42, 0x86, 0xFF, 0xFF,
        0xDC, 0xFE, 0x98, 0xBA, 0xFF, 0xFF, 0xFF, 0xFF,
    ];
    let mut bytes = vec![0xFFu8; 4 * 2 + 2 * 3 + 4 * 2];
    assert_eq!(expected.len(), bytes.len());
    assert!(store_arm_code32(&mut bytes, 4, 0x76543210));
    assert!(store_thumb2_code16(&mut bytes, 10, 0x8642));
    assert!(store_thumb2_code32(&mut bytes, 14, 0xFEDCBA98));
    assert_eq!(&expected[..], &bytes[..]);
    let len = bytes.len();
    assert!(!store_arm_code32(&mut bytes, len - 3, 0));
    assert!(!store_thumb2_code32(&mut bytes, len - 3, 0));
    assert_eq!(&expected[..], &bytes[..]);
}

#[test]
fn aarch32_encode_decode() {
    // A24.
    for cond in 0..=0x0Eu32 {
        let instrs = vec![
            (s("cccc1010 Siiiiiii iiiiiiii iiiiiiii"), CS_B_A1 | (cond << 28)),
            (s("cccc1011 Siiiiiii iiiiiiii iiiiiiii"), CS_BL_A1 | (cond << 28)),
        ];
        enc_dec_run(ArmAddrType::A24, 
            "SSSSSSSi iiiiiiii iiiiiiii iiiiii00",
            &["S", "i"],
            &instrs,
            &[0x01FFFFFC, -0x02000000, 0, 4, -4, 0x40, 0x44],
            &[2, -2, 0x41, 0x42, 0x43, 0x02000000, -0x02000004],
        );
    }
    enc_dec_run(ArmAddrType::A24, 
        "SSSSSSSi iiiiiiii iiiiiiii iiiiiiH0",
        &["S", "i", "H"],
        &[(s("1111101H Siiiiiii iiiiiiii iiiiiiii"), CS_BLX_A2)],
        &[0x01FFFFFC, 0x01FFFFFE, -0x02000000, 0, 2, -2, 4, 0x40, 0x42],
        &[1, -1, 0x41, 0x43, 0x02000000, -0x02000002],
    );

    // T8.
    for cond in 0..=0x0Eu32 {
        enc_dec_run(ArmAddrType::T8, 
            "SSSSSSSS SSSSSSSS SSSSSSSS iiiiiii0",
            &["S", "i"],
            &[(s("1101cccc Siiiiiii"), CS_B_T1 | (cond << 8))],
            &[0x00FE, -0x0100, 0, 2, -2, 4, 0x40, 0x42],
            &[1, -1, 0x41, 0x43, 0x0100, -0x0102],
        );
    }
    enc_dec_run(ArmAddrType::T8, 
        "........ ........ ........ ........",
        &[],
        &[(s("11011111 ........"), CS_B_T1 | (0x0F << 8))],
        &[],
        &[0x00FE, -0x0100, 0, 2, 4, 0x40, 0x41, 0x0100, -0x0102],
    );

    // T11.
    enc_dec_run(ArmAddrType::T11, 
        "SSSSSSSS SSSSSSSS SSSSSiii iiiiiii0",
        &["S", "i"],
        &[(s("11100Sii iiiiiiii"), CS_B_T2)],
        &[0x07FE, -0x0800, 0, 2, -2, 4, 0x40, 0x42],
        &[1, -1, 0x41, 0x43, 0x0800, -0x0802],
    );

    // T20.
    for cond in 0..=0x0Eu32 {
        enc_dec_run(ArmAddrType::T20, 
            "SSSSSSSS SSSS(J2)(J1)ii iiiijjjj jjjjjjj0",
            &["S", "J2", "J1", "i", "j"],
            &[(s("11110Scc cciiiiii 10(J1)0(J2)jjj jjjjjjjj"), CS_B_T3 | (cond << 22))],
            &[0x000FFFFE, -0x00100000, 0, 2, -2, 4, 0x40, 0x42],
            &[1, -1, 0x41, 0x43, 0x00100000, -0x00100002],
        );
    }
    enc_dec_run(ArmAddrType::T20, 
        "........ ........ ........ ........",
        &[],
        &[(s("11110.11 11...... 10.0.... ........"), CS_B_T3 | (0x0F << 22))],
        &[],
        &[0x000FFFFE, -0x00100000, 0, 2, 4, 0x40, 0x42, 1, 0x41, 0x43, 0x00100000, -0x00100002],
    );

    // T24.
    enc_dec_run(ArmAddrType::T24, 
        "SSSSSSSS (I1)(I2)iiiiii iiiijjjj jjjjjjj0",
        &["S", "i", "j"],
        &[
            (s("11110Sii iiiiiiii 10(J1)1(J2)jjj jjjjjjjj"), CS_B_T4),
            (s("11110Sii iiiiiiii 11(J1)1(J2)jjj jjjjjjjj"), CS_BL_T1),
        ],
        &[0x00FFFFFE, -0x01000000, 0, 2, -2, 4, -4, 0x40, 0x42],
        &[1, -1, 0x41, 0x43, 0x01000000, -0x01000002],
    );
    enc_dec_run(ArmAddrType::T24, 
        "SSSSSSSS (I1)(I2)iiiiii iiiijjjj jjjjjj00",
        &["S", "i", "j"],
        &[(s("11110Sii iiiiiiii 11(J1)0(J2)jjj jjjjjjj0"), CS_BLX_T2)],
        &[0x00FFFFFC, -0x01000000, 0, 4, -4, 0x40],
        &[1, -1, 2, -2, 0x41, 0x42, 0x43, 0x00FFFFFE, 0x01000000, -0x01000002],
    );
}

fn wr_accept(t: ArmAddrType, clean: u32, instr_rvas: &[Rva], target_rvas: &[Rva]) {
    for &instr_rva in instr_rvas {
        for &target_rva in target_rvas {
            let code = write(t, instr_rva, target_rva, clean)
                .unwrap_or_else(|| panic!("write {instr_rva:#x} -> {target_rva:#x}"));
            assert_eq!(Some(target_rva), read(t, instr_rva, code));
            assert_eq!(Some(code), write(t, instr_rva, target_rva, code));
        }
    }
}

fn wr_reject(t: ArmAddrType, clean: u32, instr_rvas: &[Rva], target_rvas: &[Rva]) {
    for &instr_rva in instr_rvas {
        for &target_rva in target_rvas {
            assert_eq!(None, write(t, instr_rva, target_rva, clean), "{target_rva:#x}");
        }
    }
}

struct Rvas {
    aligned4: Vec<Rva>,
    misaligned4: Vec<Rva>,
    aligned2: Vec<Rva>,
    misaligned2: Vec<Rva>,
}

fn make_rvas() -> Rvas {
    let mut r = Rvas {
        aligned4: vec![],
        misaligned4: vec![],
        aligned2: vec![],
        misaligned2: vec![],
    };
    for rva in 0x1FFC..=0x2010u32 {
        if rva % 4 == 0 { &mut r.aligned4 } else { &mut r.misaligned4 }.push(rva);
        if rva % 2 == 0 { &mut r.aligned2 } else { &mut r.misaligned2 }.push(rva);
    }
    assert_eq!(6, r.aligned4.len());
    assert_eq!(15, r.misaligned4.len());
    assert_eq!(11, r.aligned2.len());
    assert_eq!(10, r.misaligned2.len());
    r
}

#[test]
fn aarch32_write_read() {
    let r = make_rvas();
    let pc_arm = |x: Rva| x + 8;
    let pc_t2 = |x: Rva| x + 4;

    // A24.
    for clean in [CS_B_A1, CS_BL_A1] {
        wr_accept(ArmAddrType::A24, clean, &r.aligned4, &r.aligned4);
        wr_reject(ArmAddrType::A24, clean, &r.aligned4, &r.misaligned4);
        wr_reject(ArmAddrType::A24, clean, &r.misaligned4, &r.aligned4);
        wr_reject(ArmAddrType::A24, clean, &r.misaligned4, &r.misaligned4);
        wr_accept(ArmAddrType::A24, clean, &[0x15000000], &[pc_arm(0x13000000), pc_arm(0x16FFFFFC)]);
        wr_reject(ArmAddrType::A24, 
            clean,
            &[0x15000000],
            &[pc_arm(0x13000000 - 4), pc_arm(0x16FFFFFC + 4)],
        );
    }
    // BLX complication: ARM -> THUMB2.
    wr_accept(ArmAddrType::A24, CS_BLX_A2, &r.aligned4, &r.aligned2);
    wr_reject(ArmAddrType::A24, CS_BLX_A2, &r.aligned4, &r.misaligned2);
    wr_reject(ArmAddrType::A24, CS_BLX_A2, &r.misaligned4, &r.aligned2);
    wr_reject(ArmAddrType::A24, CS_BLX_A2, &r.misaligned4, &r.misaligned2);
    wr_accept(ArmAddrType::A24, CS_BLX_A2, &[0x15000000], &[pc_arm(0x13000000), pc_arm(0x16FFFFFE)]);
    wr_reject(ArmAddrType::A24, 
        CS_BLX_A2,
        &[0x15000000],
        &[
            pc_arm(0x13000000 - 4),
            pc_arm(0x13000000 - 2),
            pc_arm(0x16FFFFFE + 2),
            pc_arm(0x16FFFFFE + 4),
        ],
    );

    // T8.
    wr_accept(ArmAddrType::T8, CS_B_T1, &r.aligned2, &r.aligned2);
    wr_reject(ArmAddrType::T8, CS_B_T1, &r.aligned2, &r.misaligned2);
    wr_reject(ArmAddrType::T8, CS_B_T1, &r.misaligned2, &r.aligned2);
    wr_reject(ArmAddrType::T8, CS_B_T1, &r.misaligned2, &r.misaligned2);
    wr_accept(ArmAddrType::T8, CS_B_T1, &[0x10000500], &[pc_t2(0x10000400), pc_t2(0x100005FE)]);
    wr_reject(ArmAddrType::T8, 
        CS_B_T1,
        &[0x10000500],
        &[pc_t2(0x10000400 - 2), pc_t2(0x100005FE + 2)],
    );

    // T11.
    wr_accept(ArmAddrType::T11, CS_B_T2, &r.aligned2, &r.aligned2);
    wr_reject(ArmAddrType::T11, CS_B_T2, &r.aligned2, &r.misaligned2);
    wr_reject(ArmAddrType::T11, CS_B_T2, &r.misaligned2, &r.aligned2);
    wr_reject(ArmAddrType::T11, CS_B_T2, &r.misaligned2, &r.misaligned2);
    wr_accept(ArmAddrType::T11, CS_B_T2, &[0x10003000], &[pc_t2(0x10002800), pc_t2(0x100037FE)]);
    wr_reject(ArmAddrType::T11, 
        CS_B_T2,
        &[0x10003000],
        &[pc_t2(0x10002800 - 2), pc_t2(0x100037FE + 2)],
    );

    // T20.
    wr_accept(ArmAddrType::T20, CS_B_T3, &r.aligned2, &r.aligned2);
    wr_reject(ArmAddrType::T20, CS_B_T3, &r.aligned2, &r.misaligned2);
    wr_reject(ArmAddrType::T20, CS_B_T3, &r.misaligned2, &r.aligned2);
    wr_reject(ArmAddrType::T20, CS_B_T3, &r.misaligned2, &r.misaligned2);
    wr_accept(ArmAddrType::T20, CS_B_T3, &[0x10300000], &[pc_t2(0x10200000), pc_t2(0x103FFFFE)]);
    wr_reject(ArmAddrType::T20, 
        CS_B_T3,
        &[0x10300000],
        &[pc_t2(0x10200000 - 2), pc_t2(0x103FFFFE + 2)],
    );

    // T24.
    for clean in [CS_B_T4, CS_BL_T1] {
        wr_accept(ArmAddrType::T24, clean, &r.aligned2, &r.aligned2);
        wr_reject(ArmAddrType::T24, clean, &r.aligned2, &r.misaligned2);
        wr_reject(ArmAddrType::T24, clean, &r.misaligned2, &r.aligned2);
        wr_reject(ArmAddrType::T24, clean, &r.misaligned2, &r.misaligned2);
        wr_accept(ArmAddrType::T24, clean, &[0x16000000], &[pc_t2(0x15000000), pc_t2(0x16FFFFFE)]);
        wr_reject(ArmAddrType::T24, 
            clean,
            &[0x16000000],
            &[pc_t2(0x15000000 - 2), pc_t2(0x16FFFFFE + 2)],
        );
    }
    // BLX complication: THUMB2 -> ARM.
    wr_accept(ArmAddrType::T24, CS_BLX_T2, &r.aligned2, &r.aligned4);
    wr_reject(ArmAddrType::T24, CS_BLX_T2, &r.aligned2, &r.misaligned4);
    wr_reject(ArmAddrType::T24, CS_BLX_T2, &r.misaligned2, &r.aligned4);
    wr_reject(ArmAddrType::T24, CS_BLX_T2, &r.misaligned2, &r.misaligned4);
    wr_accept(ArmAddrType::T24, CS_BLX_T2, &[0x16000000], &[pc_t2(0x15000000), pc_t2(0x16FFFFFC)]);
    wr_reject(ArmAddrType::T24, 
        CS_BLX_T2,
        &[0x16000000],
        &[
            pc_t2(0x15000000 - 4),
            pc_t2(0x15000000 - 2),
            pc_t2(0x16FFFFFC + 2),
            pc_t2(0x16FFFFFC + 4),
        ],
    );
}

#[test]
fn aarch32_main() {
    // ARM mode: 00103050: 00 01 02 EA  B 00183458 (B encoding A1, cond = AL).
    {
        let instr_rva = 0x00103050;
        let code = fetch_arm_code32(&[0x00, 0x01, 0x02, 0xEA], 0).unwrap();
        assert_eq!(0xEA020100, code);
        assert_eq!(Some((ArmAlign::Align4, 0x00080400)), decode_a24(code));
        assert_eq!(Some(code), encode_a24(0x00080400, CS_BAL_A1));
        let target = read_a24(instr_rva, code).unwrap();
        assert_eq!(0x00183458, target);
        assert_eq!(Some(code), write_a24(instr_rva, target, CS_BAL_A1));
    }
    // THUMB2 16-bit: 001030A2: F3 E7  B 0010308C (B encoding T2).
    {
        let instr_rva = 0x001030A2;
        let code = fetch_thumb2_code16(&[0xF3, 0xE7], 0).unwrap();
        assert_eq!(0xE7F3, code);
        assert_eq!(Some((ArmAlign::Align2, -0x1A)), decode_t11(code));
        assert_eq!(Some(code), encode_t11(-0x1A, CS_B_T2 as u16));
        let target = read_t11(instr_rva, code).unwrap();
        assert_eq!(0x0010308C, target);
        assert_eq!(Some(code), write_t11(instr_rva, target, CS_B_T2 as u16));
    }
    // THUMB2 32-bit: 001030A2: 00 F0 01 FA  BL 001034A8 (BL encoding T1).
    {
        let instr_rva = 0x001030A2;
        let code = fetch_thumb2_code32(&[0x00, 0xF0, 0x01, 0xFA], 0).unwrap();
        assert_eq!(0xF000FA01, code);
        assert_eq!(Some((ArmAlign::Align2, 0x402)), decode_t24(code));
        assert_eq!(Some(code), encode_t24(0x402, CS_BL_T1));
        let target = read_t24(instr_rva, code).unwrap();
        assert_eq!(0x001034A8, target);
        assert_eq!(Some(code), write_t24(instr_rva, target, CS_BL_T1));
    }
}

#[test]
fn aarch32_blx_complication() {
    let run = |instr_rva: Rva, bytes: [u8; 4], exp_code: u32, exp_disp: i32, clean: u32, exp_target: Rva| {
        let code = fetch_thumb2_code32(&bytes, 0).unwrap();
        assert_eq!(exp_code, code);
        let (_, disp) = decode_t24(code).unwrap();
        assert_eq!(exp_disp, disp);
        assert_eq!(Some(code), encode_t24(disp, clean));
        let target = read_t24(instr_rva, code).unwrap();
        assert_eq!(exp_target, target);
        assert_eq!(Some(code), write_t24(instr_rva, target, clean));
    };
    run(0x001030A0, [0x01, 0xF0, 0x06, 0xB0], 0xF001B006, 0x0040100C, CS_B_T4, 0x005040B0);
    run(0x001030A2, [0x01, 0xF0, 0x06, 0xB0], 0xF001B006, 0x0040100C, CS_B_T4, 0x005040B2);
    run(0x001030A0, [0x01, 0xF0, 0x06, 0xE0], 0xF001E006, 0x0040100C, CS_BLX_T2, 0x005040B0);
    run(0x001030A2, [0x01, 0xF0, 0x06, 0xE0], 0xF001E006, 0x0040100C, CS_BLX_T2, 0x005040B0);
}

#[test]
fn aarch64_fetch_store() {
    let mut bytes = [0x10u8, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE];
    assert_eq!(Some(0x76543210), fetch_arm_code32(&bytes, 0));
    assert_eq!(Some(0xFEDCBA98), fetch_arm_code32(&bytes, 4));
    assert!(store_arm_code32(&mut bytes, 0, 0x112233AB));
    assert!(store_arm_code32(&mut bytes, 4, 0x00FF5A69));
    assert_eq!([0xAB, 0x33, 0x22, 0x11, 0x69, 0x5A, 0xFF, 0x00], bytes);
}

#[test]
fn aarch64_encode_decode() {
    // Immd14.
    for b40 in [0u32, 1, 7, 31] {
        let b40_mask = b40 << 19;
        for rt in [0u32, 1, 15, 30] {
            let mask = b40_mask | rt;
            enc_dec_run(ArmAddrType::Immd14, 
                "SSSSSSSS SSSSSSSS Siiiiiii iiiiii00",
                &["S", "i"],
                &[
                    (s("00110110 bbbbbSii iiiiiiii iiittttt"), CS64_TBZW | mask),
                    (s("10110110 bbbbbSii iiiiiiii iiittttt"), CS64_TBZZ | mask),
                    (s("00110111 bbbbbSii iiiiiiii iiittttt"), CS64_TBNZW | mask),
                    (s("10110111 bbbbbSii iiiiiiii iiittttt"), CS64_TBNZZ | mask),
                ],
                &[0x00007FFC, -0x00008000, 0, 4, -4, 0x40, 0x44],
                &[2, -2, 0x41, 0x42, 0x43, 0x00008000, -0x00008004],
            );
        }
    }
    // Immd19.
    for cond in 0..=0x0Eu32 {
        enc_dec_run(ArmAddrType::Immd19, 
            "SSSSSSSS SSSSiiii iiiiiiii iiiiii00",
            &["S", "i"],
            &[(s("01010100 Siiiiiii iiiiiiii iii0cccc"), CS64_BCOND | cond)],
            &[0x000FFFFC, -0x00100000, 0, 4, -4, 0x40, 0x44],
            &[2, -2, 0x41, 0x42, 0x43, 0x00100000, -0x00100004],
        );
    }
    for rt in [0u32, 1, 15, 30] {
        enc_dec_run(ArmAddrType::Immd19, 
            "SSSSSSSS SSSSiiii iiiiiiii iiiiii00",
            &["S", "i"],
            &[
                (s("00110100 Siiiiiii iiiiiiii iiittttt"), CS64_CBZW | rt),
                (s("10110100 Siiiiiii iiiiiiii iiittttt"), CS64_CBZZ | rt),
                (s("00110101 Siiiiiii iiiiiiii iiittttt"), CS64_CBNZW | rt),
                (s("10110101 Siiiiiii iiiiiiii iiittttt"), CS64_CBNZZ | rt),
            ],
            &[0x000FFFFC, -0x00100000, 0, 4, -4, 0x40, 0x44],
            &[2, -2, 0x41, 0x42, 0x43, 0x00100000, -0x00100004],
        );
    }
    // Immd26.
    enc_dec_run(ArmAddrType::Immd26, 
        "SSSSSiii iiiiiiii iiiiiiii iiiiii00",
        &["S", "i"],
        &[
            (s("000101Si iiiiiiii iiiiiiii iiiiiiii"), CS64_B),
            (s("100101Si iiiiiiii iiiiiiii iiiiiiii"), CS64_BL),
        ],
        &[0x07FFFFFC, -0x08000000, 0, 4, -4, 0x40, 0x44],
        &[2, -2, 0x41, 0x42, 0x43, 0x08000000, -0x08000004],
    );
}

#[test]
fn aarch64_write_read() {
    let r = make_rvas();
    for clean in [CS64_TBZW, CS64_TBZZ, CS64_TBNZW, CS64_TBNZZ] {
        wr_accept(ArmAddrType::Immd14, clean, &r.aligned4, &r.aligned4);
        wr_reject(ArmAddrType::Immd14, clean, &r.aligned4, &r.misaligned4);
        wr_reject(ArmAddrType::Immd14, clean, &r.misaligned4, &r.aligned4);
        wr_reject(ArmAddrType::Immd14, clean, &r.misaligned4, &r.misaligned4);
        wr_accept(ArmAddrType::Immd14, clean, &[0x10040000], &[0x10038000, 0x10047FFC]);
        wr_reject(ArmAddrType::Immd14, clean, &[0x15000000], &[0x10038000 - 4, 0x10047FFC + 4]);
    }
    for clean in [CS64_BCOND, CS64_CBZW, CS64_CBZZ, CS64_CBNZW, CS64_CBNZZ] {
        wr_accept(ArmAddrType::Immd19, clean, &r.aligned4, &r.aligned4);
        wr_reject(ArmAddrType::Immd19, clean, &r.aligned4, &r.misaligned4);
        wr_reject(ArmAddrType::Immd19, clean, &r.misaligned4, &r.aligned4);
        wr_reject(ArmAddrType::Immd19, clean, &r.misaligned4, &r.misaligned4);
        wr_accept(ArmAddrType::Immd19, clean, &[0x10300000], &[0x10200000, 0x103FFFFC]);
        wr_reject(ArmAddrType::Immd19, clean, &[0x10300000], &[0x10200000 - 4, 0x103FFFFC + 4]);
    }
    for clean in [CS64_B, CS64_BL] {
        wr_accept(ArmAddrType::Immd26, clean, &r.aligned4, &r.aligned4);
        wr_reject(ArmAddrType::Immd26, clean, &r.aligned4, &r.misaligned4);
        wr_reject(ArmAddrType::Immd26, clean, &r.misaligned4, &r.aligned4);
        wr_reject(ArmAddrType::Immd26, clean, &r.misaligned4, &r.misaligned4);
        wr_accept(ArmAddrType::Immd26, clean, &[0x30000000], &[0x28000000, 0x37FFFFFC]);
        wr_reject(ArmAddrType::Immd26, clean, &[0x30000000], &[0x28000000 - 4, 0x37FFFFFC + 4]);
    }
}

#[test]
fn aarch64_main() {
    // 00103050: 02 01 02 14  B 00183458
    let instr_rva = 0x00103050;
    let code = fetch_arm_code32(&[0x02, 0x01, 0x02, 0x14], 0).unwrap();
    assert_eq!(0x14020102, code);
    assert_eq!(Some((ArmAlign::Align4, 0x00080408)), decode_immd26(code));
    assert_eq!(Some(code), encode_immd26(0x00080408, CS64_B));
    let target = read_immd26(instr_rva, code).unwrap();
    assert_eq!(0x00183458, target);
    assert_eq!(Some(code), write_immd26(instr_rva, target, CS64_B));
    let _ = INVALID_RVA;
}

#[test]
fn thumb2_instruction_size() {
    assert_eq!(2, get_thumb2_instruction_size(0xDE00));
    assert_eq!(2, get_thumb2_instruction_size(0xE000));
    assert_eq!(4, get_thumb2_instruction_size(0xE800));
    assert_eq!(4, get_thumb2_instruction_size(0xF000));
    assert_eq!(4, get_thumb2_instruction_size(0xFFFF));
    assert_eq!(2, get_thumb2_instruction_size(0x0B00));
}

// ---- Property tests with a tiny PRNG ----

/// xorshift64*.
pub(crate) struct Prng(u64);

impl Prng {
    pub(crate) fn new(seed: u64) -> Self {
        Prng(seed | 1)
    }
    pub(crate) fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub(crate) fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }
}

const ITERS: usize = 200_000;

/// For random codes accepted by decode, encode(decode(x)) restores x.
fn prop_roundtrip(t: ArmAddrType, mut make: impl FnMut(&mut Prng) -> u32, seed: u64)
where
{
    let mut rng = Prng::new(seed);
    let mut valid = 0;
    for _ in 0..ITERS {
        let code = make(&mut rng);
        if let Some((_, disp)) = decode(t, code) {
            valid += 1;
            assert_eq!(Some(code), encode(t, disp, code), "code {:#x}", code);
        }
    }
    assert!(valid > 100, "too few valid samples: {valid}");
}

#[test]
fn prop_encode_decode_roundtrip() {
    prop_roundtrip(ArmAddrType::A24, |r| r.next_u32(), 1);
    prop_roundtrip(ArmAddrType::T8, |r| r.next_u32() & 0xFFFF, 2);
    prop_roundtrip(ArmAddrType::T11, |r| r.next_u32() & 0xFFFF, 3);
    prop_roundtrip(ArmAddrType::T20, |r| r.next_u32(), 4);
    // Bias toward the 11110xxx 1xxxxxxx opcode space so T20/T24 hit often.
    prop_roundtrip(ArmAddrType::T20, |r| (r.next_u32() & 0x07FF_2FFF) | 0xF000_8000, 5);
    prop_roundtrip(ArmAddrType::T24, |r| (r.next_u32() & 0x07FF_2FFF) | 0xF000_9000, 6);
    prop_roundtrip(ArmAddrType::T24, |r| (r.next_u32() & 0x07FF_2FFF) | 0xF000_C000, 7);
    prop_roundtrip(ArmAddrType::T24, |r| (r.next_u32() & 0x07FF_2FFF) | 0xF000_D000, 8);
    prop_roundtrip(ArmAddrType::Immd14, |r| (r.next_u32() & 0x80FF_FFFF) | 0x3700_0000, 9);
    prop_roundtrip(ArmAddrType::Immd14, |r| (r.next_u32() & 0x80FF_FFFF) | 0x3600_0000, 10);
    prop_roundtrip(ArmAddrType::Immd19, |r| r.next_u32(), 11);
    prop_roundtrip(ArmAddrType::Immd19, |r| (r.next_u32() & 0x80FF_FFFF) | 0x3400_0000, 12);
    prop_roundtrip(ArmAddrType::Immd19, |r| (r.next_u32() & 0x00FF_FFEF) | 0x5400_0000, 13);
    prop_roundtrip(ArmAddrType::Immd26, |r| (r.next_u32() & 0x83FF_FFFF) | 0x1400_0000, 14);
}

/// Write then Read of a displacement round-trips whenever Write succeeds, and
/// Write succeeds for aligned in-range targets (`must_succeed`).
#[allow(clippy::too_many_arguments)]
fn prop_write_read(
    t: ArmAddrType,
    mut make: impl FnMut(&mut Prng) -> u32,
    pc_off: u32,
    range_bits: u32,
    instr_align: u32,
    target_align: u32,
    check_must_succeed: bool,
    seed: u64,
) {
    let mut rng = Prng::new(seed);
    let mut ok = 0;
    for _ in 0..ITERS {
        let code = make(&mut rng);
        if decode(t, code).is_none() {
            continue;
        }
        let instr_rva = (rng.next_u32() & 0x7FFF_FFFF) & !(instr_align - 1);
        // Target within a window slightly larger than the encodable range.
        let span = 1i64 << (range_bits + 1);
        let delta = (rng.next_u64() % (2 * span as u64)) as i64 - span;
        let target = (instr_rva as i64 + pc_off as i64 + delta).clamp(0, 0x7FFF_FFFF) as u32;
        let target = target & !(target_align - 1);
        match write(t, instr_rva, target, code) {
            Some(new_code) => {
                ok += 1;
                assert_eq!(Some(target), read(t, instr_rva, new_code));
            }
            None => {
                if check_must_succeed {
                    let d = target as i64 - (instr_rva as i64 + pc_off as i64);
                    let lim = 1i64 << (range_bits - 1);
                    assert!(
                        !(-lim..lim).contains(&d),
                        "in-range write failed: instr {instr_rva:#x} target {target:#x}"
                    );
                }
            }
        }
    }
    assert!(ok > 100, "too few successful writes: {ok}");
}

#[test]
fn prop_write_read_roundtrip() {
    // Non-BLX types: must succeed for aligned in-range targets.
    prop_write_read(ArmAddrType::A24, |r| (r.next_u32() & 0x0FFF_FFFF) | 0xEA00_0000, 8, 26, 4, 4, true, 21);
    // A24 BLX (target 2-aligned).
    prop_write_read(ArmAddrType::A24, |r| (r.next_u32() & 0x01FF_FFFF) | 0xFA00_0000, 8, 26, 4, 2, false, 22);
    prop_write_read(ArmAddrType::T8, |r| (r.next_u32() & 0x07FF) | 0xD000, 4, 9, 2, 2, true, 23);
    prop_write_read(ArmAddrType::T11, |r| (r.next_u32() & 0x07FF) | 0xE000, 4, 12, 2, 2, true, 24);
    prop_write_read(ArmAddrType::T20, |r| (r.next_u32() & 0x07FF_2FFF) | 0xF000_8000, 4, 21, 2, 2, false, 25);
    prop_write_read(ArmAddrType::T24, |r| (r.next_u32() & 0x07FF_2FFF) | 0xF000_9000, 4, 25, 2, 2, true, 26);
    prop_write_read(ArmAddrType::T24, |r| (r.next_u32() & 0x07FF_2FFE) | 0xF000_D000, 4, 25, 2, 2, true, 27);
    // T24 BLX (target 4-aligned).
    prop_write_read(ArmAddrType::T24, |r| (r.next_u32() & 0x07FF_2FFE) | 0xF000_C000, 4, 25, 2, 4, false, 28);
    prop_write_read(ArmAddrType::Immd14, |r| (r.next_u32() & 0x80FF_FFFF) | 0x3600_0000, 0, 16, 4, 4, true, 29);
    prop_write_read(ArmAddrType::Immd19, |r| (r.next_u32() & 0x80FF_FFFF) | 0x3400_0000, 0, 21, 4, 4, true, 30);
    prop_write_read(ArmAddrType::Immd26, |r| (r.next_u32() & 0x83FF_FFFF) | 0x1400_0000, 0, 28, 4, 4, true, 31);
}
