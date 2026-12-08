//! `-impose` of a PE + padding + PE composite as a single element: the detector parses only the
//! first PE, so the disassembler size differs from the imposed element size. C++ emits a patch its
//! own apply rejects; we fail the element (raw gap) instead. See docs/PORTING.md.

use zucchini::{Error, GenerateOptions, Status, generate_patch_with, generate_patch_with_uncertified};

fn testdata(name: &str) -> Vec<u8> {
    let dir = std::env::var("ZUCCHINI_REFERENCE_DIR").expect("run through `nix develop`");
    std::fs::read(format!("{dir}/testdata/{name}")).unwrap()
}

#[test]
fn imposed_pe_pad_pe_composite_is_not_literal() {
    let (s1, s2) = (testdata("setup1.exe"), testdata("setup2.exe"));
    let (c1, c2) = (testdata("chrome64_1.exe"), testdata("chrome64_2.exe"));
    let pad: Vec<u8> = (0..5000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
    let old = [s1.as_slice(), &pad, &c1].concat();
    let new = [s2.as_slice(), &pad, &c2].concat();
    let opts = GenerateOptions {
        imposed_matches: Some(format!("0+{}=0+{}", old.len(), new.len())),
        ..Default::default()
    };

    let ours = generate_patch_with_uncertified(&old, &new, &opts).unwrap();
    assert_eq!(zucchini::apply(&old, &ours).unwrap(), new);
    let certified = generate_patch_with(&old, &new, &opts).unwrap();
    assert!(certified == ours, "certified generation fell back");

    let literal = zucchini::generate_total(
        &old,
        &new,
        || Err(Error::new(Status::Fatal, "forced")),
        None::<fn() -> Result<Vec<u8>, Error>>,
    )
    .unwrap();
    eprintln!("new {} bytes, ours {}, literal {}", new.len(), ours.len(), literal.len());
    assert!(ours.len() * 2 < new.len(), "patch not much smaller than new");
    assert!(ours.len() < literal.len());
}
