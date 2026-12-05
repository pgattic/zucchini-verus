//! Phase 11: generation is total for non-empty inputs of at most 4 GiB.

use zucchini::{apply, generate_total, Error, Status};

type Gen = fn() -> Result<Vec<u8>, Error>;

const OLD: &[u8] = b"hello old world, some bytes to patch";
const NEW: &[u8] = b"hello new world, some other bytes to patch!";

fn err() -> Result<Vec<u8>, Error> {
    Err(Error::new(Status::Fatal, "boom"))
}

fn boom() -> Result<Vec<u8>, Error> {
    panic!("generator panic")
}

fn silent<T>(f: impl FnOnce() -> T) -> T {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let r = f();
    std::panic::set_hook(prev);
    r
}

#[test]
fn generator_error_still_yields_proven_patch() {
    let p = generate_total(OLD, NEW, err, None::<Gen>).unwrap();
    assert_eq!(apply(OLD, &p).unwrap(), NEW);
}

#[test]
fn generator_panic_still_yields_proven_patch() {
    let p = silent(|| generate_total(OLD, NEW, boom, None::<Gen>)).unwrap();
    assert_eq!(apply(OLD, &p).unwrap(), NEW);
}

#[test]
fn panic_then_fallback_panic_or_err() {
    let p = silent(|| generate_total(OLD, NEW, boom, Some(boom as Gen))).unwrap();
    assert_eq!(apply(OLD, &p).unwrap(), NEW);
    let p = silent(|| generate_total(OLD, NEW, err, Some(boom as Gen))).unwrap();
    assert_eq!(apply(OLD, &p).unwrap(), NEW);
}

#[test]
fn fallback_candidate_is_used() {
    let raw = zucchini::generate_raw_patch_uncertified(OLD, NEW).unwrap();
    let p = generate_total(OLD, NEW, err, Some(|| Ok(raw.clone()))).unwrap();
    assert_eq!(p, zucchini::generate_raw_patch(OLD, NEW).unwrap());
    assert_eq!(apply(OLD, &p).unwrap(), NEW);
}

#[test]
fn garbage_candidate_is_replaced() {
    let p = generate_total(OLD, NEW, || Ok(vec![1, 2, 3]), None::<Gen>).unwrap();
    assert_eq!(apply(OLD, &p).unwrap(), NEW);
}

#[test]
fn uncertifiable_inputs_keep_uncertified_behaviour() {
    assert_eq!(generate_total(b"", NEW, || Ok(vec![7]), None::<Gen>).unwrap(), vec![7]);
    assert!(generate_total(b"", NEW, err, None::<Gen>).is_err());
    assert!(silent(|| generate_total(OLD, b"", boom, None::<Gen>)).is_err());
}

#[test]
fn verified_roundtrip() {
    for cand in [None, Some(vec![]), Some(vec![9; 40]), zucchini::generate_raw_patch_uncertified(OLD, NEW).ok()] {
        let r = zucchini_verified::certify::roundtrip(OLD, NEW, cand).unwrap();
        assert_eq!(r, NEW);
    }
    assert!(zucchini_verified::certify::certified_patch(b"", NEW, None).is_none());
}
