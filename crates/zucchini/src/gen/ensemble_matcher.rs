//! Port of `ensemble_matcher.{h,cc}`: interface of ensemble matchers, which
//! pair up elements of the old and new images.

use crate::types::{ElementMatch, ExecutableType};

/// Computes `ElementMatch`es between an old and a new image.
pub trait EnsembleMatcher {
    /// Runs matching; returns false on failure.
    fn run_match(&mut self, old_image: &[u8], new_image: &[u8]) -> bool;

    /// Matches found by `run_match`.
    fn matches(&self) -> &[ElementMatch];

    /// Number of new elements skipped because an identical old one exists.
    fn num_identical(&self) -> usize;
}

/// Post-processing of `matches`: if more than one DEX match exists, all DEX
/// matches are dropped (`EnsembleMatcher::Trim`).
pub fn trim(matches: &mut Vec<ElementMatch>) {
    let is_dex = |m: &ElementMatch| m.exe_type() == ExecutableType::Dex;
    let num_dex = matches.iter().filter(|m| is_dex(m)).count();
    if num_dex > 1 {
        matches.retain(|m| !is_dex(m));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Element;

    fn m(t: ExecutableType, off: usize) -> ElementMatch {
        ElementMatch {
            old_element: Element::new(off, 4, t),
            new_element: Element::new(off, 4, t),
        }
    }

    #[test]
    fn trim_drops_multiple_dex() {
        let mut v = vec![m(ExecutableType::Dex, 0), m(ExecutableType::Win32X86, 4), m(ExecutableType::Dex, 8)];
        trim(&mut v);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].exe_type(), ExecutableType::Win32X86);
    }

    #[test]
    fn trim_keeps_single_dex() {
        let mut v = vec![m(ExecutableType::Dex, 0), m(ExecutableType::Win32X86, 4)];
        trim(&mut v);
        assert_eq!(v.len(), 2);
    }
}
