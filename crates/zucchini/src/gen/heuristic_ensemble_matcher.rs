//! Port of `heuristic_ensemble_matcher.{h,cc}` (`ElementFinder` lives in
//! `crate::element_detection`).
//!
//! Deviations from C++:
//! - The element detector is a type parameter instead of being hard-wired to
//!   `DetectElementFromDisassembler`, so this module has no disassembler
//!   dependency.
//! - The optional verbose `std::ostream* out` (text grid / compare logging) is
//!   dropped; it never affects the produced matches.
//! - Where C++ `CHECK`s (an embedded element too small for a histogram or not
//!   inside the image), `run_match` returns `false` instead of aborting.
//! - `ElementFinder` skips detector results that are empty or do not fit in
//!   the image (C++ would loop forever / read out of bounds).

use super::binary_data_histogram::{BinaryDataHistogram, OutlierDetector};
use super::ensemble_matcher::{EnsembleMatcher, trim};
use crate::element_detection::ElementFinder;
use crate::types::{Element, ElementMatch, Offset};

fn find_embedded_elements<F: Fn(&[u8]) -> Option<Element>>(
    image: &[u8],
    start_scan_at: Offset,
    detector: F,
) -> Option<Vec<Element>> {
    const ELEMENT_LIMIT: usize = 256;
    let mut elements = Vec::new();
    let mut finder = ElementFinder::new(image, detector, start_scan_at);
    while elements.len() <= ELEMENT_LIMIT {
        match finder.get_next() {
            Some(e) => elements.push(e),
            None => break,
        }
    }
    if elements.len() >= ELEMENT_LIMIT {
        return None; // Too many elements.
    }
    Some(elements)
}

fn unsafe_difference(old_element: &Element, new_element: &Element) -> bool {
    const MAX_BLOAT: f64 = 2.0;
    const MIN_WORRYSOME_DIFFERENCE: usize = 2 << 20; // 2MB
    let lo_size = core::cmp::min(old_element.size, new_element.size);
    let hi_size = core::cmp::max(old_element.size, new_element.size);
    if hi_size - lo_size < MIN_WORRYSOME_DIFFERENCE {
        return false;
    }
    if (hi_size as f64) < (lo_size as f64) * MAX_BLOAT {
        return false;
    }
    true
}

/// Matches elements of the old and new images by histogram distance.
pub struct HeuristicEnsembleMatcher<F: Fn(&[u8]) -> Option<Element>> {
    start_scan_at: Offset,
    detector: F,
    matches: Vec<ElementMatch>,
    num_identical: usize,
}

impl<F: Fn(&[u8]) -> Option<Element>> HeuristicEnsembleMatcher<F> {
    /// `detector` finds an element at the start of a buffer (C++
    /// `DetectElementFromDisassembler` in production).
    pub fn new(start_scan_at: Offset, detector: F) -> Self {
        HeuristicEnsembleMatcher { start_scan_at, detector, matches: Vec::new(), num_identical: 0 }
    }
}

impl<F: Fn(&[u8]) -> Option<Element>> EnsembleMatcher for HeuristicEnsembleMatcher<F> {
    fn matches(&self) -> &[ElementMatch] {
        &self.matches
    }

    fn num_identical(&self) -> usize {
        self.num_identical
    }

    fn run_match(&mut self, old_image: &[u8], new_image: &[u8]) -> bool {
        debug_assert!(self.matches.is_empty());
        let Some(old_elements) = find_embedded_elements(old_image, self.start_scan_at, &self.detector)
        else {
            return false;
        };
        let Some(new_elements) = find_embedded_elements(new_image, self.start_scan_at, &self.detector)
        else {
            return false;
        };

        struct Results {
            iold: usize,
            inew: usize,
            dist: f64,
        }
        let mut results: Vec<Results> = Vec::new();

        let mut old_his: Vec<BinaryDataHistogram> = Vec::new();
        for e in &old_elements {
            let Some(sub) = old_image.get(e.lo()..e.hi()) else { return false };
            let mut h = BinaryDataHistogram::new();
            h.compute(sub);
            if !h.is_valid() {
                return false; // C++ CHECK.
            }
            old_his.push(h);
        }

        let num_old = old_elements.len();
        for (inew, cur_new) in new_elements.iter().enumerate() {
            let Some(cur_new_sub) = new_image.get(cur_new.lo()..cur_new.hi()) else {
                return false;
            };
            let mut new_his = BinaryDataHistogram::new();
            new_his.compute(cur_new_sub);
            if !new_his.is_valid() {
                return false; // C++ CHECK.
            }

            let mut best_dist = f64::INFINITY;
            let mut best_iold = num_old; // "uninitialized"
            let mut is_identical = false;

            for (iold, cur_old) in old_elements.iter().enumerate() {
                if cur_old.exe_type != cur_new.exe_type {
                    continue;
                }
                if unsafe_difference(cur_old, cur_new) {
                    continue;
                }
                let dist = old_his[iold].distance(&new_his);
                if best_dist > dist {
                    // Tie resolution: first-one, first-serve.
                    best_iold = iold;
                    best_dist = dist;
                    if best_dist == 0.0 {
                        let Some(sub) = old_image.get(cur_old.lo()..cur_old.hi()) else {
                            return false;
                        };
                        if sub == cur_new_sub {
                            is_identical = true;
                            break;
                        }
                    }
                }
            }

            if best_iold != num_old {
                if is_identical {
                    // Skip "new" if an identical match is found.
                    self.num_identical += 1;
                } else {
                    results.push(Results { iold: best_iold, inew, dist: best_dist });
                }
            }
        }

        if !results.is_empty() {
            let mut detector = OutlierDetector::new();
            for r in &results {
                if r.dist > 0.0 {
                    detector.add(r.dist);
                }
            }
            detector.prepare();
            for r in &results {
                if detector.decide_outlier(r.dist) > 0 {
                    continue; // Outlier: dropped.
                }
                self.matches.push(ElementMatch {
                    old_element: old_elements[r.iold],
                    new_element: new_elements[r.inew],
                });
            }
        }

        trim(&mut self.matches);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ExecutableType;

    /// Fake detector: an element starts with 0xEE, then a size byte `n` and
    /// spans `n` bytes in total. Type is x86 PE-like, or ELF if next byte is 1.
    fn detect(image: &[u8]) -> Option<Element> {
        if image.len() >= 3 && image[0] == 0xEE {
            let n = image[1] as usize;
            if n >= 4 && n <= image.len() {
                let t = if image[2] == 1 { ExecutableType::ElfX86 } else { ExecutableType::Win32X86 };
                return Some(Element::new(0, n, t));
            }
        }
        None
    }

    fn elem(n: u8, kind: u8, fill: &[u8]) -> Vec<u8> {
        let mut v = vec![0xEE, n, kind];
        let mut i = 0;
        while v.len() < n as usize {
            v.push(fill[i % fill.len()]);
            i += 1;
        }
        v
    }

    #[test]
    fn element_finder() {
        let mut img = vec![1, 2, 3];
        img.extend(elem(8, 0, &[5]));
        img.extend([9, 9]);
        img.extend(elem(6, 1, &[7]));
        let mut f = ElementFinder::new(&img, detect, 0);
        assert_eq!(f.get_next(), Some(Element::new(3, 8, ExecutableType::Win32X86)));
        assert_eq!(f.get_next(), Some(Element::new(13, 6, ExecutableType::ElfX86)));
        assert_eq!(f.get_next(), None);
        // Scan start past the first element.
        let mut f = ElementFinder::new(&img, detect, 4);
        assert_eq!(f.get_next(), Some(Element::new(13, 6, ExecutableType::ElfX86)));
    }

    #[test]
    fn identical_and_matched() {
        let a = elem(40, 0, &[1, 2, 3]);
        let b = elem(40, 0, &[200, 100, 50, 25]);
        let mut old = vec![0u8; 2];
        old.extend(&a);
        old.extend(&b);
        // New: b unchanged, then a with a small change, then an ELF element
        // with no same-typed old counterpart.
        let mut a2 = a.clone();
        a2[20] = 77;
        let mut new = vec![0u8; 1];
        new.extend(&b);
        new.extend(&a2);
        new.extend(elem(10, 1, &[3]));
        let mut m = HeuristicEnsembleMatcher::new(0, detect);
        assert!(m.run_match(&old, &new));
        assert_eq!(m.num_identical(), 1);
        assert_eq!(m.matches().len(), 1);
        assert_eq!(m.matches()[0].old_element, Element::new(2, 40, ExecutableType::Win32X86));
        assert_eq!(m.matches()[0].new_element, Element::new(41, 40, ExecutableType::Win32X86));
    }

    #[test]
    fn no_elements() {
        let mut m = HeuristicEnsembleMatcher::new(0, detect);
        assert!(m.run_match(&[1, 2, 3, 4], &[5, 6, 7]));
        assert!(m.matches().is_empty());
        assert_eq!(m.num_identical(), 0);
    }

    #[test]
    fn too_many_elements_fails() {
        let mut img = Vec::new();
        for _ in 0..300 {
            img.extend(elem(4, 0, &[1]));
        }
        let mut m = HeuristicEnsembleMatcher::new(0, detect);
        assert!(!m.run_match(&img, &[1, 2]));
    }

    #[test]
    fn unsafe_difference_cases() {
        let e = |n| Element::new(0, n, ExecutableType::Win32X86);
        assert!(unsafe_difference(&e(10), &e(5 << 20)));
        assert!(!unsafe_difference(&e(3 << 20), &e(5 << 20)));
        assert!(!unsafe_difference(&e(100), &e(1000)));
    }
}
