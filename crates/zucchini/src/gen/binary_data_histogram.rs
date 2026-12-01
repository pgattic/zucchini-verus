//! Port of `binary_data_histogram.{h,cc}`: 2-byte-sequence histograms and a
//! simple outlier detector, used by the heuristic ensemble matcher.

/// Online mean / standard deviation with a lax outlier test.
#[derive(Debug, Default, Clone)]
pub struct OutlierDetector {
    n: usize,
    sum: f64,
    sum_of_squares: f64,
    mean: f64,
    standard_deviation: f64,
}

impl OutlierDetector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Incorporates `sample` into mean and standard deviation.
    pub fn add(&mut self, sample: f64) {
        self.n += 1;
        self.sum += sample;
        self.sum_of_squares += sample * sample;
    }

    /// Prepares statistics for `decide_outlier`; call after all `add`s.
    pub fn prepare(&mut self) {
        if self.n > 0 {
            self.mean = self.sum / self.n as f64;
            let denom = core::cmp::max(1usize, self.n - 1) as f64;
            self.standard_deviation = ((self.sum_of_squares - self.sum * self.mean) / denom).sqrt();
        }
    }

    /// Renders current statistics as a string for logging.
    pub fn render_stats(&self) -> String {
        format!(
            "Mean = {:.5}, StdDev = {:.5} over {} samples",
            self.mean, self.standard_deviation, self.n
        )
    }

    /// 1 if `sample` is "too high", 0 if "normal", -1 if "too low".
    pub fn decide_outlier(&self, sample: f64) -> i32 {
        // Lower bound to avoid divide-by-zero and penalizing tight clusters.
        const MIN_TOLERANCE: f64 = 0.1;
        // Number of standard deviations away from mean for an outlier.
        const SIGMA_BOUND: f64 = 1.9;
        if self.n <= 1 {
            return 0;
        }
        // `std::max(a, b)` returns `a` unless `a < b`.
        let tolerance = if MIN_TOLERANCE < self.standard_deviation {
            self.standard_deviation
        } else {
            MIN_TOLERANCE
        };
        let num_sigma = (sample - self.mean) / tolerance;
        if num_sigma > SIGMA_BOUND {
            1
        } else if num_sigma < -SIGMA_BOUND {
            -1
        } else {
            0
        }
    }
}

const NUM_BINS: usize = 1 << 16;

/// Histogram of all 2-byte sequences of a region.
#[derive(Debug, Default, Clone)]
pub struct BinaryDataHistogram {
    size: usize,
    histogram: Vec<i32>,
}

impl BinaryDataHistogram {
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes the histogram of `region`; false if it has < 2 bytes (or the
    /// histogram was already computed).
    pub fn compute(&mut self, region: &[u8]) -> bool {
        debug_assert!(self.histogram.is_empty());
        if region.len() < 2 || region.len() > i32::MAX as usize || !self.histogram.is_empty() {
            return false;
        }
        let mut histogram = vec![0i32; NUM_BINS];
        self.size = region.len();
        let bound = self.size - 2 + 1;
        let mut i = 0;
        while i < bound {
            let v = u16::from_le_bytes([region[i], region[i + 1]]) as usize;
            histogram[v] += 1;
            i += 1;
        }
        self.histogram = histogram;
        true
    }

    pub fn is_valid(&self) -> bool {
        !self.histogram.is_empty()
    }

    /// Normalized Manhattan distance to `other`, in [0, 1]. Returns infinity
    /// if either histogram is invalid (C++ DCHECKs).
    pub fn distance(&self, other: &BinaryDataHistogram) -> f64 {
        debug_assert!(self.is_valid() && other.is_valid());
        if !self.is_valid() || !other.is_valid() {
            return f64::INFINITY;
        }
        let mut total_diff = 0f64;
        let mut i = 0;
        while i < NUM_BINS {
            total_diff += (self.histogram[i] - other.histogram[i]).abs() as f64;
            i += 1;
        }
        total_diff / (self.size + other.size) as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_detector(values: &[f64]) -> OutlierDetector {
        let mut d = OutlierDetector::new();
        for &v in values {
            d.add(v);
        }
        d.prepare();
        d
    }

    #[test]
    fn outlier_detector_basic() {
        let d = make_detector(&[]);
        assert_eq!(d.decide_outlier(0.0), 0);
        let d = make_detector(&[0.5]);
        assert_eq!(d.decide_outlier(0.1), 0);
        assert_eq!(d.decide_outlier(0.5), 0);
        assert_eq!(d.decide_outlier(0.9), 0);
        let d = make_detector(&[0.5, 0.5]);
        assert_eq!(d.decide_outlier(0.3), -1);
        assert_eq!(d.decide_outlier(0.499), 0);
        assert_eq!(d.decide_outlier(0.5), 0);
        assert_eq!(d.decide_outlier(0.501), 0);
        assert_eq!(d.decide_outlier(0.7), 1);
        let d = make_detector(&[0.4, 0.6]);
        assert_eq!(d.decide_outlier(0.2), -1);
        assert_eq!(d.decide_outlier(0.3), 0);
        assert_eq!(d.decide_outlier(0.5), 0);
        assert_eq!(d.decide_outlier(0.7), 0);
        assert_eq!(d.decide_outlier(0.8), 1);
        let d = make_detector(&[0.4, 0.47, 0.48, 0.49, 0.50, 0.51, 0.52, 0.6]);
        assert_eq!(d.decide_outlier(0.3), -1);
        assert_eq!(d.decide_outlier(0.4), 0);
        assert_eq!(d.decide_outlier(0.5), 0);
        assert_eq!(d.decide_outlier(0.6), 0);
        assert_eq!(d.decide_outlier(0.7), 1);
        let d = make_detector(&[0.28, 0.2, 0.31, 0.4, 0.29, 0.32, 0.27, 0.30]);
        assert_eq!(d.decide_outlier(0.0), -1);
        assert_eq!(d.decide_outlier(0.1), -1);
        assert_eq!(d.decide_outlier(0.2), 0);
        assert_eq!(d.decide_outlier(0.3), 0);
        assert_eq!(d.decide_outlier(0.4), 0);
        assert_eq!(d.decide_outlier(0.5), 1);
        assert_eq!(d.decide_outlier(1.0), 1);
        let d = make_detector(&[0.3, 0.29, 0.31, 0.0, 0.3, 0.32, 0.3, 0.29, 0.6]);
        assert_eq!(d.decide_outlier(0.0), -1);
        assert_eq!(d.decide_outlier(0.28), 0);
        assert_eq!(d.decide_outlier(0.29), 0);
        assert_eq!(d.decide_outlier(0.3), 0);
        assert_eq!(d.decide_outlier(0.31), 0);
        assert_eq!(d.decide_outlier(0.32), 0);
        assert_eq!(d.decide_outlier(0.6), 1);
    }

    #[test]
    fn render_stats() {
        let d = make_detector(&[1.0, 3.0]);
        assert_eq!(d.render_stats(), "Mean = 2.00000, StdDev = 1.41421 over 2 samples");
    }

    #[test]
    fn histogram_basic() {
        const UNINIT: f64 = -1.0;
        let data: [u8; 11] = [2, 137, 42, 0, 0, 0, 7, 11, 1, 11, 255];
        let n = data.len();
        let mut prefix: Vec<BinaryDataHistogram> = vec![BinaryDataHistogram::new(); n + 1];
        let mut suffix: Vec<BinaryDataHistogram> = vec![BinaryDataHistogram::new(); n + 1];
        for i in 0..=n {
            let p = &data[..i];
            let s = &data[i..];
            assert_eq!(prefix[i].compute(p), p.len() >= 2);
            assert_eq!(suffix[i].compute(s), s.len() >= 2);
            assert_eq!(prefix[i].is_valid(), p.len() >= 2);
            assert_eq!(suffix[i].is_valid(), s.len() >= 2);
        }
        assert_eq!(prefix[n].distance(&suffix[0]), 0.0);
        assert_eq!(suffix[0].distance(&prefix[n]), 0.0);

        let mut prev = UNINIT;
        for i in 2..n {
            let score = prefix[i].distance(&prefix[n]);
            assert!(score > 0.0);
            assert_eq!(score, prefix[n].distance(&prefix[i]));
            if prev != UNINIT {
                assert!(score < prev);
            }
            prev = score;
        }
        let mut prev = -1.0;
        for i in 1..=n - 2 {
            let score = suffix[i].distance(&suffix[0]);
            assert!(score > 0.0);
            assert_eq!(score, suffix[0].distance(&suffix[i]));
            if prev != UNINIT {
                assert!(score > prev);
            }
            prev = score;
        }
    }
}
