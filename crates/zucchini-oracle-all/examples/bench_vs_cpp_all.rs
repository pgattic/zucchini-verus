//! Benchmark of the DEX and ZTF pairs against the all-formats C++ oracle. Shares code with
//! `zucchini-oracle`'s `bench_vs_cpp` (`bench_common.inc`).
use zucchini_oracle_all as oracle;
const SET: &[&str] = &["DEX", "ZTF"];
include!("../../zucchini-oracle/examples/bench_common.inc");
