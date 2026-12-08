//! Benchmark: Rust gen (uncertified / certified) and apply vs stock C++ (PE / ELF / composite pairs).
//! See `bench_common.inc` for usage. DEX and ZTF pairs live in `zucchini-oracle-all`'s `bench_vs_cpp_all`.
use zucchini_oracle as oracle;
const SET: &[&str] = &["PE", "ELF", "composite"];
include!("bench_common.inc");
