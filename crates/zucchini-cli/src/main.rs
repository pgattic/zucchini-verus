//! Command-line front end (mirrors `main_utils.cc` and `zucchini_commands.cc`).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use zucchini::crc32::calculate_crc32;
use zucchini::{integration, tools};
use zucchini::{Error, Status};

struct Command {
    name: &'static str,
    usage: &'static str,
    num_args: usize,
}

const COMMANDS: &[Command] = &[
    Command {
        name: "gen",
        usage: "-gen <old_file> <new_file> <patch_file> [-raw] [-keep] [-start-scan-at=#] [-impose=#+#=#+#,#+#=#+#,...]",
        num_args: 3,
    },
    Command {
        name: "apply",
        usage: "-apply <old_file> <patch_file> <new_file> [-keep]",
        num_args: 3,
    },
    Command {
        name: "verify",
        usage: "-verify <patch_file>",
        num_args: 1,
    },
    Command {
        name: "read",
        usage: "-read <exe> [-dump]",
        num_args: 1,
    },
    Command {
        name: "detect",
        usage: "-detect <archive_file> [-start-scan-at=#]",
        num_args: 1,
    },
    Command {
        name: "match",
        usage: "-match <old_file> <new_file> [-start-scan-at=#] [-impose=#+#=#+#,#+#=#+#,...]",
        num_args: 2,
    },
    Command {
        name: "crc32",
        usage: "-crc32 <file>",
        num_args: 1,
    },
    Command {
        name: "suffix-array",
        usage: "-suffix-array <file>",
        num_args: 1,
    },
];

/// Usage text must stay identical to C++ (tested); the Rust-specific switches `-dex`, `-ztf`,
/// `-all-formats` (see `read_formats`) are documented in the README only.
fn print_usage() {
    eprintln!("Version: 2.0");
    eprintln!("Usage:");
    for c in COMMANDS {
        eprintln!("  zucchini {}", c.usage);
    }
}

fn fail(status: Status, msg: &str) -> ExitCode {
    eprintln!("Error: {:?} ({}): {}", status, status.code(), msg);
    exit_with(status)
}

/// `main()` of `zucchini_main.cc`: any status other than success and invalid
/// parameter is reported as `Failed with code N`; the exit code is the status.
fn exit_with(status: Status) -> ExitCode {
    if status != Status::Success && status != Status::InvalidParam {
        eprintln!("Failed with code {}", status.code());
    }
    ExitCode::from(status.code())
}

fn fail_err(e: Error) -> ExitCode {
    fail(e.status, e.reason)
}

/// `WrappedMappedFileReader`: the file's contents, or the exit code to return.
fn read_file(path: &Path) -> Result<Vec<u8>, ExitCode> {
    integration::read_input(path)
        .map_err(|e| fail(e.status, &format!("error reading file {}: {}", path.display(), e.reason)))
}

/// Result of a command that is only a status: `Ok(())` or the failing status.
fn finish(r: Result<(), Error>) -> ExitCode {
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail_err(e),
    }
}

/// Value of the last occurrence of switch `name` (base::CommandLine semantics), if any.
fn switch_value<'a>(switches: &'a [(String, Option<String>)], name: &str) -> Option<&'a str> {
    switches.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v.as_deref().unwrap_or(""))
}

/// `std::istringstream(s) >> uint32_t` (libstdc++): skips leading whitespace, accepts an
/// optional sign (a '-' negates modulo 2^32), reads decimal digits; no digits gives 0 and
/// overflow gives `u32::MAX`. Trailing garbage is ignored.
fn parse_stream_u32(s: &str) -> u32 {
    let b = s.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']).as_bytes();
    let (neg, b) = match b.first() {
        Some(b'-') => (true, &b[1..]),
        Some(b'+') => (false, &b[1..]),
        _ => (false, b),
    };
    let mut v: u64 = 0;
    let mut any = false;
    for &c in b.iter().take_while(|c| c.is_ascii_digit()) {
        any = true;
        v = v * 10 + u64::from(c - b'0');
        if v > u64::from(u32::MAX) {
            return u32::MAX;
        }
    }
    if !any {
        return 0;
    }
    if neg { (v as u32).wrapping_neg() } else { v as u32 }
}

/// Rust-specific switches (C++ fixes the formats at compile time): `-dex`, `-ztf`, `-all-formats`
/// enable element detection of DEX / ZTF. Default: PE + ELF only, like the stock build.
fn read_formats(switches: &[(String, Option<String>)]) -> zucchini::Formats {
    let has = |name: &str| switches.iter().any(|(k, _)| k == name);
    let all = has("all-formats");
    zucchini::Formats { dex: all || has("dex"), ztf: all || has("ztf") }
}

/// `ReadGenerateOptions` in `zucchini_commands.cc`.
fn read_generate_options(switches: &[(String, Option<String>)]) -> zucchini::GenerateOptions {
    zucchini::GenerateOptions {
        raw: switches.iter().any(|(k, _)| k == "raw"),
        imposed_matches: Some(switch_value(switches, "impose").unwrap_or("").to_string()),
        start_scan_at: switch_value(switches, "start-scan-at").map(parse_stream_u32),
        formats: read_formats(switches),
        threads: switch_value(switches, "threads").and_then(|v| v.parse::<usize>().ok()).and_then(std::num::NonZeroUsize::new),
    }
}

fn run() -> ExitCode {
    let mut switches: Vec<(String, Option<String>)> = Vec::new();
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut switches_done = false;
    for arg in std::env::args_os().skip(1) {
        // base::CommandLine: a lone "--" ends switch parsing; later args are positional.
        if !switches_done && arg == "--" {
            switches_done = true;
            continue;
        }
        match arg.to_str() {
            Some(s) if !switches_done && s.len() > 1 && s.starts_with('-') => {
                let body = s.strip_prefix("--").unwrap_or(&s[1..]);
                match body.split_once('=') {
                    Some((k, v)) => switches.push((k.to_string(), Some(v.to_string()))),
                    None => switches.push((body.to_string(), None)),
                }
            }
            _ => paths.push(PathBuf::from(arg)),
        }
    }
    let has = |name: &str| switches.iter().any(|(k, _)| k == name);

    let matching: Vec<&Command> = COMMANDS.iter().filter(|c| has(c.name)).collect();
    if matching.len() != 1 {
        let names: Vec<String> = COMMANDS.iter().map(|c| format!("-{}", c.name)).collect();
        eprintln!("Must have exactly one of:");
        eprintln!("  [{}]", names.join(", "));
        print_usage();
        return ExitCode::from(Status::InvalidParam.code());
    }
    let cmd = matching[0];
    if paths.len() != cmd.num_args {
        eprintln!("{}", cmd.usage);
        print_usage();
        return ExitCode::from(Status::InvalidParam.code());
    }
    match cmd.name {
        "gen" => finish(integration::generate(
            &paths[0],
            &paths[1],
            &paths[2],
            &read_generate_options(&switches),
            has("keep"),
        )),
        "apply" => finish(integration::apply(&paths[0], &paths[1], &paths[2], has("keep"))),
        "verify" => match integration::verify_patch(&paths[0]) {
            // C++ prints nothing on success; the exit code is the result.
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail_err(e),
        },
        "read" => {
            let image = match read_file(&paths[0]) {
                Ok(v) => v,
                Err(c) => return c,
            };
            let status = tools::read_references_with(&image, has("dump"), read_formats(&switches), &mut std::io::stdout().lock());
            if status != Status::Success {
                eprintln!("Fatal error found when dumping references.");
            }
            exit_with(status)
        }
        "detect" => {
            let options = read_generate_options(&switches);
            let image = match read_file(&paths[0]) {
                Ok(v) => v,
                Err(c) => return c,
            };
            let mut sub_images = Vec::new();
            let status =
                tools::detect_all(&image, &options, &mut std::io::stdout().lock(), &mut sub_images);
            if status != Status::Success {
                eprintln!("Fatal error found when detecting executables.");
            }
            exit_with(status)
        }
        "match" => {
            let options = read_generate_options(&switches);
            let old = match read_file(&paths[0]) {
                Ok(v) => v,
                Err(c) => return c,
            };
            let new = match read_file(&paths[1]) {
                Ok(v) => v,
                Err(c) => return c,
            };
            let status = tools::match_all(&old, &new, &options, &mut std::io::stdout().lock());
            if status != Status::Success {
                eprintln!("Fatal error found when matching executables.");
            }
            exit_with(status)
        }
        "crc32" => {
            let data = match read_file(&paths[0]) {
                Ok(v) => v,
                Err(c) => return c,
            };
            // `AsHex<8>`: uppercase hex digits.
            let line = format!("CRC32: {:08X}\n", calculate_crc32(&data));
            match std::io::stdout().lock().write_all(line.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => exit_with(Status::IoError),
            }
        }
        "suffix-array" => {
            let image = match read_file(&paths[0]) {
                Ok(v) => v,
                Err(c) => return c,
            };
            exit_with(tools::suffix_array(&image))
        }
        _ => unreachable!(),
    }
}

fn main() -> ExitCode {
    run()
}
