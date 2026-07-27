//! `pharos fuzz`: list or launch the libFuzzer harnesses in `pharos-fuzz`.
//!
//! These harnesses need `cargo-fuzz` and a nightly toolchain (for sanitizer
//! coverage instrumentation) to run properly, so this subcommand shells out
//! to `cargo +nightly fuzz run <target>` rather than driving libFuzzer
//! in-process.

use std::path::{Path, PathBuf};
use std::process::Command;

use clap::{Args, Subcommand};

const TARGETS: &[&str] = &["ie_parser", "beacon_mutation"];

#[derive(Args, Debug)]
pub struct FuzzArgs {
    #[command(subcommand)]
    action: FuzzAction,
}

#[derive(Subcommand, Debug)]
enum FuzzAction {
    /// List available libFuzzer targets.
    List,
    /// Run a target via `cargo +nightly fuzz run <target>`.
    Run {
        target: String,
        /// Extra arguments passed through to libFuzzer itself, after `--`.
        #[arg(last = true)]
        extra: Vec<String>,
    },
}

fn fuzz_crate_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("pharos-fuzz")
}

pub fn run(args: FuzzArgs) -> Result<(), String> {
    match args.action {
        FuzzAction::List => {
            for target in TARGETS {
                println!("{target}");
            }
            Ok(())
        }
        FuzzAction::Run { target, extra } => {
            if !TARGETS.contains(&target.as_str()) {
                return Err(format!(
                    "unknown fuzz target `{target}`; known targets: {}",
                    TARGETS.join(", ")
                ));
            }
            let status = Command::new("cargo")
                .args(["+nightly", "fuzz", "run", &target])
                .arg("--")
                .args(&extra)
                .current_dir(fuzz_crate_dir())
                .status()
                .map_err(|e| format!("failed to launch `cargo fuzz`: {e} (is cargo-fuzz installed?)"))?;
            if !status.success() {
                return Err(format!("cargo fuzz run {target} exited with {status}"));
            }
            Ok(())
        }
    }
}
