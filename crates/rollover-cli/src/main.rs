//! The `rollover` command-line tool.
//!
//! Milestone M0 provides only `--version` and `--help`; subcommands arrive in M1.
#![forbid(unsafe_code)]

use clap::Parser;

// Wired in now so the dependency rules of docs/ARCHITECTURE.md section 6 are exercised
// by the build; the crates are filled in from M1 on.
use rollover_analysis as _;
use rollover_elf as _;
use rollover_fs as _;
use rollover_kb as _;
use rollover_report as _;

/// Find 2036/2038 time bombs in firmware you cannot rebuild.
#[derive(Debug, Parser)]
#[command(name = "rollover", version = rollover_model::TOOL_VERSION)]
struct Cli {}

fn main() {
    let _cli = Cli::parse();
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
