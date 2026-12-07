//! Binary entrypoint for `owo-maker`.

#![forbid(unsafe_code)]

use std::io;
use std::process::ExitCode;

use owo_cad_mcp::LocalCadBackend;
use owo_maker_cli::run_cli;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let stderr = io::stderr();
    let backend = LocalCadBackend;
    let code = run_cli(&args, stdin.lock(), stdout.lock(), stderr.lock(), &backend);
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
