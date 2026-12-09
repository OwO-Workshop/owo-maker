//! Binary entrypoint for the `libexec/owo-maker` daemon.

#![forbid(unsafe_code)]

use std::io;
use std::process::ExitCode;

use owo_cad_mcp::LocalCadBackend;
use owo_maker_cli::run_cli;

fn main() -> ExitCode {
    let mut args = Vec::new();
    for raw in std::env::args_os().skip(1) {
        match raw.into_string() {
            Ok(valid) => args.push(valid),
            Err(_) => {
                let _ = io::Write::write_all(
                    &mut io::stderr().lock(),
                    b"error: CLI arguments must be valid UTF-8\n",
                );
                return ExitCode::from(2);
            }
        }
    }
    let stdout = io::stdout();
    let stderr = io::stderr();
    let code = run_cli(&args, stdout.lock(), stderr.lock(), LocalCadBackend);
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
