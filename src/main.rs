use std::io;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args = std::env::args().skip(1);
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let code = pare_rs::run_cli(args, &mut stdout, &mut stderr);
    ExitCode::from(u8::try_from(code).unwrap_or(2))
}
