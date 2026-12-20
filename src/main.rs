use std::process::ExitCode;

// Thin entry point: parse, dispatch, and turn an error into a non-zero exit.
// Errors print with their full cause chain so a failure names its own fix.
// A usage refusal made after the parse exits 2, the same code clap uses for a parse error.
fn main() -> ExitCode {
    // clap's text names only what was typed. Its exit skips destructors, which would lose
    // output still in the filter's pipe, so it runs first.
    let cli = match <scratchsmith::cli::Cli as clap::Parser>::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
    };
    // In GitHub Actions, every line of output passes the workflow-command filter. It finishes
    // after the error below is printed, so that message is filtered too.
    let routed = scratchsmith::actions::route_if_actions();
    let code = match scratchsmith::cli::run_parsed(cli) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("error: {err:#}");
            if scratchsmith::cli::is_usage(&err) {
                2
            } else {
                1
            }
        }
    };
    // Through the filter, a failed write to stdout shows only once the filter is done. It is a
    // failure (1), unless the command already chose 2.
    if let Some(Err(err)) = routed.map(scratchsmith::actions::Routed::finish) {
        eprintln!("error: writing stdout failed: {err}");
        return ExitCode::from(code.max(1));
    }
    ExitCode::from(code)
}
