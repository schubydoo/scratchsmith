use std::process::ExitCode;

// Thin entry point: parse, dispatch, and turn an error into a non-zero exit.
// Errors print with their full cause chain so a failure names its own fix.
// A usage refusal made after the parse exits 2, the same code clap uses for a parse error.
fn main() -> ExitCode {
    let cli = match <scratchsmith::cli::Cli as clap::Parser>::try_parse() {
        Ok(cli) => cli,
        Err(mut err) => {
            scratchsmith::cli::escape_parse_error(&mut err);
            // clap's text repeats what was typed. A failed write of it keeps the exit code.
            let routed = scratchsmith::actions::route_if_actions();
            let _ = err.print();
            drop(routed);
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
    };
    // In GitHub Actions, every line of output passes the workflow-command filter. It finishes
    // after the error below is printed, so that message is filtered too.
    let routed = scratchsmith::actions::route_if_actions();
    let result = scratchsmith::cli::run_parsed(cli);
    // Before the error line: a tool that the signal ended did not fail. `finish` looks again.
    scratchsmith::proc::leave_exit_to_signal();
    let code = match result {
        Ok(()) => 0,
        Err(err) => {
            scratchsmith::stderr::line(format_args!("error: {err:#}"));
            if scratchsmith::cli::is_usage(&err) {
                2
            } else {
                1
            }
        }
    };
    // A failed write to stdout shows after that error line, and through the filter only once
    // the filter is done.
    ExitCode::from(match routed {
        Some(routed) => routed.finish(code),
        None => scratchsmith::stdout::finish(code),
    })
}
