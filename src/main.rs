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
    // In GitHub Actions, every line of output passes the workflow-command filter. It drops
    // after the error below is printed, so that message is filtered too.
    let _routed = scratchsmith::actions::route_if_actions();
    match scratchsmith::cli::run_parsed(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            if scratchsmith::cli::is_usage(&err) {
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}
