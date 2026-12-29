//! Entry point: read the arguments, run the command, turn the result into an exit code.

// `mod` declares a module. Rust finds the code in cli.rs, commands.rs and so on.
mod cli;
mod commands;
mod crypto;
mod error;

use clap::{CommandFactory, Parser};
use cli::Cli;

const ABOUT: &str = concat!(
    env!("CARGO_BIN_NAME"), " ", env!("CARGO_PKG_VERSION"), "\n",
    env!("CARGO_PKG_DESCRIPTION"), ".\n\n",
    "Authored by ", env!("CARGO_PKG_AUTHORS"), ".\n",
    "Free to use under the ", env!("CARGO_PKG_LICENSE"), " license, with no warranty.",
);

fn main() {
    let args = cli::expand_java_options(std::env::args_os());

    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) => {
            // clap reports `--help` through this path too, and that is not a failure.
            let code = if e.use_stderr() { 1 } else { 0 };
            let _ = e.print();
            std::process::exit(code);
        }
    };
    if cli.about {
        println!("{ABOUT}");
        return;
    }
    let Some(command) = cli.command else {
        if !cli.quiet {
            let _ = Cli::command().print_help();
        }
        std::process::exit(1);
    };

    if let Err(e) = commands::run(command, cli.quiet) {
        eprintln!("{e}");
        std::process::exit(e.exit_code());
    }
}
