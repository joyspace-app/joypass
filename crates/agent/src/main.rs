mod config;
mod courier;
mod known;
mod logins;
mod network;
mod places;
mod seen;
mod server;

use std::process::ExitCode;

fn main() -> ExitCode {
    match server::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("JoyPass cannot start: {error}");
            ExitCode::FAILURE
        }
    }
}
