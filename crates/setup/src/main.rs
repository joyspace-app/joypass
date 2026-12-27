mod accounts;
mod checks;
mod facts;
mod files;
mod link;
mod options;
mod passkeys;
mod screen;
mod session;
mod text;
mod wizard;

use std::env;
use std::path::Path;
use std::process::ExitCode;

use facts::Facts;
use options::Options;
use wizard::Outcome;

pub type Failure = Box<dyn std::error::Error>;
pub type Result<T> = std::result::Result<T, Failure>;

const CANCELED: u8 = 10;
const SHOWN: u8 = 11;

fn run(arguments: &[&str]) -> Result<ExitCode> {
    match arguments {
        ["session"] => println!("{}", session::current()),
        ["candidates", facts] => {
            for name in accounts::candidates(&Facts::load(facts)?) {
                println!("{name}");
            }
        }
        ["wizard", facts, options @ ..] => {
            let options = Options::parse(options)?;
            let outcome = wizard::install(&Facts::load(facts)?, &options)?;
            return Ok(exit_code(outcome));
        }
        ["confirm-removal", options @ ..] => {
            let options = Options::parse(options)?;
            return Ok(exit_code(wizard::remove(&options)?));
        }
        ["installed"] => {
            if !files::is_installed() {
                return Ok(ExitCode::FAILURE);
            }
        }
        ["unfinished"] => {
            if !files::is_unfinished() {
                return Ok(ExitCode::FAILURE);
            }
        }
        ["begin", facts] => files::begin(&Facts::load(facts)?)?,
        ["finish"] => files::finish()?,
        ["write-config", facts] => files::write_config(Path::new(facts))?,
        ["write-ssh", facts, "separate"] => files::write_ssh_separate(&Facts::load(facts)?)?,
        ["write-ssh", facts, "main"] => files::write_ssh_main(&Facts::load(facts)?)?,
        ["write-pam"] => files::write_pam()?,
        ["undo-ssh"] => files::undo_ssh()?,
        ["undo-pam"] => files::undo_pam()?,
        ["forget"] => files::forget()?,
        ["check-settings", facts, plan] => {
            checks::settings(&Facts::load(facts)?, &files::read_plan(Path::new(plan))?)?;
        }
        ["check-agent"] => checks::agent()?,
        ["check-ssh", facts] => checks::ssh(&Facts::load(facts)?)?,
        ["done", facts] => wizard::done(&files::read_plan(Path::new(facts))?)?,
        _ => return Err("unknown command".into()),
    }
    Ok(ExitCode::SUCCESS)
}

fn exit_code(outcome: Outcome) -> ExitCode {
    match outcome {
        Outcome::Agreed => ExitCode::SUCCESS,
        Outcome::Canceled => ExitCode::from(CANCELED),
        Outcome::Shown => ExitCode::from(SHOWN),
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    run(&arguments).unwrap_or_else(|error| {
        eprintln!("{error}");
        ExitCode::FAILURE
    })
}
