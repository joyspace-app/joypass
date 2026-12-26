use std::fs;
use std::io;

use joypass_core::Config;

pub fn load() -> io::Result<Config> {
    Ok(serde_json::from_slice(&fs::read(Config::PATH)?)?)
}
