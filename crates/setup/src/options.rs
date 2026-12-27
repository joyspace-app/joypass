use joypass_core::{JoyPassId, PasskeyCode};

use crate::Result;

#[derive(Debug, Default)]
pub struct Options {
    pub owner: Option<JoyPassId>,
    pub passkeys: Vec<PasskeyCode>,
    pub removed: Vec<JoyPassId>,
    pub users: Vec<String>,
    pub server_name: Option<String>,
    pub yes: bool,
    pub dry_run: bool,
}

impl Options {
    pub fn parse(arguments: &[&str]) -> Result<Self> {
        let mut options = Self::default();
        let mut rest = arguments.iter();
        while let Some(name) = rest.next() {
            let mut value = || {
                rest.next()
                    .copied()
                    .ok_or_else(|| format!("{name} needs a value"))
            };
            match *name {
                "--owner" => options.owner = Some(value()?.parse()?),
                "--passkey" => options.passkeys.push(value()?.parse()?),
                "--remove-owner" => options.removed.push(value()?.parse()?),
                "--users" => {
                    let names = value()?.split(',').filter(|name| !name.is_empty());
                    options.users = names.map(str::to_owned).collect();
                }
                "--server-name" => options.server_name = Some(value()?.to_owned()),
                "--yes" => options.yes = true,
                "--dry-run" => options.dry_run = true,
                _ => return Err(format!("unknown option {name}").into()),
            }
        }
        Ok(options)
    }

    pub fn only_confirms(&self) -> bool {
        self.yes
            && !self.passkeys.is_empty()
            && self.users.is_empty()
            && self.removed.is_empty()
            && self.server_name.is_none()
    }
}
