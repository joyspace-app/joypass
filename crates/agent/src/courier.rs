use std::fs::{self, DirBuilder, File};
use std::io::{self, Read};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use joypass_core::{Answer, Config, LoginMessage, Outcome, Step};

use crate::config;
use crate::network::{self, Network};

const MAX_ANSWER: u64 = 4 * 1024 * 1024;

pub struct Courier {
    outbox: PathBuf,
    inbox: PathBuf,
    network: Network,
}

fn file_name(id: &str, step: Step) -> String {
    match step {
        Step::Continue => format!("{id}.continue"),
        Step::Passkey => format!("{id}.passkey"),
    }
}

impl Courier {
    pub fn open(directory: &Path) -> io::Result<Self> {
        let courier = Self {
            outbox: directory.join("outbox"),
            inbox: directory.join("inbox"),
            network: Network::default(),
        };
        for path in [&courier.outbox, &courier.inbox] {
            DirBuilder::new().recursive(true).mode(0o700).create(path)?;
            for entry in fs::read_dir(path)? {
                fs::remove_file(entry?.path())?;
            }
        }
        Ok(courier)
    }

    pub fn publish(&self, config: &Config, id: &str, message: &LoginMessage) -> io::Result<()> {
        if let Some(service) = network::service(config) {
            return self.network.publish(service, id, message);
        }
        let name = file_name(id, message.step);
        let draft = self.outbox.join(format!(".{name}"));
        fs::write(&draft, serde_json::to_vec(message)?)?;
        fs::rename(draft, self.outbox.join(name))
    }

    pub fn end(&self, id: &str, outcome: Outcome) {
        for step in [Step::Continue, Step::Passkey] {
            self.withdraw(id, step);
        }
        if let Some(service) = config::load().ok().as_ref().and_then(network::service) {
            self.network.end(service, id, outcome);
        }
    }

    pub fn withdraw(&self, id: &str, step: Step) {
        let name = file_name(id, step);
        let _ = fs::remove_file(self.outbox.join(&name));
        let _ = fs::remove_file(self.inbox.join(&name));
    }

    pub fn take(&self, id: &str, step: Step) -> Option<Answer> {
        self.network
            .take(id, step)
            .or_else(|| self.take_file(id, step))
    }

    fn take_file(&self, id: &str, step: Step) -> Option<Answer> {
        let path = self.inbox.join(file_name(id, step));
        let file = File::open(&path).ok()?;
        let mut bytes = Vec::new();
        let read = file.take(MAX_ANSWER).read_to_end(&mut bytes);
        let _ = fs::remove_file(&path);
        read.ok()?;
        serde_json::from_slice(&bytes).ok()
    }
}
