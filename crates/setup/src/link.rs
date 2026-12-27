use std::fmt::Write;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};

use joypass_client::{Error, Service};
use joypass_core::{JoyPassId, PasskeyCode, PendingSetup, SetupAnswer, SetupOffer, SetupSecret};

use crate::Result;

const SITE: &str = "https://pass.joyspace.app/#";
const COURIER: &str = "/run/joypass/courier/setup";
const LIFETIME: Duration = Duration::from_secs(600);
const RETRY: Duration = Duration::from_secs(1);

pub struct Link {
    pub address: String,
    pending: PendingSetup,
    carrier: Carrier,
}

enum Carrier {
    Files {
        outgoing: PathBuf,
        incoming: PathBuf,
    },
    Network {
        service: Service,
        mailbox: String,
        answers: Receiver<SetupAnswer>,
    },
}

impl Link {
    pub fn create(server_name: &str, service: Option<Service>) -> Result<Self> {
        let secret = SetupSecret::generate()?;
        let mailbox = secret.mailbox().iter().fold(String::new(), |mut text, c| {
            let _ = write!(text, "{c:02x}");
            text
        });
        let carrier = match service {
            Some(service) => ask_service(service, mailbox, server_name)?,
            None => ask_files(&mailbox, server_name)?,
        };
        Ok(Self {
            address: format!("{SITE}{}", secret.expose()),
            pending: PendingSetup::new(secret, Instant::now(), LIFETIME),
            carrier,
        })
    }

    pub fn answer(&mut self) -> Option<(JoyPassId, PasskeyCode)> {
        let answer = match &self.carrier {
            Carrier::Files { incoming, .. } => {
                let bytes = fs::read(incoming).ok()?;
                let _ = fs::remove_file(incoming);
                serde_json::from_slice(&bytes).ok()?
            }
            Carrier::Network { answers, .. } => answers.try_recv().ok()?,
        };
        let code = self.pending.accept(&answer, Instant::now()).ok()?;
        Some((answer.id, code))
    }

    pub fn has_expired(&self, started: Instant) -> bool {
        started.elapsed() >= LIFETIME
    }
}

fn ask_files(mailbox: &str, server_name: &str) -> Result<Carrier> {
    let directory = Path::new(COURIER);
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    let outgoing = directory.join(format!("{mailbox}.request"));
    fs::write(&outgoing, server_name)?;
    Ok(Carrier::Files {
        outgoing,
        incoming: directory.join(format!("{mailbox}.answer")),
    })
}

fn ask_service(service: Service, mailbox: String, server_name: &str) -> Result<Carrier> {
    let offer = SetupOffer {
        server_name: server_name.to_owned(),
        takes_passkey: true,
    };
    service.offer_setup(&mailbox, &offer, false)?;
    let (sender, answers) = channel();
    let (own_service, own_mailbox) = (service.clone(), mailbox.clone());
    thread::Builder::new().spawn(move || {
        let started = Instant::now();
        while started.elapsed() < LIFETIME {
            match own_service.offer_setup(&own_mailbox, &offer, true) {
                Ok(Some(answer)) => {
                    if sender.send(answer).is_err() {
                        return;
                    }
                }
                Ok(None) => {}
                Err(Error::Refused(_)) => return,
                Err(Error::Unavailable(_)) => thread::sleep(RETRY),
            }
        }
    })?;
    Ok(Carrier::Network {
        service,
        mailbox,
        answers,
    })
}

impl Drop for Link {
    fn drop(&mut self) {
        match &self.carrier {
            Carrier::Files { outgoing, incoming } => {
                let _ = fs::remove_file(outgoing);
                let _ = fs::remove_file(incoming);
            }
            Carrier::Network {
                service, mailbox, ..
            } => {
                let _ = service.cancel_setup(mailbox);
            }
        }
    }
}
