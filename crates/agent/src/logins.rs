use std::collections::HashMap;
use std::fmt::Write;
use std::io;
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use joypass_core::{
    Answer, JoyPassId, LoginMessage, LoginRequest, Outcome, PendingLogin, RelyingParty, Step,
};
use joypass_local::Connection;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;

use crate::config;
use crate::courier::Courier;
use crate::known::Known;
use crate::places::Places;
use crate::seen::Seen;

const TICK: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 100_000_000,
};

struct Accepted {
    id: String,
    user: String,
    source: IpAddr,
    owners: Vec<JoyPassId>,
    login: PendingLogin,
    deadline: Instant,
}

pub struct Logins {
    site: RelyingParty,
    courier: Courier,
    seen: Seen,
    accepted: Mutex<HashMap<Connection, Accepted>>,
    places: Places,
    known: Known,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn wait<T>(
    module: &UnixStream,
    deadline: Instant,
    mut check: impl FnMut() -> Option<T>,
) -> Option<T> {
    while Instant::now() < deadline {
        if let Some(value) = check() {
            return Some(value);
        }
        let mut sockets = [PollFd::new(module, PollFlags::IN | PollFlags::RDHUP)];
        match poll(&mut sockets, Some(&TICK)) {
            Ok(0) | Err(Errno::INTR) => {}
            _ => return None,
        }
    }
    None
}

impl Logins {
    pub fn new(site: RelyingParty, courier: Courier, seen: Seen) -> Self {
        Self {
            site,
            courier,
            seen,
            accepted: Mutex::default(),
            places: Places::default(),
            known: Known::default(),
        }
    }

    pub fn authenticate(
        &self,
        module: &UnixStream,
        connection: Connection,
        user: String,
        source: IpAddr,
    ) -> io::Result<bool> {
        let config = config::load()?;
        let now = Instant::now();
        let deadline = now + config.continue_wait();
        let owners = config.users.get(&user).filter(|owners| !owners.is_empty());
        let is_known = owners.is_some() && self.known.contains(&user, source, now);
        let place = self.places.take(source, is_known, config.places(), now);
        let Some(place) = place else {
            eprintln!("sign-in refused, too many are waiting user={user} source={source}");
            return Ok(false);
        };
        let Some(owners) = owners else {
            wait(module, deadline, || place.is_evicted().then_some(()));
            return Ok(false);
        };
        let request = LoginRequest::new(config.server_id, &config.server_name, &user, source)
            .map_err(io::Error::other)?;
        let id = hex(&request.challenge());
        let mut message = LoginMessage {
            version: 1,
            step: Step::Continue,
            owners: owners.clone(),
            request,
        };
        self.courier.publish(&config, &id, &message)?;
        let answer = wait(module, deadline, || {
            let evicted = place.is_evicted().then_some(Answer::Cancel);
            evicted.or_else(|| self.courier.take(&id, Step::Continue))
        });
        if answer == Some(Answer::Cancel) && !place.is_evicted() {
            self.known.forget(&user, source);
        }
        drop(place);
        self.courier.withdraw(&id, Step::Continue);
        if answer != Some(Answer::Continue) {
            self.courier.end(&id, Outcome::Closed);
            eprintln!("sign-in not continued user={user} source={source} request={id}");
            return Ok(false);
        }
        let now = Instant::now();
        let lifetime = config.passkey_wait() + config.continue_wait();
        let accepted = Accepted {
            id: id.clone(),
            user,
            source,
            owners: owners.clone(),
            login: PendingLogin::new(message.request.clone(), now, lifetime),
            deadline: now + lifetime,
        };
        lock(&self.accepted).insert(connection, accepted);
        message.step = Step::Passkey;
        self.courier.publish(&config, &id, &message)?;
        Ok(true)
    }

    pub fn open_session(
        &self,
        module: &UnixStream,
        connection: Connection,
        user: &str,
    ) -> io::Result<bool> {
        let accepted = lock(&self.accepted).remove(&connection);
        let Some(mut accepted) = accepted else {
            return Ok(false);
        };
        let config = config::load()?;
        let deadline = accepted
            .deadline
            .min(Instant::now() + config.passkey_wait());
        let allowed = accepted.user == user
            && wait(module, deadline, || self.passkey_decision(&mut accepted)) == Some(true);
        if allowed {
            let now = Instant::now();
            self.known.remember(user, accepted.source, now);
        }
        let outcome = if allowed {
            Outcome::SignedIn
        } else {
            Outcome::Closed
        };
        self.courier.end(&accepted.id, outcome);
        eprintln!(
            "sign-in {} user={user} request={}",
            if allowed { "approved" } else { "refused" },
            accepted.id
        );
        Ok(allowed)
    }

    fn passkey_decision(&self, accepted: &mut Accepted) -> Option<bool> {
        let answer = match self.courier.take(&accepted.id, Step::Passkey)? {
            Answer::Cancel => {
                self.known.forget(&accepted.user, accepted.source);
                return Some(false);
            }
            Answer::Continue => return None,
            Answer::Passkey(answer) => answer,
        };
        if !accepted.owners.contains(&answer.id) {
            return None;
        }
        let approved = self
            .seen
            .registry(&self.site, &answer)
            .and_then(|registry| {
                accepted.login.approve(
                    &self.site,
                    &registry,
                    &answer.passkey,
                    &answer.assertion,
                    Instant::now(),
                )
            });
        match approved {
            Ok(()) => Some(true),
            Err(error) => {
                eprintln!("passkey rejected request={}: {error}", accepted.id);
                None
            }
        }
    }

    pub fn forget_closed(&self) {
        let now = Instant::now();
        lock(&self.accepted).retain(|connection, accepted| {
            let keep = now < accepted.deadline && connection.is_open();
            if !keep {
                self.courier.end(&accepted.id, Outcome::Closed);
            }
            keep
        });
    }
}

pub const CLEANUP_INTERVAL: Duration = Duration::from_millis(500);
