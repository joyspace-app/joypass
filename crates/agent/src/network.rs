use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use joypass_client::{Error, Reply, Service};
use joypass_core::{Answer, Config, Hello, JoyPassId, LoginMessage, Outcome, PasskeyList, Step};

use crate::config;
use crate::seen::list_path;

const RETRY: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(200);
const HELLO_CHECK: Duration = Duration::from_secs(5);
const HELLO_REPEAT: Duration = Duration::from_secs(24 * 3600);

struct Request {
    step: Step,
    answer: Option<Answer>,
    stopped: Arc<AtomicBool>,
}

#[derive(Default)]
pub struct Network(Arc<Mutex<HashMap<String, Request>>>);

fn lock(requests: &Mutex<HashMap<String, Request>>) -> MutexGuard<'_, HashMap<String, Request>> {
    requests.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn service(config: &Config) -> Option<Service> {
    let address = config.service.as_ref()?;
    let key = config.delivery_key.as_ref()?;
    Some(Service::new(address, key))
}

impl Network {
    pub fn publish(&self, service: Service, id: &str, message: &LoginMessage) -> io::Result<()> {
        let stopped = Arc::new(AtomicBool::new(false));
        let request = Request {
            step: message.step,
            answer: None,
            stopped: Arc::clone(&stopped),
        };
        if let Some(old) = lock(&self.0).insert(id.to_owned(), request) {
            old.stopped.store(true, Ordering::Relaxed);
        }
        let requests = Arc::clone(&self.0);
        let (id, message) = (id.to_owned(), message.clone());
        thread::Builder::new()
            .spawn(move || carry(&service, &requests, &id, &message, &stopped))
            .map(drop)
    }

    pub fn take(&self, id: &str, step: Step) -> Option<Answer> {
        lock(&self.0)
            .get_mut(id)
            .filter(|request| request.step == step)?
            .answer
            .take()
    }

    pub fn end(&self, service: Service, id: &str, outcome: Outcome) {
        if let Some(request) = lock(&self.0).remove(id) {
            request.stopped.store(true, Ordering::Relaxed);
        }
        let id = id.to_owned();
        let started = thread::Builder::new().spawn(move || {
            if let Err(error) = service.end_sign_in(&id, outcome) {
                eprintln!("cannot report the end of request={id}: {error}");
            }
        });
        if let Err(error) = started {
            eprintln!("cannot start a thread: {error}");
        }
    }
}

fn carry(
    service: &Service,
    requests: &Mutex<HashMap<String, Request>>,
    id: &str,
    message: &LoginMessage,
    stopped: &AtomicBool,
) {
    let end = Instant::now() + LONGEST_WAIT;
    let mut last_error = String::new();
    while !stopped.load(Ordering::Relaxed) && Instant::now() < end {
        match service.sign_in(id, message) {
            Ok(Reply::Answer(answer)) => {
                if stopped.load(Ordering::Relaxed) {
                    return;
                }
                if let Some(request) = lock(requests).get_mut(id) {
                    request.answer = Some(*answer);
                }
                if message.step == Step::Continue {
                    return;
                }
            }
            Ok(Reply::Waiting(unknown)) => {
                if !unknown.is_empty() {
                    send_lists(service, &unknown);
                    thread::sleep(RETRY);
                }
            }
            Err(Error::Refused(status)) => {
                if stopped.load(Ordering::Relaxed) {
                    return;
                }
                eprintln!("request={id} was refused by the JoyPass service: {status}");
                return;
            }
            Err(error) => {
                let text = error.to_string();
                if text != last_error {
                    eprintln!("request={id}: {text}");
                    last_error = text;
                }
                thread::sleep(RETRY);
            }
        }
    }
}

fn send_lists(service: &Service, unknown: &[JoyPassId]) {
    for id in unknown {
        let Ok(bytes) = fs::read(list_path(*id)) else {
            continue;
        };
        let sent = serde_json::from_slice::<PasskeyList>(&bytes)
            .map_err(|error| error.to_string())
            .and_then(|list| service.send_list(&list).map_err(|error| error.to_string()));
        if let Err(error) = sent {
            eprintln!("cannot send the passkey list of {id}: {error}");
        }
    }
}

pub fn introduce() {
    let mut last: Option<(Hello, Instant)> = None;
    loop {
        if let Ok(config) = config::load()
            && let Some(service) = service(&config)
        {
            let owners: BTreeSet<_> = config.users.into_values().flatten().collect();
            let hello = Hello {
                server_name: config.server_name,
                owners: owners.into_iter().collect(),
            };
            let is_known = last
                .as_ref()
                .is_some_and(|(old, sent)| *old == hello && sent.elapsed() < HELLO_REPEAT);
            if !is_known && let Ok(unknown) = service.hello(&hello) {
                if !unknown.is_empty() {
                    send_lists(&service, &unknown);
                    let _ = service.hello(&hello);
                }
                last = Some((hello, Instant::now()));
            }
        }
        thread::sleep(HELLO_CHECK);
    }
}
