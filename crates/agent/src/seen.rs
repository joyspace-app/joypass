use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use joypass_core::{
    Checkpoint, Error, JoyPassId, PasskeyAnswer, PasskeyList, Registry, RelyingParty,
};
use joypass_state::{DIRECTORY, list_path, read, write};

const FILE: &str = "seen.json";
const RETRY: Duration = Duration::from_secs(5);

struct State {
    seen: BTreeMap<JoyPassId, Checkpoint>,
    lists: BTreeMap<JoyPassId, PasskeyList>,
    is_saved: bool,
    tried: Instant,
}

pub struct Seen(Mutex<State>);

impl Seen {
    pub fn open() -> io::Result<Self> {
        let bytes = read(&Path::new(DIRECTORY).join(FILE))?;
        let seen = bytes.map(|bytes| serde_json::from_slice(&bytes));
        Ok(Self(Mutex::new(State {
            seen: seen.transpose()?.unwrap_or_default(),
            lists: BTreeMap::new(),
            is_saved: true,
            tried: Instant::now(),
        })))
    }

    pub fn registry(&self, site: &RelyingParty, answer: &PasskeyAnswer) -> Result<Registry, Error> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let last = state.seen.get(&answer.id).copied();
        let registry =
            Registry::load(site, answer.id, answer.first.clone(), &answer.changes, last)?;
        let is_new = last != Some(registry.checkpoint());
        if is_new || !list_path(answer.id).exists() {
            let list = PasskeyList {
                id: answer.id,
                first: answer.first.clone(),
                changes: answer.changes.clone(),
            };
            state.lists.insert(answer.id, list);
            state.seen.insert(answer.id, registry.checkpoint());
            state.is_saved = false;
            state.save();
        }
        Ok(registry)
    }

    pub fn save_again(&self) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.is_saved && state.tried.elapsed() >= RETRY {
            state.save();
            if state.is_saved {
                eprintln!("the passkey list is saved");
            }
        }
    }
}

impl State {
    fn save(&mut self) {
        self.tried = Instant::now();
        match self.try_save() {
            Ok(()) => {
                self.lists.clear();
                self.is_saved = true;
            }
            Err(error) => eprintln!("cannot save the passkey list, will try again: {error}"),
        }
    }

    fn try_save(&self) -> io::Result<()> {
        for (id, list) in &self.lists {
            write(&list_path(*id), &serde_json::to_vec(list)?)?;
        }
        write(
            &Path::new(DIRECTORY).join(FILE),
            &serde_json::to_vec(&self.seen)?,
        )
    }
}
