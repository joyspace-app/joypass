use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use joypass_core::{
    Checkpoint, Error, JoyPassId, PasskeyAnswer, PasskeyList, Registry, RelyingParty,
};

const DIRECTORY: &str = "/var/lib/joypass";
const FILE: &str = "seen.json";

pub fn list_path(id: JoyPassId) -> PathBuf {
    Path::new(DIRECTORY).join(format!("{id}.json"))
}

pub struct Seen(Mutex<BTreeMap<JoyPassId, Checkpoint>>);

impl Seen {
    pub fn open() -> io::Result<Self> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(DIRECTORY)?;
        let seen = match fs::read(Path::new(DIRECTORY).join(FILE)) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(error) if error.kind() == ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(error),
        };
        Ok(Self(Mutex::new(seen)))
    }

    pub fn registry(&self, site: &RelyingParty, answer: &PasskeyAnswer) -> Result<Registry, Error> {
        let mut seen = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let last = seen.get(&answer.id).copied();
        let registry =
            Registry::load(site, answer.id, answer.first.clone(), &answer.changes, last)?;
        let is_new = last != Some(registry.checkpoint());
        if (is_new || !list_path(answer.id).exists())
            && let Err(error) = save_list(answer)
        {
            eprintln!("cannot save the passkey list: {error}");
        }
        if is_new {
            seen.insert(answer.id, registry.checkpoint());
            if let Err(error) = save(&seen) {
                eprintln!("cannot save the passkey list state: {error}");
            }
        }
        Ok(registry)
    }
}

fn save(seen: &BTreeMap<JoyPassId, Checkpoint>) -> io::Result<()> {
    write(&Path::new(DIRECTORY).join(FILE), &serde_json::to_vec(seen)?)
}

fn save_list(answer: &PasskeyAnswer) -> io::Result<()> {
    let list = PasskeyList {
        id: answer.id,
        first: answer.first.clone(),
        changes: answer.changes.clone(),
    };
    write(&list_path(answer.id), &serde_json::to_vec(&list)?)
}

fn write(path: &Path, content: &[u8]) -> io::Result<()> {
    let draft = path.with_extension("draft");
    let mut file = File::create(&draft)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(draft, path)?;
    File::open(DIRECTORY)?.sync_all()
}
