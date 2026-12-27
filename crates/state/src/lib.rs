use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use joypass_core::{
    Config, Confirmed, JoyPassId, PasskeyCode, PasskeyList, Registry, RelyingParty,
};

pub const DIRECTORY: &str = "/var/lib/joypass";
const CONFIRMED: &str = "/var/lib/joypass/confirmed.json";

pub fn create_directory() -> io::Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(DIRECTORY)
}

pub fn list_path(id: JoyPassId) -> PathBuf {
    Path::new(DIRECTORY).join(format!("{id}.json"))
}

pub fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn write(path: &Path, content: &[u8]) -> io::Result<()> {
    let draft = path.with_extension("draft");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&draft)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(draft, path)?;
    File::open(DIRECTORY)?.sync_all()
}

pub fn registry(id: JoyPassId) -> io::Result<Option<Registry>> {
    let Some(bytes) = read(&list_path(id))? else {
        return Ok(None);
    };
    let list: PasskeyList = serde_json::from_slice(&bytes)?;
    Registry::load(
        &RelyingParty::joypass(),
        id,
        list.first,
        &list.changes,
        None,
    )
    .map(Some)
    .map_err(io::Error::other)
}

pub fn owners(config: &Config) -> BTreeSet<JoyPassId> {
    config.users.values().flatten().copied().collect()
}

pub fn confirmed() -> io::Result<Option<Confirmed>> {
    let bytes = read(Path::new(CONFIRMED))?;
    let confirmed = bytes
        .map(|bytes| serde_json::from_slice(&bytes))
        .transpose();
    confirmed.map_err(|error| io::Error::other(format!("{CONFIRMED} is damaged: {error}")))
}

pub fn save_confirmed(confirmed: &Confirmed) -> io::Result<()> {
    write(Path::new(CONFIRMED), &serde_json::to_vec(confirmed)?)
}

pub fn confirmed_or_known(config: &Config) -> io::Result<Confirmed> {
    if let Some(confirmed) = confirmed()? {
        return Ok(confirmed);
    }
    let mut known = Confirmed::default();
    for id in owners(config) {
        match registry(id)? {
            Some(registry) => {
                let active = registry.active().iter();
                active.for_each(|passkey| known.add(PasskeyCode::of(passkey)));
            }
            None => known.add(id.into()),
        }
    }
    Ok(known)
}

pub fn confirm_known(config: &Config) -> io::Result<()> {
    if confirmed()?.is_some() {
        return Ok(());
    }
    save_confirmed(&confirmed_or_known(config)?)
}
