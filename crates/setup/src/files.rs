use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, fchown};
use std::path::Path;

use joypass_core::{Config, DeliveryKey, JoyPassId, PasskeyCode};
use joypass_state::{confirmed_or_known, create_directory, list_path, registry, save_confirmed};
use serde::{Deserialize, Serialize};

use crate::Result;
use crate::facts::Facts;

const STATE: &str = "/var/lib/joypass/install.json";
const CONFIG_DIRECTORY: &str = "/etc/joypass";
const SERVICE: &str = "/usr/share/joypass/service";
const PAM: &str = "/etc/pam.d/sshd";
const SSH_MAIN: &str = "/etc/ssh/sshd_config";
const SSH_SEPARATE: &str = "/etc/ssh/sshd_config.d/00-joypass.conf";
const BLOCK_START: &str = "# JoyPass start";
const BLOCK_END: &str = "# JoyPass end";
const PAM_MODULE: &str = "pam_joypass.so";
const PAM_LINES: [&str; 2] = [
    "auth [success=done ignore=ignore default=die] pam_joypass.so",
    "session required pam_joypass.so",
];

#[derive(Debug, Serialize, Deserialize)]
pub struct Plan {
    pub id: JoyPassId,
    pub passkeys: Vec<PasskeyCode>,
    pub removed: Vec<JoyPassId>,
    pub users: Vec<String>,
    pub server_name: String,
    pub places: usize,
    pub service: Option<String>,
    pub delivery_key: DeliveryKey,
}

#[derive(Debug, Serialize, Deserialize)]
struct State {
    finished: bool,
    password_was_on: bool,
}

pub fn write_plan(directory: &Path, plan: &Plan) -> Result<()> {
    Ok(fs::write(
        directory.join("plan.json"),
        serde_json::to_vec(plan)?,
    )?)
}

pub fn read_plan(directory: &Path) -> Result<Plan> {
    Ok(serde_json::from_slice(&fs::read(
        directory.join("plan.json"),
    )?)?)
}

fn replace(path: &Path, content: &[u8], new_mode: u32) -> Result<()> {
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    let directory = path.parent().ok_or("a file needs a directory")?;
    let name = path.file_name().ok_or("a file needs a name")?;
    let draft = directory.join(format!(".{}.joypass", name.to_string_lossy()));
    remove(&draft)?;
    let old = fs::metadata(&path).ok();
    let mode = old.as_ref().map_or(new_mode, |old| old.mode() & 0o7777);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&draft)?;
    if let Some(old) = old {
        fchown(&file, Some(old.uid()), Some(old.gid()))?;
    }
    file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(&draft, &path)?;
    Ok(File::open(directory)?.sync_all()?)
}

fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

fn state() -> Option<State> {
    serde_json::from_slice(&fs::read(STATE).ok()?).ok()
}

pub fn is_installed() -> bool {
    state().is_some_and(|state| state.finished)
}

pub fn is_unfinished() -> bool {
    Path::new(STATE).exists() && !is_installed()
}

pub fn password_was_on() -> bool {
    state().is_some_and(|state| state.password_was_on)
}

fn save_state(state: &State) -> Result<()> {
    create_directory()?;
    replace(Path::new(STATE), &serde_json::to_vec(state)?, 0o600)
}

pub fn begin(facts: &Facts) -> Result<()> {
    save_state(&State {
        finished: false,
        password_was_on: facts.password_sign_in_is_on(),
    })
}

pub fn finish() -> Result<()> {
    save_state(&State {
        finished: true,
        password_was_on: password_was_on(),
    })
}

pub fn service_address() -> Result<Option<String>> {
    let text = fs::read_to_string(SERVICE).map_err(|_| format!("{SERVICE} is missing"))?;
    match text.trim() {
        "local" => Ok(None),
        address if address.starts_with("https://") => Ok(Some(address.to_owned())),
        _ => Err(format!("{SERVICE} has no https address").into()),
    }
}

pub fn delivery_key() -> Result<DeliveryKey> {
    let config = fs::read(Config::PATH).ok();
    let config = config.and_then(|bytes| serde_json::from_slice::<Config>(&bytes).ok());
    match config.and_then(|config| config.delivery_key) {
        Some(key) => Ok(key),
        None => Ok(DeliveryKey::generate()?),
    }
}

pub fn config() -> Result<Option<Config>> {
    match fs::read(Config::PATH) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub fn write_config(directory: &Path) -> Result<()> {
    let plan = read_plan(directory)?;
    let path = Path::new(Config::PATH);
    let mut config = match config()? {
        Some(config) => config,
        None => {
            let mut server_id = [0; 32];
            getrandom::fill(&mut server_id)
                .map_err(|_| "the system random generator is unavailable")?;
            Config {
                server_id,
                server_name: String::new(),
                users: BTreeMap::new(),
                continue_seconds: None,
                passkey_seconds: None,
                waiting_places: None,
                service: None,
                delivery_key: None,
            }
        }
    };
    let mut confirmed = confirmed_or_known(&config)?;
    for id in &plan.removed {
        confirmed.forget((*id).into());
        if let Some(registry) = registry(*id)? {
            let known = registry.known().iter();
            known.for_each(|passkey| confirmed.forget(PasskeyCode::of(passkey)));
        }
    }
    plan.passkeys.iter().for_each(|code| confirmed.add(*code));
    create_directory()?;
    save_confirmed(&confirmed)?;
    config.server_name = plan.server_name;
    config.waiting_places = Some(plan.places);
    config.service = plan.service;
    config.delivery_key = Some(plan.delivery_key);
    for user in plan.users {
        let owners = config.users.entry(user).or_default();
        if !owners.contains(&plan.id) {
            owners.push(plan.id);
        }
    }
    config.users.retain(|_, owners| {
        owners.retain(|id| !plan.removed.contains(id));
        !owners.is_empty()
    });
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(CONFIG_DIRECTORY)?;
    replace(path, &serde_json::to_vec_pretty(&config)?, 0o600)?;
    plan.removed
        .iter()
        .try_for_each(|id| remove(&list_path(*id)))
}

pub fn ssh_lines(facts: &Facts) -> Vec<&'static str> {
    let mut lines = vec![
        "PasswordAuthentication no",
        "KbdInteractiveAuthentication yes",
    ];
    if !facts.ssh.get("challengeresponseauthentication").is_empty() {
        lines.push("ChallengeResponseAuthentication yes");
    }
    lines
}

pub fn write_ssh_separate(facts: &Facts) -> Result<()> {
    let path = Path::new(SSH_SEPARATE);
    if !path.parent().is_some_and(Path::is_dir) {
        return Ok(());
    }
    let text = format!("{}\n", ssh_lines(facts).join("\n"));
    replace(path, text.as_bytes(), 0o600)
}

pub fn write_ssh_main(facts: &Facts) -> Result<()> {
    undo_ssh()?;
    let old = fs::read(SSH_MAIN)?;
    let block = format!(
        "{BLOCK_START}\n{}\n{BLOCK_END}\n",
        ssh_lines(facts).join("\n")
    );
    replace(
        Path::new(SSH_MAIN),
        &[block.as_bytes(), &old].concat(),
        0o600,
    )
}

fn without_block(text: &[u8]) -> Option<Vec<u8>> {
    let mut inside = false;
    let mut found = false;
    let mut kept = Vec::with_capacity(text.len());
    for line in text.split_inclusive(|c| *c == b'\n') {
        if line.trim_ascii() == BLOCK_START.as_bytes() {
            inside = true;
            found = true;
        } else if inside && line.trim_ascii() == BLOCK_END.as_bytes() {
            inside = false;
        } else if !inside {
            kept.extend_from_slice(line);
        }
    }
    (found && !inside).then_some(kept)
}

pub fn undo_ssh() -> Result<()> {
    remove(Path::new(SSH_SEPARATE))?;
    if let Some(text) = without_block(&fs::read(SSH_MAIN)?) {
        replace(Path::new(SSH_MAIN), &text, 0o600)?;
    }
    Ok(())
}

fn with_module(text: &str) -> String {
    let is_note = |line: &&str| line.trim().is_empty() || line.trim_start().starts_with('#');
    let notes: usize = text
        .split_inclusive('\n')
        .take_while(is_note)
        .map(str::len)
        .sum();
    let (notes, rules) = text.split_at(notes);
    format!("{notes}{}\n{rules}", PAM_LINES.join("\n"))
}

fn without_module(text: &str) -> String {
    text.split_inclusive('\n')
        .filter(|line| !PAM_LINES.contains(&line.trim_end_matches('\n')))
        .collect()
}

pub fn write_pam() -> Result<()> {
    let text = without_module(&fs::read_to_string(PAM)?);
    if text.contains(PAM_MODULE) {
        return Err(format!("{PAM} already has another {PAM_MODULE} rule").into());
    }
    replace(Path::new(PAM), with_module(&text).as_bytes(), 0o644)
}

pub fn undo_pam() -> Result<()> {
    let text = fs::read_to_string(PAM)?;
    let clean = without_module(&text);
    if clean != text {
        replace(Path::new(PAM), clean.as_bytes(), 0o644)?;
    }
    Ok(())
}

pub fn forget() -> Result<()> {
    for directory in [CONFIG_DIRECTORY, joypass_state::DIRECTORY] {
        match fs::remove_dir_all(directory) {
            Err(error) if error.kind() != ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
    }
    Ok(())
}

pub fn changes(facts: &Facts) -> Vec<String> {
    let mut lines = vec![SSH_SEPARATE.to_owned()];
    let was = |name: &str| match facts.ssh.get(name) {
        "" => "not set".to_owned(),
        value => value.to_owned(),
    };
    for line in ssh_lines(facts) {
        if let Some((name, value)) = line.split_once(' ') {
            let old = was(&name.to_ascii_lowercase());
            lines.push(format!("  {name}: {old} -> {value}"));
        }
    }
    lines.push(format!(
        "  If these values do not take effect there, the same lines go to the top of {SSH_MAIN}."
    ));
    lines.push(String::new());
    lines.push(PAM.to_owned());
    lines.extend(PAM_LINES.iter().map(|line| format!("  new line: {line}")));
    lines.push(String::new());
    lines.push(format!(
        "{}: server name, accounts, JoyPass ID",
        Config::PATH
    ));
    lines.push(format!("{}: JoyPass state", joypass_state::DIRECTORY));
    lines.push("joypass-agent: new service, starts with the server".to_owned());
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_lines_are_removed_without_a_trace() {
        for text in [
            "#%PAM-1.0\n\nauth required pam_unix.so\nsession optional pam_motd.so\n",
            "auth required pam_unix.so",
            "# only a note\n",
            "",
        ] {
            let changed = with_module(text);
            assert_eq!(changed.matches(PAM_MODULE).count(), 2);
            assert_eq!(without_module(&changed), text);
        }
        assert!(with_module("#%PAM-1.0\nauth x\n").starts_with("#%PAM-1.0\nauth [success=done"));
    }

    #[test]
    fn broken_block_is_left_alone() {
        let block = format!("{BLOCK_START}\nA yes\n{BLOCK_END}\nB no");
        assert_eq!(without_block(block.as_bytes()), Some(b"B no".to_vec()));
        assert_eq!(without_block(b"B no\n"), None);
        let broken = format!("{BLOCK_START}\nA yes\nB no\n");
        assert_eq!(without_block(broken.as_bytes()), None);
    }
}
