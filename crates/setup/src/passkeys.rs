use std::fs;

use joypass_core::{Config, Confirmed, JoyPassId, Passkey, PasskeyCode, Registry};
use joypass_state::{confirmed_or_known, owners, registry, save_confirmed};

use crate::Result;
use crate::files;
use crate::screen::{Key, Screen, View};
use crate::text::head;

const FOOT: &str = "Y: confirm   N: not now   Esc: cancel";

pub enum Decision {
    Nothing,
    Canceled,
    Confirmed(Vec<Added>),
}

pub struct Added {
    pub id: JoyPassId,
    pub passkeys: Vec<PasskeyCode>,
}

fn codes(passkeys: &[&Passkey]) -> Vec<PasskeyCode> {
    let codes = passkeys.iter().map(|passkey| PasskeyCode::of(passkey));
    codes.collect()
}

fn load() -> Result<(Confirmed, Vec<Registry>)> {
    let config: Config = serde_json::from_slice(&fs::read(Config::PATH)?)?;
    let mut lists = Vec::new();
    for id in owners(&config) {
        lists.extend(registry(id)?);
    }
    Ok((confirmed_or_known(&config)?, lists))
}

fn question(
    server_name: &str,
    id: JoyPassId,
    code: PasskeyCode,
    old: &[PasskeyCode],
) -> View<'static> {
    let mut body = vec![
        "A new passkey wants to sign in to this server.".to_owned(),
        String::new(),
        format!("Code: {}", code.short()),
        format!("JoyPass ID: {id}"),
        String::new(),
        "Compare the code on pass.joyspace.app: My JoyPass, Passkeys.".to_owned(),
        "Confirm only a passkey you added yourself.".to_owned(),
    ];
    if !old.is_empty() {
        let old: Vec<_> = old.iter().map(PasskeyCode::short).collect();
        body.push(String::new());
        body.push(format!(
            "This also stops removed passkeys: {}",
            old.join(", ")
        ));
    }
    View {
        head: head(server_name),
        body,
        foot: FOOT,
    }
}

fn ask(screen: &mut Screen, view: &View) -> Result<Option<bool>> {
    let mut top = 0;
    loop {
        screen.show(view, top)?;
        match screen.key(crate::wizard::LONG) {
            Some(Key::Letter('y')) => return Ok(Some(true)),
            Some(Key::Letter('n')) => return Ok(Some(false)),
            Some(Key::Escape | Key::Closed) => return Ok(None),
            Some(Key::Up) => top = top.saturating_sub(1),
            Some(Key::Down) => top = (top + 1).min(view.body.len().saturating_sub(1)),
            _ => {}
        }
    }
}

pub fn confirm(screen: &mut Screen, server_name: &str) -> Result<Decision> {
    let (mut confirmed, lists) = load()?;
    let mut added = Vec::new();
    let mut was_asked = false;
    for registry in &lists {
        let mut passkeys = Vec::new();
        for code in codes(&confirmed.waiting(registry)) {
            let old = codes(&confirmed.disputed(registry));
            let view = question(server_name, registry.id(), code, &old);
            was_asked = true;
            match ask(screen, &view)? {
                Some(true) => {
                    confirmed.accept_removals(registry);
                    confirmed.add(code);
                    passkeys.push(code);
                }
                Some(false) => {}
                None => return Ok(Decision::Canceled),
            }
        }
        if !passkeys.is_empty() {
            let id = registry.id();
            added.push(Added { id, passkeys });
        }
    }
    if added.is_empty() {
        if was_asked {
            screen.next_page()?;
        }
        return Ok(Decision::Nothing);
    }
    save_confirmed(&confirmed)?;
    Ok(Decision::Confirmed(added))
}

pub fn announce(added: &[Added]) {
    for code in added.iter().flat_map(|one| &one.passkeys) {
        println!(
            "Confirmed: {}. It can sign in to this server now.",
            code.short()
        );
    }
    for one in added {
        let codes = one.passkeys.iter().map(|code| format!(" --passkey {code}"));
        println!(
            "\nFor your other servers with JoyPass:\nsudo joypass --owner {}{} --yes",
            one.id,
            codes.collect::<String>()
        );
    }
}

pub fn accept(id: JoyPassId, passkeys: &[PasskeyCode]) -> Result<()> {
    let config =
        files::config()?.filter(|config| files::is_installed() && owners(config).contains(&id));
    let config =
        config.ok_or("This JoyPass ID is not connected on this server yet. Add --users.")?;
    let mut confirmed = confirmed_or_known(&config)?;
    passkeys.iter().for_each(|code| confirmed.add(*code));
    save_confirmed(&confirmed)?;
    for code in passkeys {
        println!("Confirmed: {}.", code.short());
    }
    report(id, passkeys)
}

struct Other {
    id: JoyPassId,
    accounts: Vec<String>,
    stays: bool,
}

fn others_view(
    server_name: &str,
    config: &Config,
    others: &[Other],
    users: &[String],
    removed: &[JoyPassId],
    focus: usize,
) -> View<'static> {
    let mut head = head(server_name);
    head.push("Who else can sign in to this server?".to_owned());
    head.push("Clear the mark if a passkey is lost or no longer used.".to_owned());
    let mut body = Vec::new();
    for (index, other) in others.iter().enumerate() {
        let pointer = if index == focus { '>' } else { ' ' };
        let mark = if other.stays { 'x' } else { ' ' };
        let accounts = other.accounts.join(", ");
        body.push(format!("{pointer} [{mark}] {}  {accounts}", other.id));
    }
    let is_out = |id: &JoyPassId| {
        let is_cleared = |other: &Other| other.id == *id && !other.stays;
        removed.contains(id) || others.iter().any(is_cleared)
    };
    let closed = config
        .users
        .iter()
        .filter(|(name, ids)| !users.contains(name) && !ids.is_empty() && ids.iter().all(is_out));
    let closed: Vec<&str> = closed.map(|(name, _)| name.as_str()).collect();
    if !closed.is_empty() {
        body.push(String::new());
        body.push(format!("No passkey will open: {}", closed.join(", ")));
    }
    let foot = if others.iter().all(|other| other.stays) {
        "Enter: keep all   Space: remove or keep   Esc: cancel"
    } else {
        "Enter: remove without a mark   Space: remove or keep   Esc: cancel"
    };
    View { head, body, foot }
}

pub fn replace(
    screen: &mut Screen,
    server_name: &str,
    config: &Config,
    new: JoyPassId,
    users: &[String],
    removed: &mut Vec<JoyPassId>,
) -> Result<bool> {
    let known = owners(config);
    if known.contains(&new) {
        return Ok(true);
    }
    let left = known.into_iter().filter(|id| !removed.contains(id));
    let mut others: Vec<Other> = left
        .map(|id| {
            let opened = config.users.iter().filter(|(_, ids)| ids.contains(&id));
            Other {
                id,
                accounts: opened.map(|(name, _)| name.clone()).collect(),
                stays: true,
            }
        })
        .collect();
    if others.is_empty() {
        return Ok(true);
    }
    screen.next_page()?;
    let mut focus = 0;
    loop {
        let view = others_view(server_name, config, &others, users, removed, focus);
        screen.show(&view, focus)?;
        match screen.key(crate::wizard::LONG) {
            Some(Key::Up) => focus = focus.saturating_sub(1),
            Some(Key::Down) => focus = (focus + 1).min(others.len().saturating_sub(1)),
            Some(Key::Space) => {
                if let Some(other) = others.get_mut(focus) {
                    other.stays = !other.stays;
                }
            }
            Some(Key::Enter) => {
                let cleared = others.iter().filter(|other| !other.stays);
                removed.extend(cleared.map(|other| other.id));
                return Ok(true);
            }
            Some(Key::Escape | Key::Closed) => return Ok(false),
            _ => {}
        }
    }
}

pub fn report(id: JoyPassId, asked: &[PasskeyCode]) -> Result<()> {
    let Some(list) = registry(id)? else {
        return Ok(());
    };
    for code in asked {
        let is_code = |passkey: &&Passkey| PasskeyCode::of(passkey) == *code;
        if list.active().iter().any(|one| is_code(&one)) {
            continue;
        }
        if list.known().iter().any(|one| is_code(&one)) {
            println!("Passkey {} was removed and cannot sign in.", code.short());
        } else {
            println!(
                "This server has not seen passkey {} yet. If it cannot sign in, check the code.",
                code.short()
            );
        }
    }
    Ok(())
}
