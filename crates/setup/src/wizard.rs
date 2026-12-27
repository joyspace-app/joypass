use std::fs;
use std::time::{Duration, Instant};

use joypass_client::Service;
use joypass_core::{JoyPassId, PasskeyCode};

use crate::accounts::{Account, available};
use crate::facts::Facts;
use crate::files::{self, Plan, password_was_on, write_plan};
use crate::link::Link;
use crate::options::Options;
use crate::passkeys::{self, Decision};
use crate::screen::{Key, Screen, View};
use crate::text::{DETAILS, consent, head, lines};
use crate::{Failure, Result};

pub const LONG: Duration = Duration::from_secs(3600);
const TICK: Duration = Duration::from_millis(200);
const NEEDS_TERMINAL: &str = "\
JoyPass setup needs an interactive terminal.
Without one, use: sudo joypass --owner JOYPASS_ID --users NAMES --yes";

const NO_NEW_PASSKEYS: &str = "
No new passkey is waiting. If you added one, sign in to this server with your \
old passkey first, then run sudo joypass again.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Agreed,
    Canceled,
    Shown,
}

fn server_name(options: &Options) -> Result<String> {
    let name = match &options.server_name {
        Some(name) => name.clone(),
        None => fs::read_to_string("/proc/sys/kernel/hostname")?,
    };
    let name = name.trim();
    let plain = name.bytes().all(|c| c.is_ascii_graphic());
    if name.is_empty() || name.len() > 64 || !plain {
        return Err("Set a server name with --server-name, up to 64 letters and digits.".into());
    }
    Ok(name.to_owned())
}

fn read(screen: &mut Screen, head: &[String], body: &[String], allow_files: bool) -> Result<Key> {
    let foot = if allow_files {
        "F: files and values   Esc: back"
    } else {
        "Esc: back"
    };
    let mut top = 0;
    loop {
        let view = View {
            head: head.to_vec(),
            body: body.to_vec(),
            foot,
        };
        screen.show(&view, top)?;
        match screen.key(LONG) {
            Some(Key::Up) => top = top.saturating_sub(1),
            Some(Key::Down) => top = (top + 1).min(body.len().saturating_sub(1)),
            Some(Key::Escape | Key::Enter | Key::Letter('q')) => return Ok(Key::Escape),
            Some(Key::Letter('f')) if allow_files => return Ok(Key::Letter('f')),
            Some(Key::Closed) => return Ok(Key::Closed),
            _ => {}
        }
    }
}

fn ask_consent(
    screen: &mut Screen,
    head: &[String],
    body: &[String],
    foot: &str,
    facts: Option<&Facts>,
) -> Result<bool> {
    let mut top = 0;
    loop {
        let view = View {
            head: head.to_vec(),
            body: body.to_vec(),
            foot,
        };
        screen.show(&view, top)?;
        match screen.key(LONG) {
            Some(Key::Letter('y')) => return Ok(true),
            Some(Key::Escape | Key::Closed) => return Ok(false),
            Some(Key::Up) => top = top.saturating_sub(1),
            Some(Key::Down) => top = (top + 1).min(body.len().saturating_sub(1)),
            Some(Key::Letter('d')) => {
                let Some(facts) = facts else { continue };
                loop {
                    match read(screen, head, &lines(DETAILS), true)? {
                        Key::Letter('f') => {
                            if read(screen, head, &files::changes(facts), false)? == Key::Closed {
                                return Ok(false);
                            }
                        }
                        Key::Closed => return Ok(false),
                        _ => break,
                    }
                }
            }
            _ => {}
        }
    }
}

fn wait_for_passkey(
    screen: &mut Screen,
    head: &[String],
    server_name: &str,
    service: Option<Service>,
) -> Result<Option<(JoyPassId, PasskeyCode)>> {
    let mut link = Link::create(server_name, service)?;
    let started = Instant::now();
    let body = vec![
        "Open this link to connect the server:".to_owned(),
        link.address.clone(),
        String::new(),
        "Waiting for your passkey...".to_owned(),
    ];
    let view = View {
        head: head.to_vec(),
        body,
        foot: "Esc: cancel",
    };
    screen.show(&view, 0)?;
    loop {
        if matches!(screen.key(TICK), Some(Key::Escape | Key::Closed)) {
            return Ok(None);
        }
        if let Some(answer) = link.answer() {
            return Ok(Some(answer));
        }
        if link.has_expired(started) {
            return Err("The link expired. Run sudo joypass to get a new one.".into());
        }
    }
}

fn row(account: &Account, chosen: bool, focused: bool) -> String {
    let pointer = if focused { '>' } else { ' ' };
    let mark = if chosen { 'x' } else { ' ' };
    let note = if account.is_current {
        "signed in now"
    } else if account.only_password && !chosen {
        "password only, will lose SSH access"
    } else {
        ""
    };
    let row = format!("{pointer} [{mark}] {:<12} {note}", account.name);
    row.trim_end().to_owned()
}

fn choose(
    screen: &mut Screen,
    head: &[String],
    id: JoyPassId,
    accounts: &[Account],
) -> Result<Option<Vec<String>>> {
    let mut chosen: Vec<bool> = accounts
        .iter()
        .map(|account| account.is_current || accounts.len() == 1)
        .collect();
    let mut focus = 0;
    let mut head = head.to_vec();
    head.push(format!("Connected: {id}"));
    head.push(String::new());
    head.push("Who can sign in over SSH?".to_owned());
    loop {
        let any = chosen.contains(&true);
        let rows = accounts.iter().zip(&chosen).enumerate();
        let view = View {
            head: head.clone(),
            body: rows
                .map(|(index, (account, chosen))| row(account, *chosen, index == focus))
                .collect(),
            foot: if any {
                "Enter: apply   Space: select   Esc: cancel"
            } else {
                "Space: select   Esc: cancel"
            },
        };
        screen.show(&view, focus)?;
        match screen.key(LONG) {
            Some(Key::Up) => focus = focus.saturating_sub(1),
            Some(Key::Down) => focus = (focus + 1).min(accounts.len().saturating_sub(1)),
            Some(Key::Space) => {
                if let Some(chosen) = chosen.get_mut(focus) {
                    *chosen = !*chosen;
                }
            }
            Some(Key::Enter) if any => {
                let selected = accounts.iter().zip(&chosen).filter(|(_, chosen)| **chosen);
                return Ok(Some(selected.map(|(a, _)| a.name.clone()).collect()));
            }
            Some(Key::Escape | Key::Closed) => return Ok(None),
            _ => {}
        }
    }
}

pub fn install(facts: &Facts, options: &Options) -> Result<Outcome> {
    if !facts.ssh.is_on("usepam") {
        return Err("SSH on this server does not use PAM, and JoyPass needs it.".into());
    }
    let server_name = server_name(options)?;
    if options.dry_run {
        println!("{}\n", head(&server_name).join("\n"));
        println!("{}", files::changes(facts).join("\n"));
        println!("\nThis was a preview. Nothing was changed.");
        return Ok(Outcome::Shown);
    }
    let service = files::service_address()?;
    let delivery_key = files::delivery_key()?;
    let accounts = available(facts);
    if accounts.is_empty() {
        return Err("No account on this server may sign in with JoyPass over SSH.".into());
    }
    for user in &options.users {
        if accounts.iter().all(|account| account.name != *user) {
            return Err(format!("The SSH settings do not let {user} sign in with JoyPass.").into());
        }
    }
    let given = |id: JoyPassId| match options.passkeys.as_slice() {
        [] => vec![id.into()],
        passkeys => passkeys.to_vec(),
    };
    let mut removed = options.removed.clone();
    let (id, passkeys, users) =
        if let (Some(id), true, false) = (options.owner, options.yes, options.users.is_empty()) {
            (id, given(id), options.users.clone())
        } else if options.yes {
            return Err("--yes needs --owner and --users.".into());
        } else {
            let mut screen = Screen::open().ok_or_else(|| Failure::from(NEEDS_TERMINAL))?;
            let mut body = consent(facts);
            if files::is_installed() {
                match passkeys::confirm(&mut screen, &server_name)? {
                    Decision::Nothing => body.extend(lines(NO_NEW_PASSKEYS)),
                    Decision::Canceled => return Ok(Outcome::Canceled),
                    Decision::Confirmed(codes) => {
                        drop(screen);
                        for code in codes {
                            println!(
                                "Confirmed: {}. It can sign in to this server now.",
                                code.short()
                            );
                        }
                        return Ok(Outcome::Shown);
                    }
                }
            }
            let head = head(&server_name);
            let foot = "Y: agree and start   D: details and risks   Esc: cancel";
            if !ask_consent(&mut screen, &head, &body, foot, Some(facts))? {
                return Ok(Outcome::Canceled);
            }
            screen.next_page()?;
            let (id, passkeys) = match options.owner {
                Some(id) => (id, given(id)),
                None => match wait_for_passkey(
                    &mut screen,
                    &head,
                    &server_name,
                    service
                        .as_ref()
                        .map(|address| Service::new(address, &delivery_key)),
                )? {
                    Some((id, code)) => (id, vec![code]),
                    None => return Ok(Outcome::Canceled),
                },
            };
            screen.next_page()?;
            let users = if options.users.is_empty() {
                match choose(&mut screen, &head, id, &accounts)? {
                    Some(users) => users,
                    None => return Ok(Outcome::Canceled),
                }
            } else {
                options.users.clone()
            };
            if let Some(config) = files::config()?
                && !passkeys::replace(&mut screen, &server_name, &config, id, &users, &mut removed)?
            {
                return Ok(Outcome::Canceled);
            }
            (id, passkeys, users)
        };
    if removed.contains(&id) {
        return Err("--remove-owner needs another JoyPass ID than the one you connect.".into());
    }
    let plan = Plan {
        id,
        passkeys,
        removed,
        users,
        server_name,
        places: facts.waiting_places(),
        service,
        delivery_key,
    };
    write_plan(&facts.directory, &plan)?;
    Ok(Outcome::Agreed)
}

pub fn remove(options: &Options) -> Result<Outcome> {
    if options.yes {
        return Ok(Outcome::Agreed);
    }
    let mut screen = Screen::open().ok_or("Without an interactive terminal, add --yes.")?;
    let mut body = lines("This will:\n  - turn off JoyPass sign-in");
    if password_was_on() {
        body.push("  - turn SSH password sign-in back on".to_owned());
    }
    body.push("  - keep your SSH keys working".to_owned());
    let head = head(&server_name(options)?);
    let foot = "Y: remove   Esc: cancel";
    if ask_consent(&mut screen, &head, &body, foot, None)? {
        Ok(Outcome::Agreed)
    } else {
        Ok(Outcome::Canceled)
    }
}

pub fn done(plan: &Plan) -> Result<()> {
    let users = plan.users.join(",");
    let first = plan.users.first().map_or("", String::as_str);
    let mut passkeys = String::new();
    if plan.passkeys != [plan.id.into()] {
        for code in &plan.passkeys {
            passkeys.push_str(&format!(" --passkey {code}"));
        }
    }
    for id in &plan.removed {
        println!("Removed: {id}. It cannot sign in to this server anymore.");
        passkeys.push_str(&format!(" --remove-owner {id}"));
    }
    println!(
        "Done. Try it in a new window: ssh {first}@{}\n\nFor your other servers:\nsudo joypass --owner {}{passkeys} --users {users} --yes",
        plan.server_name, plan.id
    );
    passkeys::report(plan.id, &plan.passkeys)
}
