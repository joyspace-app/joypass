use std::fs;
use std::process;

const NO_ADDRESS: &str = "127.0.0.1";

fn parent(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, fields) = stat.rsplit_once(')')?;
    fields.split_ascii_whitespace().nth(1)?.parse().ok()
}

pub fn processes() -> Vec<u32> {
    let mut found = vec![process::id()];
    while let Some(next) = found.last().and_then(|pid| parent(*pid)) {
        if next == 0 {
            break;
        }
        found.push(next);
    }
    found
}

fn variable(pid: u32, name: &str) -> Option<String> {
    let environment = fs::read(format!("/proc/{pid}/environ")).ok()?;
    environment.split(|c| *c == 0).find_map(|entry| {
        let (key, value) = std::str::from_utf8(entry).ok()?.split_once('=')?;
        (key == name).then(|| value.to_owned())
    })
}

pub fn current() -> String {
    let mut address = None;
    let mut user = None;
    let mut pid = process::id();
    while pid > 1 {
        user = user.or_else(|| variable(pid, "SUDO_USER"));
        address = address.or_else(|| {
            let connection = variable(pid, "SSH_CONNECTION")?;
            user = user.take().or_else(|| variable(pid, "USER"));
            connection.split(' ').next().map(str::to_owned)
        });
        let Some(next) = parent(pid) else { break };
        pid = next;
    }
    let user = user.unwrap_or_default();
    let address = address.unwrap_or_else(|| NO_ADDRESS.to_owned());
    format!("{address} {user}")
}
