use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::Result;

#[derive(Debug, Default)]
pub struct Settings(HashMap<String, Vec<String>>);

impl Settings {
    fn parse(text: &str) -> Self {
        let mut settings: HashMap<String, Vec<String>> = HashMap::new();
        for line in text.lines() {
            if let Some((name, value)) = line.split_once(' ') {
                let values = settings.entry(name.to_ascii_lowercase()).or_default();
                values.push(value.trim().to_owned());
            }
        }
        Self(settings)
    }

    pub fn all(&self, name: &str) -> &[String] {
        self.0.get(name).map_or(&[], Vec::as_slice)
    }

    pub fn get(&self, name: &str) -> &str {
        self.all(name).first().map_or("", String::as_str)
    }

    pub fn is_on(&self, name: &str) -> bool {
        self.get(name) == "yes"
    }
}

#[derive(Debug)]
pub struct Entry {
    pub name: String,
    pub uid: u32,
    pub home: PathBuf,
    pub shell: String,
}

#[derive(Debug)]
pub struct Facts {
    pub directory: PathBuf,
    pub ssh: Settings,
    pub entries: Vec<Entry>,
    pub current_user: String,
    passwords: HashMap<String, String>,
}

fn is_safe_name(name: &str) -> bool {
    !name.starts_with(['-', '.'])
        && !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-@".contains(&c))
}

fn parse_entry(line: &str) -> Option<Entry> {
    let mut fields = line.split(':');
    let name = fields.next().filter(|name| is_safe_name(name))?.to_owned();
    let uid = fields.nth(1)?.parse().ok()?;
    let home = fields.nth(2)?.into();
    let shell = fields.next()?.to_owned();
    Some(Entry {
        name,
        uid,
        home,
        shell,
    })
}

impl Facts {
    pub fn load(directory: &str) -> Result<Self> {
        let directory = PathBuf::from(directory);
        let read = |name: &str| fs::read_to_string(directory.join(name)).unwrap_or_default();
        let mut entries: Vec<Entry> = Vec::new();
        for entry in read("passwd").lines().filter_map(parse_entry) {
            if entries.iter().all(|known| known.name != entry.name) {
                entries.push(entry);
            }
        }
        let passwords = read("shadow")
            .lines()
            .filter_map(|line| {
                let mut fields = line.split(':');
                Some((fields.next()?.to_owned(), fields.next()?.to_owned()))
            })
            .collect();
        let session = read("session");
        let current_user = session.split_whitespace().nth(1).unwrap_or_default();
        Ok(Self {
            ssh: Settings::parse(&read("sshd")),
            entries,
            current_user: current_user.to_owned(),
            passwords,
            directory,
        })
    }

    pub fn ssh_for(&self, user: &str) -> Settings {
        let text = fs::read_to_string(self.directory.join("users").join(user));
        Settings::parse(&text.unwrap_or_default())
    }

    pub fn groups_of(&self, user: &str) -> Vec<String> {
        let text = fs::read_to_string(self.directory.join("groups").join(user));
        let text = text.unwrap_or_default();
        text.split_whitespace().map(str::to_owned).collect()
    }

    pub fn has_password(&self, user: &str) -> bool {
        self.passwords
            .get(user)
            .is_some_and(|hash| !hash.is_empty() && !hash.starts_with(['!', '*']))
    }

    pub fn password_sign_in_is_on(&self) -> bool {
        self.ssh.is_on("passwordauthentication")
            || accounts_with_passwords(self, "passwordauthentication")
    }

    pub fn waiting_places(&self) -> usize {
        let start = self.ssh.get("maxstartups").split(':').next();
        let start = start.and_then(|start| start.parse::<usize>().ok());
        (start.unwrap_or(10) * 6 / 10).clamp(1, 60)
    }

    pub fn interactive_sign_in_is_on(&self) -> bool {
        self.ssh.is_on("kbdinteractiveauthentication")
    }
}

fn accounts_with_passwords(facts: &Facts, setting: &str) -> bool {
    let known = |entry: &&Entry| {
        Path::new(&facts.directory)
            .join("users")
            .join(&entry.name)
            .exists()
    };
    let mut entries = facts.entries.iter().filter(known);
    entries.any(|entry| facts.ssh_for(&entry.name).is_on(setting))
}
