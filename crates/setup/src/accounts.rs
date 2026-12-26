use std::fs;
use std::path::PathBuf;

use crate::facts::{Entry, Facts, Settings};

const FIRST_PERSON_UID: u32 = 1000;
const NOBODY_UID: u32 = 65534;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub is_current: bool,
    pub only_password: bool,
}

fn has_login_shell(entry: &Entry) -> bool {
    let program = entry.shell.rsplit('/').next().unwrap_or_default();
    !entry.shell.is_empty()
        && !matches!(program, "nologin" | "false" | "sync" | "halt" | "shutdown")
}

fn is_person(entry: &Entry, current: &str) -> bool {
    let normal = entry.uid >= FIRST_PERSON_UID && entry.uid != NOBODY_UID;
    has_login_shell(entry) && (entry.uid == 0 || normal || entry.name == current)
}

pub fn candidates(facts: &Facts) -> Vec<&str> {
    let people = facts
        .entries
        .iter()
        .filter(|entry| is_person(entry, &facts.current_user));
    people.map(|entry| entry.name.as_str()).collect()
}

fn matches_pattern(pattern: &[u8], text: &[u8]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some((b'*', rest)) => {
            (0..=text.len()).any(|skip| text.get(skip..).is_some_and(|t| matches_pattern(rest, t)))
        }
        Some((expected, rest)) => text.split_first().is_some_and(|(c, left)| {
            (*expected == b'?' || expected == c) && matches_pattern(rest, left)
        }),
    }
}

fn listed(patterns: &[String], names: &[&str], with_host: bool) -> bool {
    let patterns = patterns.iter().flat_map(|line| line.split_whitespace());
    let mut found = false;
    for pattern in patterns {
        let (negative, pattern) = match pattern.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, pattern),
        };
        let user = match pattern.rsplit_once('@') {
            Some((user, _)) if with_host => user,
            Some(_) => continue,
            None => pattern,
        };
        if names
            .iter()
            .any(|name| matches_pattern(user.as_bytes(), name.as_bytes()))
        {
            if negative {
                return false;
            }
            found = true;
        }
    }
    found
}

fn sshd_allows(entry: &Entry, ssh: &Settings, groups: &[String]) -> bool {
    let name = [entry.name.as_str()];
    let groups: Vec<&str> = groups.iter().map(String::as_str).collect();
    let allowed = |setting: &str, names: &[&str]| {
        let patterns = ssh.all(setting);
        patterns.is_empty() || listed(patterns, names, true)
    };
    let methods = ssh.get("authenticationmethods");
    let interactive_is_enough = methods.is_empty()
        || methods.split_whitespace().any(|list| {
            matches!(
                list,
                "any" | "keyboard-interactive" | "keyboard-interactive:pam"
            )
        });
    (entry.uid != 0 || ssh.is_on("permitrootlogin"))
        && !listed(ssh.all("denyusers"), &name, false)
        && !listed(ssh.all("denygroups"), &groups, false)
        && allowed("allowusers", &name)
        && allowed("allowgroups", &groups)
        && interactive_is_enough
}

fn has_key(entry: &Entry, ssh: &Settings) -> bool {
    let set = |name: &str| !matches!(ssh.get(name), "" | "none");
    let files = ssh.get("authorizedkeysfile").split_whitespace();
    set("authorizedkeyscommand")
        || set("trustedusercakeys")
        || files.map(|file| key_file(entry, file)).any(|file| {
            fs::read_to_string(file).is_ok_and(|text| {
                text.lines()
                    .any(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
            })
        })
}

fn key_file(entry: &Entry, file: &str) -> PathBuf {
    let file = file
        .replace("%h", &entry.home.to_string_lossy())
        .replace("%u", &entry.name)
        .replace("%U", &entry.uid.to_string());
    entry.home.join(file)
}

pub fn available(facts: &Facts) -> Vec<Account> {
    let names = candidates(facts);
    let people = facts
        .entries
        .iter()
        .filter(|entry| names.contains(&entry.name.as_str()));
    let mut accounts: Vec<Account> = people
        .filter_map(|entry| {
            let ssh = facts.ssh_for(&entry.name);
            let groups = facts.groups_of(&entry.name);
            sshd_allows(entry, &ssh, &groups).then(|| Account {
                name: entry.name.clone(),
                is_current: entry.name == facts.current_user,
                only_password: ssh.is_on("passwordauthentication")
                    && facts.has_password(&entry.name)
                    && !has_key(entry, &ssh),
            })
        })
        .collect();
    accounts.sort_by_key(|account| !account.is_current);
    accounts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &[&str]) -> Vec<String> {
        text.iter().map(|line| (*line).to_owned()).collect()
    }

    #[test]
    fn patterns_follow_sshd_rules() {
        assert!(listed(&lines(&["capybara deploy"]), &["capybara"], true));
        assert!(listed(&lines(&["capy*"]), &["capybara"], true));
        assert!(listed(&lines(&["capybar?"]), &["capybara"], true));
        assert!(!listed(&lines(&["capybar?"]), &["capybar"], true));
        assert!(!listed(&lines(&["*", "!capybara"]), &["capybara"], true));
        assert!(listed(&lines(&["capybara@10.0.0.*"]), &["capybara"], true));
        assert!(!listed(
            &lines(&["capybara@10.0.0.*"]),
            &["capybara"],
            false
        ));
    }
}
