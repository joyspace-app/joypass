use std::fs;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

pub const SOCKET: &str = "/run/joypass/agent.sock";
pub const MAX_REQUEST: u64 = 4096;
pub const ALLOW: u8 = b'A';
pub const DENY: u8 = b'D';

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Connection {
    pid: u32,
    started: u64,
}

impl Connection {
    pub fn of_process(pid: u32) -> Option<Self> {
        let stat = fs::read(format!("/proc/{pid}/stat")).ok()?;
        let stat = String::from_utf8_lossy(&stat);
        let (_, fields) = stat.rsplit_once(')')?;
        let started = fields.split_ascii_whitespace().nth(19)?.parse().ok()?;
        Some(Self { pid, started })
    }

    pub fn is_open(&self) -> bool {
        Self::of_process(self.pid) == Some(*self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Ping,
    Authenticate {
        connection: Connection,
        user: String,
        source: IpAddr,
    },
    OpenSession {
        connection: Connection,
        user: String,
    },
}
