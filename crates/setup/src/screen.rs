use std::env;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::termios::{OptionalActions, OutputModes, Termios, tcgetattr, tcgetwinsize, tcsetattr};

use crate::session::processes;

const SESSION_CHECK: Duration = Duration::from_secs(1);
const ESCAPE_PAUSE: Duration = Duration::from_millis(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Up,
    Down,
    Enter,
    Space,
    Escape,
    Letter(char),
    Closed,
}

pub struct View<'a> {
    pub head: Vec<String>,
    pub body: Vec<String>,
    pub foot: &'a str,
}

pub struct Screen {
    terminal: File,
    saved: Termios,
    drawn: usize,
    size: (usize, usize),
    session: Vec<u32>,
}

pub fn wrap(line: &str, width: usize) -> Vec<String> {
    let indent = line.len() - line.trim_start_matches([' ', '-', '>']).len();
    let has_mark = line.get(indent..).is_some_and(|text| text.starts_with('['));
    let indent = if has_mark { indent + 4 } else { indent };
    let (start, text) = line.split_at_checked(indent).unwrap_or(("", line));
    let mut lines = Vec::new();
    let mut current = start.to_owned();
    let mut empty = true;
    for word in text.split(' ') {
        if !empty && current.len() + 1 + word.len() > width {
            lines.push(std::mem::replace(&mut current, " ".repeat(indent)));
            empty = true;
        }
        if !empty {
            current.push(' ');
        }
        current.push_str(word);
        empty = false;
    }
    lines.push(current);
    lines
}

fn wrap_all(lines: &[String], width: usize) -> Vec<String> {
    lines.iter().flat_map(|line| wrap(line, width)).collect()
}

fn height(lines: &[String], width: usize) -> usize {
    lines
        .iter()
        .map(|line| line.len().div_ceil(width).max(1))
        .sum()
}

impl Screen {
    pub fn open() -> Option<Self> {
        if env::var("TERM").is_ok_and(|name| name == "dumb") {
            return None;
        }
        let terminal = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .ok()?;
        let saved = tcgetattr(&terminal).ok()?;
        let mut raw = saved.clone();
        raw.make_raw();
        raw.output_modes |= OutputModes::OPOST | OutputModes::ONLCR;
        tcsetattr(&terminal, OptionalActions::Flush, &raw).ok()?;
        Some(Self {
            terminal,
            saved,
            drawn: 0,
            size: (0, 0),
            session: processes(),
        })
    }

    fn measure(&self) -> (usize, usize) {
        match tcgetwinsize(&self.terminal) {
            Ok(size) if size.ws_col > 0 && size.ws_row > 0 => (
                usize::from(size.ws_col).max(20),
                usize::from(size.ws_row).max(6),
            ),
            _ => (80, 24),
        }
    }

    pub fn show(&mut self, view: &View, focus: usize) -> io::Result<usize> {
        let size = self.measure();
        let (width, rows) = size;
        let text_width = width.min(80) - 1;
        let head = wrap_all(&view.head, text_width);
        let foot = wrap(view.foot, text_width);
        let mut body = Vec::new();
        let mut focus_line = 0;
        for (index, line) in view.body.iter().enumerate() {
            if index == focus {
                focus_line = body.len();
            }
            body.extend(wrap(line, text_width));
        }
        let fixed = |head: &[String]| height(head, width) + height(&foot, width) + 2;
        let mut head = head;
        while !head.is_empty() && fixed(&head) + 3 > rows {
            head.remove(0);
        }
        let room = rows.saturating_sub(fixed(&head)).max(1);
        let mut lines = head.clone();
        if !head.is_empty() {
            lines.push(String::new());
        }
        let mut last = 0;
        if height(&body, width) <= room {
            lines.extend(body);
        } else {
            let visible = room.saturating_sub(1).max(1);
            last = body.len().saturating_sub(visible);
            let start = if view.body.len() > focus {
                focus_line.saturating_sub(visible / 2).min(last)
            } else {
                last
            };
            lines.extend(body.iter().skip(start).take(visible).cloned());
            let note = if start < last {
                "(more: arrow keys)"
            } else {
                "(end)"
            };
            lines.push(note.to_owned());
        }
        lines.push(String::new());
        lines.extend(foot);

        let mut output = String::new();
        if self.size != (0, 0) && self.size != size {
            output.push_str("\x1b[2J\x1b[H");
        } else if self.drawn > 1 {
            output.push_str(&format!("\x1b[{}A", self.drawn - 1));
        }
        output.push_str("\r\x1b[J");
        output.push_str(&lines.join("\n"));
        self.terminal.write_all(output.as_bytes())?;
        self.drawn = height(&lines, width);
        self.size = size;
        Ok(last)
    }

    pub fn next_page(&mut self) -> io::Result<()> {
        self.drawn = 0;
        self.terminal.write_all(b"\n\n")
    }

    fn has_input(&self, timeout: Duration) -> bool {
        let Ok(timeout) = Timespec::try_from(timeout) else {
            return false;
        };
        let mut terminal = [PollFd::new(&self.terminal, PollFlags::IN)];
        loop {
            match poll(&mut terminal, Some(&timeout)) {
                Ok(count) => return count > 0,
                Err(Errno::INTR) => {}
                Err(_) => return false,
            }
        }
    }

    fn byte(&mut self) -> Option<u8> {
        let mut byte = [0];
        self.terminal.read_exact(&mut byte).ok()?;
        Some(byte[0])
    }

    pub fn key(&mut self, timeout: Duration) -> Option<Key> {
        let end = Instant::now() + timeout;
        while !self.has_input(SESSION_CHECK.min(end.saturating_duration_since(Instant::now()))) {
            if processes() != self.session {
                return Some(Key::Closed);
            }
            if Instant::now() >= end {
                return None;
            }
        }
        Some(match self.byte() {
            None | Some(3 | 4) => Key::Closed,
            Some(b'\r' | b'\n') => Key::Enter,
            Some(b' ') => Key::Space,
            Some(27) => return self.escape(),
            Some(c) => Key::Letter(char::from(c).to_ascii_lowercase()),
        })
    }

    fn escape(&mut self) -> Option<Key> {
        if !self.has_input(ESCAPE_PAUSE) {
            return Some(Key::Escape);
        }
        if !matches!(self.byte(), Some(b'[' | b'O')) {
            return None;
        }
        while self.has_input(ESCAPE_PAUSE) {
            match self.byte() {
                Some(b'A') => return Some(Key::Up),
                Some(b'B') => return Some(Key::Down),
                Some(0x40..=0x7e) | None => return None,
                Some(_) => {}
            }
        }
        None
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = self.terminal.write_all(b"\n");
        let _ = tcsetattr(&self.terminal, OptionalActions::Flush, &self.saved);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_lines_keep_their_indent() {
        assert_eq!(
            wrap("  - turn off SSH password sign-in", 20),
            ["  - turn off SSH", "    password sign-in"]
        );
        assert_eq!(wrap("", 20), [""]);
        assert_eq!(
            wrap("> [ ] deploy password only", 20),
            ["> [ ] deploy", "      password only"]
        );
        assert_eq!(wrap("https://pass.joyspace.app/#abc", 20).len(), 1);
    }
}
