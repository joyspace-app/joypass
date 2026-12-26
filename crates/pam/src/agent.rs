use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use joypass_local::{ALLOW, Request, SOCKET};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;

use crate::client::Client;

const LONGEST_WAIT: Duration = Duration::from_secs(180);

pub fn ask(client: &Client, request: &Request) -> Option<()> {
    let mut agent = UnixStream::connect(SOCKET).ok()?;
    let mut message = serde_json::to_vec(request).ok()?;
    message.push(b'\n');
    agent.write_all(&message).ok()?;
    wait_for_answer(client, &agent)?;
    let mut answer = [0];
    agent.read_exact(&mut answer).ok()?;
    (answer == [ALLOW]).then_some(())
}

fn wait_for_answer(client: &Client, agent: &UnixStream) -> Option<()> {
    let deadline = Instant::now() + LONGEST_WAIT;
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        let timeout = Timespec::try_from(left).ok()?;
        let mut sockets = [
            PollFd::new(&client.socket, PollFlags::RDHUP),
            PollFd::new(agent, PollFlags::IN),
        ];
        match poll(&mut sockets, Some(&timeout)) {
            Ok(0) => return None,
            Ok(_) => {
                let [client, _] = &sockets;
                return client.revents().is_empty().then_some(());
            }
            Err(Errno::INTR) => {}
            Err(_) => return None,
        }
    }
}
