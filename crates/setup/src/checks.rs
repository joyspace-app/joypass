use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::Duration;

use joypass_local::{ALLOW, Request, SOCKET};

use crate::Result;
use crate::accounts::candidates;
use crate::facts::Facts;
use crate::files::Plan;

const ATTEMPTS: usize = 25;
const PAUSE: Duration = Duration::from_millis(200);
const TIMEOUT: Duration = Duration::from_secs(2);

pub fn settings(facts: &Facts, plan: &Plan) -> Result<()> {
    if !facts.ssh.is_on("usepam") {
        return Err("SSH on this server does not use PAM, and JoyPass needs it.".into());
    }
    for name in candidates(facts) {
        let ssh = facts.ssh_for(name);
        if ssh.is_on("passwordauthentication") {
            return Err(format!("Another SSH rule keeps password sign-in on for {name}.").into());
        }
        if plan.users.iter().any(|user| user == name) && !ssh.is_on("kbdinteractiveauthentication")
        {
            return Err(format!("Another SSH rule blocks JoyPass sign-in for {name}.").into());
        }
    }
    Ok(())
}

fn retry(mut check: impl FnMut() -> Option<()>) -> bool {
    (0..ATTEMPTS).any(|attempt| {
        if attempt > 0 {
            thread::sleep(PAUSE);
        }
        check().is_some()
    })
}

pub fn agent() -> Result<()> {
    let ping = || {
        let mut agent = UnixStream::connect(SOCKET).ok()?;
        agent.set_read_timeout(Some(TIMEOUT)).ok()?;
        let mut message = serde_json::to_vec(&Request::Ping).ok()?;
        message.push(b'\n');
        agent.write_all(&message).ok()?;
        let mut answer = [0];
        agent.read_exact(&mut answer).ok()?;
        (answer == [ALLOW]).then_some(())
    };
    if retry(ping) {
        Ok(())
    } else {
        Err("The JoyPass service did not start.".into())
    }
}

fn addresses(facts: &Facts) -> Vec<SocketAddr> {
    let listen = facts.ssh.all("listenaddress").iter();
    listen
        .filter_map(|address| address.parse::<SocketAddr>().ok())
        .map(|address| {
            let ip = match address.ip() {
                IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
                IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
                ip => ip,
            };
            SocketAddr::new(ip, address.port())
        })
        .collect()
}

pub fn ssh(facts: &Facts) -> Result<()> {
    let addresses = addresses(facts);
    let greets = || {
        addresses.iter().find_map(|address| {
            let mut ssh = TcpStream::connect_timeout(address, TIMEOUT).ok()?;
            ssh.set_read_timeout(Some(TIMEOUT)).ok()?;
            let mut greeting = [0; 4];
            ssh.read_exact(&mut greeting).ok()?;
            (&greeting == b"SSH-").then_some(())
        })
    };
    if retry(greets) {
        Ok(())
    } else {
        Err("SSH did not answer after the change.".into())
    }
}
