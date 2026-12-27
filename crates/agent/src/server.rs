use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use joypass_core::RelyingParty;
use joypass_local::{ALLOW, DENY, MAX_REQUEST, Request, SOCKET};
use rustix::net::sockopt::socket_peercred;

use crate::config;
use crate::courier::Courier;
use crate::logins::{CLEANUP_INTERVAL, Logins};
use crate::network;
use crate::seen::Seen;

const MAX_CONNECTIONS: usize = 256;
const READ_TIMEOUT: Duration = Duration::from_secs(2);

pub fn run() -> io::Result<()> {
    let config = config::load()?;
    joypass_state::create_directory()?;
    if let Err(error) = joypass_state::confirm_known(&config) {
        eprintln!("cannot save the confirmed passkeys: {error}");
    }
    let socket = Path::new(SOCKET);
    let directory = socket.parent().unwrap_or(Path::new("/"));
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    match fs::remove_file(socket) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let courier = Courier::open(&directory.join("courier"))?;
    let logins = Arc::new(Logins::new(RelyingParty::joypass(), courier, Seen::open()?));
    let listener = UnixListener::bind(socket)?;
    fs::set_permissions(socket, Permissions::from_mode(0o600))?;

    let cleaner = Arc::clone(&logins);
    thread::Builder::new().spawn(move || {
        loop {
            thread::sleep(CLEANUP_INTERVAL);
            cleaner.forget_closed();
        }
    })?;

    thread::Builder::new().spawn(network::introduce)?;

    let open = Arc::new(AtomicUsize::new(0));
    for module in listener.incoming() {
        let module = match module {
            Ok(module) => module,
            Err(error) => {
                eprintln!("cannot accept a local connection: {error}");
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if open.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
            continue;
        }
        let place = Place::take(&open);
        let logins = Arc::clone(&logins);
        let started = thread::Builder::new().spawn(move || {
            let _place = place;
            if let Err(error) = serve(&logins, module) {
                eprintln!("local request failed: {error}");
            }
        });
        if let Err(error) = started {
            eprintln!("cannot start a thread: {error}");
        }
    }
    Ok(())
}

struct Place(Arc<AtomicUsize>);

impl Place {
    fn take(open: &Arc<AtomicUsize>) -> Self {
        open.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(open))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn serve(logins: &Logins, mut module: UnixStream) -> io::Result<()> {
    if !socket_peercred(&module)?.uid.is_root() {
        return Err(ErrorKind::PermissionDenied.into());
    }
    module.set_read_timeout(Some(READ_TIMEOUT))?;
    let mut line = Vec::new();
    BufReader::new((&module).take(MAX_REQUEST)).read_until(b'\n', &mut line)?;
    let decision = match serde_json::from_slice(&line)? {
        Request::Ping => Ok(true),
        Request::Authenticate {
            connection,
            user,
            source,
        } => logins.authenticate(&module, connection, user, source),
        Request::OpenSession { connection, user } => {
            logins.open_session(&module, connection, &user)
        }
    };
    let answer = if matches!(decision, Ok(true)) {
        ALLOW
    } else {
        DENY
    };
    module.write_all(&[answer])?;
    decision.map(drop)
}
