use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{BorrowedFd, RawFd};

use rustix::net::{Shutdown, getpeername, shutdown};

pub struct Client {
    pub socket: BorrowedFd<'static>,
    pub address: IpAddr,
}

impl Client {
    pub fn find() -> Option<Self> {
        let mut open: Vec<RawFd> = fs::read_dir("/proc/self/fd")
            .ok()?
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
            .collect();
        open.sort_unstable();
        open.into_iter().find_map(|fd| {
            let socket = unsafe { BorrowedFd::borrow_raw(fd) };
            let peer = SocketAddr::try_from(getpeername(socket).ok()??).ok()?;
            Some(Self {
                socket,
                address: peer.ip().to_canonical(),
            })
        })
    }

    pub fn disconnect(&self) {
        let _ = shutdown(self.socket, Shutdown::Both);
    }
}
