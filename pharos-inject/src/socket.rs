//! Raw AF_PACKET injection socket.
//!
//! Requires `CAP_NET_RAW` (or root). Binds a `SOCK_RAW` packet socket to a
//! specific interface by index and transmits arbitrary link-layer bytes
//! (radiotap header + 802.11 frame) via `sendto`.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use nix::libc;
use nix::net::if_::if_nametoindex;
use nix::sys::socket::{socket, AddressFamily, SockFlag, SockType};

fn nix_to_io_error(e: nix::Error) -> io::Error {
    io::Error::from_raw_os_error(e as i32)
}

/// Build a `sockaddr_ll` addressing a given interface index for AF_PACKET.
fn link_addr(ifindex: i32) -> libc::sockaddr_ll {
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    sll.sll_ifindex = ifindex;
    sll.sll_halen = 6;
    sll
}

/// A raw packet socket bound to a single monitor-mode interface.
pub struct InjectSocket {
    fd: OwnedFd,
    ifindex: i32,
    interface: String,
}

impl InjectSocket {
    /// Open a raw packet socket and bind it to `interface`. Does not itself
    /// check that `interface` is in monitor mode -- see
    /// [`crate::interface::validate_monitor_mode`].
    pub fn bind(interface: &str) -> io::Result<Self> {
        // Resolve the interface name before opening the (privileged) raw
        // socket, so an unknown interface fails fast without requiring
        // CAP_NET_RAW just to report that.
        let ifindex = if_nametoindex(interface).map_err(nix_to_io_error)? as i32;

        let fd = socket(AddressFamily::Packet, SockType::Raw, SockFlag::empty(), None)
            .map_err(nix_to_io_error)?;

        let sll = link_addr(ifindex);
        let ret = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(InjectSocket {
            fd,
            ifindex,
            interface: interface.to_string(),
        })
    }

    pub fn interface(&self) -> &str {
        &self.interface
    }

    /// Transmit `bytes` (expected to already include a radiotap prefix, see
    /// [`crate::radiotap`]) on the bound interface.
    pub fn send_frame(&self, bytes: &[u8]) -> io::Result<usize> {
        let sll = link_addr(self.ifindex);
        let ret = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                bytes.as_ptr() as *const libc::c_void,
                bytes.len(),
                0,
                &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(ret as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_addr_sets_expected_family_and_ifindex() {
        let sll = link_addr(7);
        assert_eq!(sll.sll_family, libc::AF_PACKET as u16);
        assert_eq!(sll.sll_ifindex, 7);
        assert_eq!(sll.sll_halen, 6);
    }

    #[test]
    fn bind_on_nonexistent_interface_fails_without_privileges_needed() {
        // if_nametoindex fails for a bogus name before any socket/bind
        // privilege check occurs, so this is safe to run unprivileged in CI.
        let result = InjectSocket::bind("pharos-test-iface-does-not-exist-0");
        assert!(result.is_err());
    }
}
