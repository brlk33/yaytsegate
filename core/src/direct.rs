//! Explicit DIRECT only. Resolve once per attempt, check each destination and pin
//! the socket before connecting. A VPN/virtual/unknown best route is an error.
use std::{io, net::SocketAddr, os::windows::io::AsRawSocket};
use tokio::net::{lookup_host, TcpSocket, TcpStream};
use windows::Win32::{
    NetworkManagement::{
        IpHelper::{GetBestInterfaceEx, GetIfEntry2, MIB_IF_ROW2},
        Ndis::{IfOperStatusUp, TUNNEL_TYPE_NONE},
    },
    Networking::WinSock::{setsockopt, SOCKET, IPPROTO_IP, IPPROTO_IPV6, IP_UNICAST_IF, IPV6_UNICAST_IF},
};

fn physical(row: &MIB_IF_ROW2) -> bool {
    row.InterfaceIndex != 0 && row.OperStatus == IfOperStatusUp
        && row.TunnelType == TUNNEL_TYPE_NONE && row.InterfaceAndOperStatusFlags._bitfield & 1 != 0
}

fn pin(socket: &TcpSocket, addr: SocketAddr) -> io::Result<()> {
    if addr.ip().is_loopback() { return Ok(()); }
    let dest = socket2::SockAddr::from(addr);
    let mut row = MIB_IF_ROW2::default();
    // SAFETY: dest holds a complete sockaddr for this address family. Index and
    // the zero-initialized row are valid writable buffers for the Windows APIs.
    unsafe {
        if GetBestInterfaceEx(dest.as_ptr().cast(), &mut row.InterfaceIndex) != 0
            || GetIfEntry2(&mut row).is_err() || !physical(&row) {
            return Err(io::Error::other("DIRECT requires a physical interface"));
        }
    }
    let (level, option, bytes) = if addr.is_ipv4() {
        (IPPROTO_IP, IP_UNICAST_IF, row.InterfaceIndex.to_be_bytes())
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, row.InterfaceIndex.to_ne_bytes())
    };
    // SAFETY: socket remains owned by the caller and bytes is one DWORD.
    if unsafe { setsockopt(SOCKET(socket.as_raw_socket() as usize), level.0, option, Some(&bytes)) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub async fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    let mut error = io::Error::other("No direct route");
    for addr in lookup_host((host, port)).await? {
        let socket = if addr.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() };
        match socket.and_then(|s| { pin(&s, addr)?; Ok(s) }) {
            Ok(s) => match s.connect(addr).await {
                Ok(stream) => return Ok(stream),
                Err(e) => error = e,
            },
            Err(e) => error = e,
        }
    }
    Err(error)
}

#[test]
fn rejects_virtual_inactive_or_unknown_interfaces() {
    let mut row = MIB_IF_ROW2::default();
    row.InterfaceIndex = 5;
    row.OperStatus = IfOperStatusUp;
    assert!(!physical(&row));
    row.InterfaceAndOperStatusFlags._bitfield = 1;
    assert!(physical(&row));
    row.InterfaceIndex = 0;
    assert!(!physical(&row));
}
