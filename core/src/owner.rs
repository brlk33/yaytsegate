//! Which program opened a connection to the gate (gate.connection_owner + process_details).
use std::net::SocketAddrV4;

#[repr(C)]
#[derive(Clone, Copy)]
struct TcpRow {
    state: u32,
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
    pid: u32,
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(table: *mut u8, size: *mut u32, order: i32, family: u32, class: u32, reserved: u32) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn CloseHandle(handle: isize) -> i32;
    fn QueryFullProcessImageNameW(process: isize, flags: u32, name: *mut u16, size: *mut u32) -> i32;
}

const AF_INET: u32 = 2;
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
const ESTABLISHED: u32 = 5;
const LISTEN: u32 = 2;
const QUERY_LIMITED: u32 = 0x1000;

fn port(raw: u32) -> u16 {
    u16::from_be((raw & 0xffff) as u16)
}

fn rows() -> Vec<TcpRow> {
    let mut size = 0u32;
    unsafe { GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) };
    for _ in 0..4 {
        let mut buffer = vec![0u8; size as usize + 4096];
        size = buffer.len() as u32;
        let result = unsafe {
            GetExtendedTcpTable(buffer.as_mut_ptr(), &mut size, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        };
        if result == 0 {
            let count = u32::from_ne_bytes(buffer[0..4].try_into().unwrap()) as usize;
            let mut out = Vec::with_capacity(count);
            for index in 0..count {
                let start = 4 + index * std::mem::size_of::<TcpRow>();
                if start + std::mem::size_of::<TcpRow>() > buffer.len() {
                    break;
                }
                out.push(unsafe { std::ptr::read_unaligned(buffer[start..].as_ptr() as *const TcpRow) });
            }
            return out;
        }
        if result != 122 {
            break;
        }
    }
    Vec::new()
}

/// Process id of the local client connected from `peer` to our `server` address.
pub fn connection_owner(peer: SocketAddrV4, server: SocketAddrV4) -> Option<u32> {
    let address = |raw: u32| std::net::Ipv4Addr::from(u32::from_be(raw));
    rows().into_iter().find(|row| {
        row.state == ESTABLISHED
            && address(row.local_addr) == *peer.ip() && port(row.local_port) == peer.port()
            && address(row.remote_addr) == *server.ip() && port(row.remote_port) == server.port()
    }).map(|row| row.pid)
}

/// The process listening on a local port (for "who holds the system proxy").
pub fn listener(port_number: u16) -> Option<u32> {
    let mut ids = rows().into_iter().filter(|row| row.state == LISTEN && port(row.local_port) == port_number
        && matches!(row.local_addr, 0 | 0x0100007f)).map(|row| row.pid);
    let first = ids.next()?;
    ids.all(|pid| pid == first).then_some(first)
}

/// Only accept processes of this Windows user, including their elevated tokens.
pub fn user_process_start(pid: u32) -> Option<u64> {
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(h: isize, rights: u32, token: *mut isize) -> i32;
        fn GetTokenInformation(h: isize, class: u32, out: *mut usize, size: u32, used: *mut u32) -> i32;
        fn EqualSid(a: usize, b: usize) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetProcessTimes(h: isize, created: *mut u64, exit: *mut u64, kernel: *mut u64, user: *mut u64) -> i32;
    }
    unsafe fn user(h: isize, buf: &mut [usize; 64]) -> bool {
        let mut token = 0;
        if OpenProcessToken(h, 8, &mut token) == 0 { return false; }
        let mut used = 0;
        let ok = GetTokenInformation(token, 1, buf.as_mut_ptr(), std::mem::size_of_val(buf) as u32, &mut used);
        CloseHandle(token);
        ok != 0
    }
    unsafe {
        let h = OpenProcess(0x1000, 0, pid);
        if h == 0 { return None; }
        let (mut me, mut other) = ([0; 64], [0; 64]);
        let (mut start, mut end, mut k, mut u) = (0, 0, 0, 0);
        let ok = user(-1, &mut me) && user(h, &mut other) && EqualSid(me[0], other[0]) != 0
            && GetProcessTimes(h, &mut start, &mut end, &mut k, &mut u) != 0 && end == 0;
        CloseHandle(h);
        ok.then_some(start)
    }
}

/// Full path of a process's executable; works for elevated processes too.
pub fn image_path(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(QUERY_LIMITED, 0, pid);
        if handle == 0 {
            return None;
        }
        let mut buffer = vec![0u16; 32768];
        let mut size = buffer.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        (ok != 0).then(|| String::from_utf16_lossy(&buffer[..size as usize]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_our_own_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = match listener.local_addr().unwrap() { std::net::SocketAddr::V4(a) => a, _ => unreachable!() };
        let client = std::net::TcpStream::connect(server).unwrap();
        let peer = match client.local_addr().unwrap() { std::net::SocketAddr::V4(a) => a, _ => unreachable!() };
        let _accepted = listener.accept().unwrap();
        assert_eq!(connection_owner(peer, server), Some(std::process::id()));
        assert_eq!(listener_pid_matches(server.port()), true);
        let path = image_path(std::process::id()).unwrap();
        assert!(path.to_lowercase().ends_with(".exe"), "{path}");
    }

    fn listener_pid_matches(port_number: u16) -> bool {
        listener(port_number) == Some(std::process::id())
    }
}
