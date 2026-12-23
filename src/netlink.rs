use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

const NETLINK_CONNECTOR: i32 = 11;
const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const NLMSG_HDRLEN: usize = 16;
const CN_MSG_LEN: usize = 20;
const NLMSG_DONE: u16 = 3;
const NLMSG_ERROR: u16 = 2;
const NLMSG_OVERRUN: u16 = 4;

const PROC_EVENT_EXEC: u32 = 0x0000_0002;
const PROC_EVENT_COMM: u32 = 0x0000_0200;

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Exec(i32),
    Comm(i32),
}

pub struct ProcConnector {
    fd: OwnedFd,
}

impl ProcConnector {
    pub fn open() -> io::Result<ProcConnector> {
        let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, NETLINK_CONNECTOR) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let size: libc::c_int = 4 << 20;
        unsafe {
            if libc::setsockopt(raw, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &size as *const _ as *const libc::c_void, 4) < 0 {
                libc::setsockopt(raw, libc::SOL_SOCKET, libc::SO_RCVBUF, &size as *const _ as *const libc::c_void, 4);
            }
        }

        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_pid = 0;
        addr.nl_groups = CN_IDX_PROC;
        if unsafe { libc::bind(raw, &addr as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32) } < 0 {
            return Err(io::Error::last_os_error());
        }

        // Kernels before 6.6 ignore the filtered request, so subscribe to everything first.
        listen(raw, &[PROC_CN_MCAST_LISTEN])?;
        listen(raw, &[PROC_CN_MCAST_LISTEN, PROC_EVENT_EXEC | PROC_EVENT_COMM])?;
        Ok(ProcConnector { fd })
    }

    /// Reads every queued datagram. Returns Err(ENOBUFS) when the kernel dropped events.
    pub fn drain(&self, buf: &mut [u8], out: &mut Vec<Event>) -> io::Result<()> {
        loop {
            let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n < 0 {
                let e = io::Error::last_os_error();
                return match e.raw_os_error() {
                    Some(libc::EAGAIN) => Ok(()),
                    Some(libc::EINTR) => continue,
                    _ => Err(e),
                };
            }
            parse(&buf[..n as usize], out);
        }
    }
}

fn listen(raw: RawFd, payload: &[u32]) -> io::Result<()> {
    let data: Vec<u8> = payload.iter().flat_map(|v| v.to_ne_bytes()).collect();
    let mut msg = vec![0u8; NLMSG_HDRLEN + CN_MSG_LEN];
    let len = (msg.len() + data.len()) as u32;
    msg[0..4].copy_from_slice(&len.to_ne_bytes());
    msg[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
    msg[12..16].copy_from_slice(&std::process::id().to_ne_bytes());
    msg[16..20].copy_from_slice(&CN_IDX_PROC.to_ne_bytes());
    msg[20..24].copy_from_slice(&CN_VAL_PROC.to_ne_bytes());
    msg[32..34].copy_from_slice(&(data.len() as u16).to_ne_bytes());
    msg.extend(data);
    if unsafe { libc::send(raw, msg.as_ptr() as *const libc::c_void, msg.len(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl AsRawFd for ProcConnector {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

pub fn parse(mut buf: &[u8], out: &mut Vec<Event>) {
    while buf.len() >= NLMSG_HDRLEN {
        let Some(len) = u32_at(buf, 0).map(|l| l as usize) else { return };
        let Some(kind) = u16_at(buf, 4) else { return };
        if len < NLMSG_HDRLEN || len > buf.len() {
            return;
        }
        let msg = &buf[..len];
        if kind != NLMSG_ERROR && kind != NLMSG_OVERRUN
            && let Some(ev) = parse_cn(&msg[NLMSG_HDRLEN..])
        {
            out.push(ev);
        }
        let aligned = (len + 3) & !3;
        if aligned >= buf.len() {
            return;
        }
        buf = &buf[aligned..];
    }
}

fn parse_cn(cn: &[u8]) -> Option<Event> {
    if u32_at(cn, 0)? != CN_IDX_PROC || u32_at(cn, 4)? != CN_VAL_PROC {
        return None;
    }
    let ev = cn.get(CN_MSG_LEN..)?;
    let what = u32_at(ev, 0)?;
    let tgid = |pid_off: usize| -> Option<(u32, u32)> { Some((u32_at(ev, 16 + pid_off)?, u32_at(ev, 20 + pid_off)?)) };
    match what {
        PROC_EVENT_EXEC => Some(Event::Exec(tgid(0)?.1 as i32)),
        PROC_EVENT_COMM => {
            let (pid, tg) = tgid(0)?;
            (pid == tg).then_some(Event::Comm(tg as i32))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(what: u32, pid: u32, tgid: u32) -> Vec<u8> {
        let mut ev = vec![0u8; 16 + 24];
        ev[0..4].copy_from_slice(&what.to_ne_bytes());
        ev[16..20].copy_from_slice(&pid.to_ne_bytes());
        ev[20..24].copy_from_slice(&tgid.to_ne_bytes());
        let mut cn = vec![0u8; CN_MSG_LEN];
        cn[0..4].copy_from_slice(&CN_IDX_PROC.to_ne_bytes());
        cn[4..8].copy_from_slice(&CN_VAL_PROC.to_ne_bytes());
        cn[16..18].copy_from_slice(&(ev.len() as u16).to_ne_bytes());
        cn.extend(ev);
        let mut nl = vec![0u8; NLMSG_HDRLEN];
        let total = (NLMSG_HDRLEN + cn.len()) as u32;
        nl[0..4].copy_from_slice(&total.to_ne_bytes());
        nl[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
        nl.extend(cn);
        while nl.len() % 4 != 0 {
            nl.push(0);
        }
        nl
    }

    #[test]
    fn parses_events() {
        let mut buf = message(PROC_EVENT_EXEC, 10, 10);
        buf.extend(message(PROC_EVENT_COMM, 11, 10));
        buf.extend(message(PROC_EVENT_COMM, 12, 12));
        buf.extend(message(1, 13, 13));
        let mut out = Vec::new();
        parse(&buf, &mut out);
        assert_eq!(out, vec![Event::Exec(10), Event::Comm(12)]);
    }

    #[test]
    fn ignores_truncated() {
        let buf = message(PROC_EVENT_EXEC, 10, 10);
        let mut out = Vec::new();
        parse(&buf[..30], &mut out);
        assert!(out.is_empty());
    }
}
