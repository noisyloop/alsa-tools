// SPDX-License-Identifier: GPL-2.0-or-later
//! Network isolation verification for the *current* AudioGuard process.
//!
//! Evidence gathered (all from procfs, no network I/O):
//! * every socket file descriptor this process holds, classified by matching
//!   its inode against `/proc/self/net/{unix,tcp,tcp6,udp,udp6,raw,raw6,packet}`;
//! * whether any of them is listening;
//! * the network interfaces visible in this process's network namespace
//!   (only `lo` ⇒ the process runs in an isolated namespace, e.g. via
//!   `unshare -rn` or systemd `PrivateNetwork=yes`);
//! * seccomp mode and `no_new_privs` from `/proc/self/status`.
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketInfo {
    pub fd: u32,
    pub inode: u64,
    pub family: String,
    pub listening: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetCheck {
    pub sockets: Vec<SocketInfo>,
    pub network_sockets: usize,
    pub listening_sockets: usize,
    pub interfaces: Vec<String>,
    /// Only loopback is visible (isolated network namespace).
    pub isolated_namespace: bool,
    /// 0 = disabled, 1 = strict, 2 = filter
    pub seccomp_mode: Option<u32>,
    pub no_new_privs: Option<bool>,
}

impl NetCheck {
    pub fn passes(&self) -> bool {
        self.network_sockets == 0 && self.listening_sockets == 0
    }
}

fn socket_table(file: &str, inode_col: usize, state_col: Option<usize>) -> HashMap<u64, bool> {
    let mut m = HashMap::new();
    let Ok(t) = std::fs::read_to_string(format!("/proc/self/net/{file}")) else { return m };
    for line in t.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some(inode) = cols.get(inode_col).and_then(|s| s.parse::<u64>().ok()) else { continue };
        let listening = match state_col.and_then(|c| cols.get(c)) {
            // TCP_LISTEN = 0x0A
            Some(s) => *s == "0A",
            None => false,
        };
        m.insert(inode, listening);
    }
    m
}

fn sock_domain(fd: u32) -> Option<(i32, bool)> {
    let mut dom: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: getsockopt with correctly sized out-parameters on an fd we hold.
    let r = unsafe { libc::getsockopt(fd as i32, libc::SOL_SOCKET, libc::SO_DOMAIN, &mut dom as *mut _ as *mut libc::c_void, &mut len) };
    if r != 0 {
        return None;
    }
    let mut acc: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: as above.
    let r = unsafe { libc::getsockopt(fd as i32, libc::SOL_SOCKET, libc::SO_ACCEPTCONN, &mut acc as *mut _ as *mut libc::c_void, &mut len) };
    Some((dom, r == 0 && acc != 0))
}

fn family_name(dom: i32) -> &'static str {
    match dom {
        libc::AF_UNIX => "unix",
        libc::AF_INET => "inet",
        libc::AF_INET6 => "inet6",
        libc::AF_NETLINK => "netlink",
        libc::AF_PACKET => "packet",
        _ => "other",
    }
}

pub fn check() -> NetCheck {
    let mut tables: Vec<(&str, HashMap<u64, bool>)> = vec![
        ("tcp", socket_table("tcp", 9, Some(3))),
        ("tcp6", socket_table("tcp6", 9, Some(3))),
        ("udp", socket_table("udp", 9, None)),
        ("udp6", socket_table("udp6", 9, None)),
        ("raw", socket_table("raw", 9, None)),
        ("raw6", socket_table("raw6", 9, None)),
        ("packet", socket_table("packet", 8, None)),
    ];
    // unix: "Num RefCount Protocol Flags Type St Inode Path"; St 01 = unconnected, Flags 00010000 = __SO_ACCEPTCON (listening)
    let mut unix = HashMap::new();
    if let Ok(t) = std::fs::read_to_string("/proc/self/net/unix") {
        for line in t.lines().skip(1) {
            let c: Vec<&str> = line.split_whitespace().collect();
            if let Some(inode) = c.get(6).and_then(|s| s.parse::<u64>().ok()) {
                unix.insert(inode, c.get(3).map(|f| *f == "00010000").unwrap_or(false));
            }
        }
    }
    tables.push(("unix", unix));

    let mut sockets = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc/self/fd") {
        for e in rd.flatten() {
            let Ok(fd) = e.file_name().to_string_lossy().parse::<u32>() else { continue };
            let Ok(t) = std::fs::read_link(e.path()) else { continue };
            let t = t.display().to_string();
            let Some(inode) = t.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')).and_then(|s| s.parse::<u64>().ok())
            else {
                continue;
            };
            // Ask the kernel about the socket itself; this works even for
            // sockets inherited from another network namespace, which do not
            // appear in this namespace's /proc/self/net tables.
            let (family, listening) = match sock_domain(fd) {
                Some((dom, listen)) => (family_name(dom).to_string(), listen),
                None => tables
                    .iter()
                    .find_map(|(n, m)| m.get(&inode).map(|l| (n.to_string(), *l)))
                    .unwrap_or(("unknown".into(), false)),
            };
            sockets.push(SocketInfo { fd, inode, family, listening });
        }
    }
    // Netlink is local kernel IPC, not network traffic, but it is still
    // reported in `sockets`.
    let network_sockets = sockets.iter().filter(|s| s.family != "unix" && s.family != "netlink").count();
    let listening_sockets = sockets.iter().filter(|s| s.listening).count();

    let interfaces: Vec<String> = std::fs::read_to_string("/proc/self/net/dev")
        .map(|t| {
            t.lines()
                .skip(2)
                .filter_map(|l| l.split(':').next().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let isolated_namespace = !interfaces.is_empty() && interfaces.iter().all(|i| i == "lo");

    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |k: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string()))
            .and_then(|v| v.parse::<u32>().ok())
    };
    NetCheck {
        sockets,
        network_sockets,
        listening_sockets,
        interfaces,
        isolated_namespace,
        seccomp_mode: field("Seccomp:"),
        no_new_privs: field("NoNewPrivs:").map(|v| v == 1),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn fresh_process_has_no_network_sockets() {
        let c = super::check();
        assert_eq!(c.network_sockets, 0, "{:?}", c.sockets);
        assert!(c.passes());
    }
}
