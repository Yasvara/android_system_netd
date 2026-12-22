// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust implementation of Android 17 `NFLogListener` and `WakeupController`.
//!
//! Zero external crate dependencies (`std` + raw POSIX/Linux syscalls only; target
//! `aarch64-linux-android`, zero SVE/SVE2). Implements:
//! - `NFLogListener` over `NETLINK_NETFILTER` (`NFNL_SUBSYS_ULOG`, group 3,
//!   `NFULNL_CFG_CMD_PF_UNBIND`/`PF_BIND`/`BIND`/`UNBIND`, `NFULA_CFG_MODE`)
//! - Service thread using `poll()` + `eventfd` for deterministic shutdown
//! - `WakeupController` (`add_interface` / `remove_interface` iptables `*mangle`
//!   `NFLOG` rules, full `NFULA_*` attribute decoding, IPv4/IPv6 + TCP/UDP
//!   header parsing, and event callback dispatch)

use std::collections::HashMap;
use std::ffi::{c_int, c_void};
use std::fmt;
use std::io::Write;
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::io::RawFd;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

// ============================================================================
// Linux Netlink / Netfilter Constants & Raw Syscalls
// ============================================================================

pub const AF_UNSPEC: u8 = 0;
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;
const AF_NETLINK: c_int = 16;

const SOCK_DGRAM: c_int = 2;
const SOCK_NONBLOCK: c_int = 0o4000;
const SOCK_CLOEXEC: c_int = 0o2000000;
const EFD_NONBLOCK: c_int = 0o4000;
const EFD_CLOEXEC: c_int = 0o2000000;

const SOL_SOCKET: c_int = 1;
const SO_TIMESTAMP: c_int = 29;
const POLLIN: i16 = 0x0001;

pub const NETLINK_NETFILTER: c_int = 12;
pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLMSG_DONE: u16 = 3;

pub const NFNL_SUBSYS_NONE: u16 = 0;
pub const NFNL_SUBSYS_ULOG: u16 = 4;
pub const NFULNL_MSG_PACKET: u16 = 0;
pub const NFULNL_MSG_CONFIG: u16 = 1;

pub const NFULNL_MSG_TYPE_PACKET: u16 = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET;
pub const NFULNL_MSG_TYPE_CONFIG: u16 = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG;
pub const NETLINK_DONE_MSG_TYPE: u16 = (NFNL_SUBSYS_NONE << 8) | NLMSG_DONE;

// NFLOG config attributes & commands (<linux/netfilter/nfnetlink_log.h>)
pub const NFULA_CFG_CMD: u16 = 1;
pub const NFULA_CFG_MODE: u16 = 2;

pub const NFULNL_CFG_CMD_BIND: u8 = 1;
pub const NFULNL_CFG_CMD_UNBIND: u8 = 2;
pub const NFULNL_CFG_CMD_PF_BIND: u8 = 3;
pub const NFULNL_CFG_CMD_PF_UNBIND: u8 = 4;

pub const NFULNL_COPY_NONE: u8 = 0;
pub const NFULNL_COPY_META: u8 = 1;
pub const NFULNL_COPY_PACKET: u8 = 2;

// NFLOG packet attributes (<linux/netfilter/nfnetlink_log.h>)
pub const NFULA_PACKET_HDR: u16 = 1;
pub const NFULA_TIMESTAMP: u16 = 3;
pub const NFULA_HWADDR: u16 = 8;
pub const NFULA_PAYLOAD: u16 = 9;
pub const NFULA_PREFIX: u16 = 10;
pub const NFULA_UID: u16 = 11;
pub const NFULA_GID: u16 = 16;

pub const NFLOG_WAKEUP_GROUP: u16 = 3;
pub const LOCAL_MANGLE_INPUT: &str = "wakeupctrl_mangle_INPUT";
/// `sizeof(tcphdr) + sizeof(ip6_hdr)` = 20 + 40 = 60 bytes.
pub const DEFAULT_PACKET_COPY_RANGE: u32 = 60;

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IFNAMSIZ: usize = 16;

pub const EINVAL: i32 = 22;
pub const EREMOTEIO: i32 = 121;
const EAGAIN: i32 = 11;
const EINTR: i32 = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockAddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct NlMsgHdr {
    pub nlmsg_len: u32,
    pub nlmsg_type: u16,
    pub nlmsg_flags: u16,
    pub nlmsg_seq: u32,
    pub nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct NfGenMsg {
    pub nfgen_family: u8,
    pub version: u8,
    pub res_id: u16, // big-endian nfLogGroup
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct NfAttr {
    nfa_len: u16,
    nfa_type: u16,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct NflogCfgCmdMsg {
    nlhdr: NlMsgHdr,
    nfhdr: NfGenMsg,
    attr: NfAttr,
    command: u8,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct NflogCfgModeMsg {
    nlhdr: NlMsgHdr,
    nfhdr: NfGenMsg,
    attr: NfAttr,
    copy_range: u32, // big-endian
    copy_mode: u8,
}

extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn setsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn close(fd: c_int) -> c_int;
    fn eventfd(initval: u32, flags: c_int) -> c_int;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn poll(fds: *mut PollFd, nfds: usize, timeout: c_int) -> c_int;
}

// ============================================================================
// Errors
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeupError {
    pub errno: i32,
    pub message: String,
}

impl WakeupError {
    pub fn new(errno: i32, message: impl Into<String>) -> Self {
        Self {
            errno,
            message: message.into(),
        }
    }
}

impl fmt::Display for WakeupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WakeupError(errno={}): {}", self.errno, self.message)
    }
}

impl std::error::Error for WakeupError {}

// ============================================================================
// NFLogListener
// ============================================================================

/// Callback invoked on the `NFLogListener` service thread for each packet message.
pub type NfLogDispatchFn = Arc<dyn Fn(&NlMsgHdr, &NfGenMsg, &[u8]) + Send + Sync>;

/// Interface implemented by `NFLogListener` (allows mock injection in unit tests).
pub trait NfLogListenerInterface: Send + Sync {
    fn subscribe(
        &self,
        nf_log_group: u16,
        copy_range: u32,
        callback: NfLogDispatchFn,
    ) -> Result<(), WakeupError>;

    fn unsubscribe(&self, nf_log_group: u16) -> Result<(), WakeupError>;
}

/// Pure-Rust `NFLogListener` over a `NETLINK_NETFILTER` (`NFNL_SUBSYS_ULOG`) socket.
pub struct NFLogListener {
    sock_fd: RawFd,
    event_fd: RawFd,
    dispatch_map: Arc<Mutex<HashMap<u16, NfLogDispatchFn>>>,
    worker: Option<JoinHandle<()>>,
}

impl NFLogListener {
    /// Opens a `NETLINK_NETFILTER` socket, enables `SO_TIMESTAMP`, sends
    /// `NFULNL_CFG_CMD_PF_UNBIND` + `NFULNL_CFG_CMD_PF_BIND`, and spawns the
    /// background reader thread.
    pub fn start() -> Result<Self, WakeupError> {
        let efd = unsafe { eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
        if efd < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            return Err(WakeupError::new(err, "eventfd() failed"));
        }

        let sfd = unsafe {
            socket(
                AF_NETLINK,
                SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
                NETLINK_NETFILTER,
            )
        };
        if sfd < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            unsafe {
                let _ = close(efd);
            }
            return Err(WakeupError::new(err, "NETLINK_NETFILTER socket() failed"));
        }

        let on: c_int = 1;
        if unsafe {
            setsockopt(
                sfd,
                SOL_SOCKET,
                SO_TIMESTAMP,
                (&on as *const c_int).cast(),
                size_of::<c_int>() as u32,
            )
        } < 0
        {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            unsafe {
                let _ = close(sfd);
                let _ = close(efd);
            }
            return Err(WakeupError::new(err, "setsockopt(SO_TIMESTAMP) failed"));
        }

        let addr = SockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        if unsafe {
            bind(
                sfd,
                (&addr as *const SockAddrNl).cast(),
                size_of::<SockAddrNl>() as u32,
            )
        } < 0
        {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            unsafe {
                let _ = close(sfd);
                let _ = close(efd);
            }
            return Err(WakeupError::new(err, "bind(NETLINK_NETFILTER) failed"));
        }

        // PF_UNBIND (AF_UNSPEC) then PF_BIND (AF_INET / AF_INET6)
        if let Err(e) = Self::send_cfg_cmd(sfd, 0, AF_UNSPEC, NFULNL_CFG_CMD_PF_UNBIND) {
            unsafe {
                let _ = close(sfd);
                let _ = close(efd);
            }
            return Err(e);
        }
        let _ = Self::send_cfg_cmd(sfd, 0, AF_INET, NFULNL_CFG_CMD_PF_BIND);
        let _ = Self::send_cfg_cmd(sfd, 0, AF_INET6, NFULNL_CFG_CMD_PF_BIND);

        let dispatch_map: Arc<Mutex<HashMap<u16, NfLogDispatchFn>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let map_clone = Arc::clone(&dispatch_map);

        let worker = thread::Builder::new()
            .name("NFLogListener".into())
            .spawn(move || Self::run_loop(sfd, efd, map_clone))
            .map_err(|e| {
                unsafe {
                    let _ = close(sfd);
                    let _ = close(efd);
                }
                WakeupError::new(
                    e.raw_os_error().unwrap_or(EINVAL),
                    format!("failed to spawn NFLogListener thread: {e}"),
                )
            })?;

        Ok(Self {
            sock_fd: sfd,
            event_fd: efd,
            dispatch_map,
            worker: Some(worker),
        })
    }

    fn send_raw(fd: RawFd, bytes: &[u8]) -> Result<(), WakeupError> {
        let rc = unsafe { send(fd, bytes.as_ptr().cast(), bytes.len(), 0) };
        if rc < 0 || rc as usize != bytes.len() {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EREMOTEIO);
            return Err(WakeupError::new(err, "NFLOG config send failed"));
        }
        Ok(())
    }

    fn send_cfg_cmd(
        fd: RawFd,
        nf_log_group: u16,
        family: u8,
        command: u8,
    ) -> Result<(), WakeupError> {
        let msg = NflogCfgCmdMsg {
            nlhdr: NlMsgHdr {
                nlmsg_len: size_of::<NflogCfgCmdMsg>() as u32,
                nlmsg_type: NFULNL_MSG_TYPE_CONFIG,
                nlmsg_flags: NLM_F_REQUEST,
                nlmsg_seq: 0,
                nlmsg_pid: 0,
            },
            nfhdr: NfGenMsg {
                nfgen_family: family,
                version: 0,
                res_id: nf_log_group.to_be(),
            },
            attr: NfAttr {
                nfa_len: (size_of::<NfAttr>() + 1) as u16,
                nfa_type: NFULA_CFG_CMD,
            },
            command,
        };
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&msg as *const NflogCfgCmdMsg).cast::<u8>(),
                size_of::<NflogCfgCmdMsg>(),
            )
        };
        Self::send_raw(fd, bytes)
    }

    fn send_cfg_mode(
        fd: RawFd,
        nf_log_group: u16,
        copy_range: u32,
        copy_mode: u8,
    ) -> Result<(), WakeupError> {
        let msg = NflogCfgModeMsg {
            nlhdr: NlMsgHdr {
                nlmsg_len: size_of::<NflogCfgModeMsg>() as u32,
                nlmsg_type: NFULNL_MSG_TYPE_CONFIG,
                nlmsg_flags: NLM_F_REQUEST,
                nlmsg_seq: 0,
                nlmsg_pid: 0,
            },
            nfhdr: NfGenMsg {
                nfgen_family: AF_UNSPEC,
                version: 0,
                res_id: nf_log_group.to_be(),
            },
            attr: NfAttr {
                nfa_len: (size_of::<NfAttr>() + 5) as u16,
                nfa_type: NFULA_CFG_MODE,
            },
            copy_range: copy_range.to_be(),
            copy_mode,
        };
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&msg as *const NflogCfgModeMsg).cast::<u8>(),
                size_of::<NflogCfgModeMsg>(),
            )
        };
        Self::send_raw(fd, bytes)
    }

    fn run_loop(
        sock_fd: RawFd,
        event_fd: RawFd,
        dispatch_map: Arc<Mutex<HashMap<u16, NfLogDispatchFn>>>,
    ) {
        let mut buf = vec![0u8; 65_536];
        let mut fds = [
            PollFd {
                fd: event_fd,
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: sock_fd,
                events: POLLIN,
                revents: 0,
            },
        ];

        loop {
            fds[0].revents = 0;
            fds[1].revents = 0;
            let rc = unsafe { poll(fds.as_mut_ptr(), fds.len(), -1) };
            if rc < 0 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(0);
                if err == EINTR {
                    continue;
                }
                break;
            }
            if (fds[0].revents & POLLIN) != 0 {
                break;
            }
            if (fds[1].revents & POLLIN) != 0 {
                loop {
                    let n = unsafe { recv(sock_fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
                    if n < 0 {
                        let err = std::io::Error::last_os_error()
                            .raw_os_error()
                            .unwrap_or(0);
                        if err == EAGAIN || err == EINTR || err == 105 /* ENOBUFS */ {
                            break;
                        }
                        return;
                    }
                    if n == 0 {
                        break;
                    }
                    dispatch_raw_nflog_buffer(&buf[..n as usize], &dispatch_map);
                }
            }
        }
    }
}

impl NfLogListenerInterface for NFLogListener {
    fn subscribe(
        &self,
        nf_log_group: u16,
        copy_range: u32,
        callback: NfLogDispatchFn,
    ) -> Result<(), WakeupError> {
        {
            let mut map = self.dispatch_map.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(nf_log_group, callback);
        }
        Self::send_cfg_cmd(self.sock_fd, nf_log_group, AF_UNSPEC, NFULNL_CFG_CMD_BIND)?;
        let copy_mode = if copy_range > 0 {
            NFULNL_COPY_PACKET
        } else {
            NFULNL_COPY_NONE
        };
        Self::send_cfg_mode(self.sock_fd, nf_log_group, copy_range, copy_mode)
    }

    fn unsubscribe(&self, nf_log_group: u16) -> Result<(), WakeupError> {
        Self::send_cfg_cmd(self.sock_fd, nf_log_group, AF_UNSPEC, NFULNL_CFG_CMD_UNBIND)?;
        let mut map = self.dispatch_map.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&nf_log_group);
        Ok(())
    }
}

impl Drop for NFLogListener {
    fn drop(&mut self) {
        let one: u64 = 1;
        unsafe {
            let _ = write(self.event_fd, (&one as *const u64).cast(), size_of::<u64>());
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        let groups: Vec<u16> = self
            .dispatch_map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect();
        for group in groups {
            let _ = Self::send_cfg_cmd(self.sock_fd, group, AF_UNSPEC, NFULNL_CFG_CMD_UNBIND);
        }
        unsafe {
            let _ = close(self.sock_fd);
            let _ = close(self.event_fd);
        }
    }
}

#[inline]
const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Walks a multi-message Netlink buffer and dispatches `NFULNL_MSG_PACKET` frames.
pub fn dispatch_raw_nflog_buffer(
    buf: &[u8],
    dispatch_map: &Mutex<HashMap<u16, NfLogDispatchFn>>,
) {
    let mut offset = 0usize;
    while offset + size_of::<NlMsgHdr>() <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]) as usize;
        if nlmsg_len < size_of::<NlMsgHdr>() || offset + nlmsg_len > buf.len() {
            break;
        }
        let nlh = NlMsgHdr {
            nlmsg_len: nlmsg_len as u32,
            nlmsg_type: u16::from_ne_bytes([buf[offset + 4], buf[offset + 5]]),
            nlmsg_flags: u16::from_ne_bytes([buf[offset + 6], buf[offset + 7]]),
            nlmsg_seq: u32::from_ne_bytes([
                buf[offset + 8],
                buf[offset + 9],
                buf[offset + 10],
                buf[offset + 11],
            ]),
            nlmsg_pid: u32::from_ne_bytes([
                buf[offset + 12],
                buf[offset + 13],
                buf[offset + 14],
                buf[offset + 15],
            ]),
        };

        let body = &buf[offset + size_of::<NlMsgHdr>()..offset + nlmsg_len];
        if nlh.nlmsg_type == NFULNL_MSG_TYPE_PACKET && body.len() >= size_of::<NfGenMsg>() {
            let nfmsg = NfGenMsg {
                nfgen_family: body[0],
                version: body[1],
                res_id: u16::from_ne_bytes([body[2], body[3]]),
            };
            let group = u16::from_be(nfmsg.res_id);
            let cb = dispatch_map
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&group)
                .cloned();
            if let Some(cb) = cb {
                cb(&nlh, &nfmsg, &body[size_of::<NfGenMsg>()..]);
            }
        } else if nlh.nlmsg_type == NETLINK_DONE_MSG_TYPE {
            // Batch terminator; intentionally ignored.
        }

        let step = align4(nlmsg_len);
        if step == 0 {
            break;
        }
        offset = match offset.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }
}

// ============================================================================
// WakeupController
// ============================================================================

/// Wakeup packet metadata delivered to `INetdEventListener::onWakeupEvent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeupReportArgs {
    pub prefix: String,
    pub timestamp_ns: u64,
    pub uid: i32,
    pub gid: i32,
    pub ethertype: i32,
    pub ip_next_header: i32,
    pub dst_hw: Vec<u8>,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: i32,
    pub dst_port: i32,
}

impl Default for WakeupReportArgs {
    fn default() -> Self {
        Self {
            prefix: String::new(),
            timestamp_ns: 0,
            uid: -1,
            gid: -1,
            ethertype: -1,
            ip_next_header: -1,
            dst_hw: Vec::new(),
            src_ip: String::new(),
            dst_ip: String::new(),
            src_port: -1,
            dst_port: -1,
        }
    }
}

pub type WakeupReportFn = Arc<dyn Fn(&WakeupReportArgs) + Send + Sync>;

/// Abstraction for executing `iptables-restore` (`V4V6`) rules from `WakeupController`.
pub trait WakeupIptablesRunner: Send + Sync {
    fn execute_v4v6(&self, cmd: &str) -> Result<(), WakeupError>;
}

pub struct SystemWakeupIptablesRunner;

impl WakeupIptablesRunner for SystemWakeupIptablesRunner {
    fn execute_v4v6(&self, cmd: &str) -> Result<(), WakeupError> {
        for bin in ["/system/bin/iptables-restore", "/system/bin/ip6tables-restore"] {
            let mut child = Command::new(bin)
                .arg("--noflush")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| {
                    WakeupError::new(
                        e.raw_os_error().unwrap_or(EREMOTEIO),
                        format!("failed to spawn {bin}: {e}"),
                    )
                })?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(cmd.as_bytes()).map_err(|e| {
                    WakeupError::new(
                        e.raw_os_error().unwrap_or(EREMOTEIO),
                        format!("failed to write to {bin}: {e}"),
                    )
                })?;
            }
            let out = child.wait_with_output().map_err(|e| {
                WakeupError::new(
                    e.raw_os_error().unwrap_or(EREMOTEIO),
                    format!("failed waiting on {bin}: {e}"),
                )
            })?;
            if !out.status.success() {
                return Err(WakeupError::new(
                    EREMOTEIO,
                    format!(
                        "{bin} failed: {}",
                        String::from_utf8_lossy(&out.stderr)
                    ),
                ));
            }
        }
        Ok(())
    }
}

fn is_valid_iface_name(name: &str) -> bool {
    if name.is_empty() || name.len() >= IFNAMSIZ {
        return false;
    }
    let bytes = name.as_bytes();
    bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn is_valid_iptables_restore_str(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'\\' | b';'))
}

fn extract_ip_header(args: &mut WakeupReportArgs, payload: &[u8]) {
    if args.ethertype < 0 || args.ethertype > u16::MAX as i32 {
        return;
    }
    let ethertype = args.ethertype as u16;
    let (proto, l4) = match ethertype {
        ETH_P_IP => {
            if payload.len() < 20 {
                return;
            }
            let ihl = usize::from(payload[0] & 0x0F);
            let hdr_len = ihl * 4;
            if ihl < 5 || hdr_len > payload.len() {
                return;
            }
            let protocol = payload[9];
            let src = Ipv4Addr::new(payload[12], payload[13], payload[14], payload[15]);
            let dst = Ipv4Addr::new(payload[16], payload[17], payload[18], payload[19]);
            args.ip_next_header = i32::from(protocol);
            args.src_ip = src.to_string();
            args.dst_ip = dst.to_string();
            (protocol, &payload[hdr_len..])
        }
        ETH_P_IPV6 => {
            if payload.len() < 40 {
                return;
            }
            let next_hdr = payload[6];
            let mut src_b = [0u8; 16];
            let mut dst_b = [0u8; 16];
            src_b.copy_from_slice(&payload[8..24]);
            dst_b.copy_from_slice(&payload[24..40]);
            args.ip_next_header = i32::from(next_hdr);
            args.src_ip = Ipv6Addr::from(src_b).to_string();
            args.dst_ip = Ipv6Addr::from(dst_b).to_string();
            (next_hdr, &payload[40..])
        }
        _ => return,
    };

    let min_l4 = match proto {
        IPPROTO_TCP => 20,
        IPPROTO_UDP => 8,
        _ => return,
    };
    if l4.len() >= min_l4 {
        args.src_port = i32::from(u16::from_be_bytes([l4[0], l4[1]]));
        args.dst_port = i32::from(u16::from_be_bytes([l4[2], l4[3]]));
    }
}

/// Parses NFLOG attributes from a single `NFULNL_MSG_PACKET` payload into `WakeupReportArgs`.
pub fn parse_wakeup_nflog_attrs(attrs_buf: &[u8]) -> WakeupReportArgs {
    let mut args = WakeupReportArgs::default();
    let mut parse_again = false;

    let parse_pass = |buf: &[u8], args: &mut WakeupReportArgs, need_reparse: &mut bool| {
        let mut off = 0usize;
        while off + 4 <= buf.len() {
            let nla_len = u16::from_ne_bytes([buf[off], buf[off + 1]]) as usize;
            let nla_type = u16::from_ne_bytes([buf[off + 2], buf[off + 3]]) & 0x3FFF;
            if nla_len < 4 || off + nla_len > buf.len() {
                break;
            }
            let payload = &buf[off + 4..off + nla_len];
            match nla_type {
                NFULA_TIMESTAMP => {
                    // `nfulnl_msg_packet_timestamp`: 2x big-endian u64 (sec, usec) on 64-bit,
                    // matching AOSP's `timespec` extraction with ntohl/u64.
                    if payload.len() >= 16 {
                        let sec = u64::from_be_bytes([
                            payload[0], payload[1], payload[2], payload[3], payload[4],
                            payload[5], payload[6], payload[7],
                        ]);
                        let usec = u64::from_be_bytes([
                            payload[8], payload[9], payload[10], payload[11], payload[12],
                            payload[13], payload[14], payload[15],
                        ]);
                        args.timestamp_ns = sec
                            .saturating_mul(1_000_000_000)
                            .saturating_add(usec.saturating_mul(1_000));
                    } else if payload.len() >= 8 {
                        let sec = u32::from_be_bytes([
                            payload[0], payload[1], payload[2], payload[3],
                        ]) as u64;
                        let nsec = u32::from_be_bytes([
                            payload[4], payload[5], payload[6], payload[7],
                        ]) as u64;
                        args.timestamp_ns = sec.saturating_mul(1_000_000_000).saturating_add(nsec);
                    }
                }
                NFULA_PREFIX => {
                    let trimmed = payload.strip_suffix(&[0]).unwrap_or(payload);
                    args.prefix = String::from_utf8_lossy(trimmed).into_owned();
                }
                NFULA_UID if payload.len() >= 4 => {
                    args.uid =
                        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as i32;
                }
                NFULA_GID if payload.len() >= 4 => {
                    args.gid =
                        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as i32;
                }
                NFULA_HWADDR if payload.len() >= 4 => {
                    // struct nfulnl_msg_packet_hw { __be16 hw_addrlen; __u16 _pad; __u8 hw_addr[8]; }
                    let hw_len = usize::from(u16::from_be_bytes([payload[0], payload[1]]))
                        .min(8)
                        .min(payload.len().saturating_sub(4));
                    args.dst_hw = payload[4..4 + hw_len].to_vec();
                }
                NFULA_PACKET_HDR if payload.len() >= 2 => {
                    // struct nfulnl_msg_packet_hdr { __be16 hw_protocol; __u8 hook; __u8 _pad; }
                    args.ethertype = i32::from(u16::from_be_bytes([payload[0], payload[1]]));
                }
                NFULA_PAYLOAD => {
                    *need_reparse = args.ethertype == -1;
                    extract_ip_header(args, payload);
                }
                _ => {}
            }
            let step = align4(nla_len);
            if step == 0 {
                break;
            }
            off = match off.checked_add(step) {
                Some(next) => next,
                None => break,
            };
        }
    };

    parse_pass(attrs_buf, &mut args, &mut parse_again);
    if parse_again {
        let mut ignored = false;
        parse_pass(attrs_buf, &mut args, &mut ignored);
    }
    args
}

/// Pure-Rust `WakeupController` subscribing to NFLOG group 3 and managing
/// `wakeupctrl_mangle_INPUT` rules.
pub struct WakeupController {
    report: WakeupReportFn,
    iptables: Box<dyn WakeupIptablesRunner>,
    listener: Option<Arc<dyn NfLogListenerInterface>>,
}

impl WakeupController {
    pub fn new(report: WakeupReportFn) -> Self {
        Self::with_runner(report, Box::new(SystemWakeupIptablesRunner))
    }

    pub fn with_runner(report: WakeupReportFn, iptables: Box<dyn WakeupIptablesRunner>) -> Self {
        Self {
            report,
            iptables,
            listener: None,
        }
    }

    pub fn init(
        &mut self,
        listener: Arc<dyn NfLogListenerInterface>,
    ) -> Result<(), WakeupError> {
        let report_cb = Arc::clone(&self.report);
        let msg_handler: NfLogDispatchFn = Arc::new(move |_nlh, _nfmsg, attrs| {
            let args = parse_wakeup_nflog_attrs(attrs);
            report_cb(&args);
        });
        listener.subscribe(NFLOG_WAKEUP_GROUP, DEFAULT_PACKET_COPY_RANGE, msg_handler)?;
        self.listener = Some(listener);
        Ok(())
    }

    pub fn add_interface(
        &self,
        if_name: &str,
        prefix: &str,
        mark: u32,
        mask: u32,
    ) -> Result<(), WakeupError> {
        self.exec_iptables("-A", if_name, prefix, mark, mask)
    }

    pub fn remove_interface(
        &self,
        if_name: &str,
        prefix: &str,
        mark: u32,
        mask: u32,
    ) -> Result<(), WakeupError> {
        self.exec_iptables("-D", if_name, prefix, mark, mask)
    }

    /// Alias matching AOSP C++ `WakeupController::delInterface`.
    pub fn del_interface(
        &self,
        if_name: &str,
        prefix: &str,
        mark: u32,
        mask: u32,
    ) -> Result<(), WakeupError> {
        self.remove_interface(if_name, prefix, mark, mask)
    }

    fn exec_iptables(
        &self,
        action: &str,
        if_name: &str,
        prefix: &str,
        mark: u32,
        mask: u32,
    ) -> Result<(), WakeupError> {
        if !is_valid_iface_name(if_name) {
            return Err(WakeupError::new(EINVAL, "Invalid interface name"));
        }
        if !is_valid_iptables_restore_str(prefix) {
            return Err(WakeupError::new(EINVAL, "Invalid prefix"));
        }
        const BATCH: i32 = 8;
        let cmd = format!(
            "*mangle\n\
             {action} {LOCAL_MANGLE_INPUT} -i {if_name} -m mark --mark 0x{mark:08x}/0x{mask:08x} \
             -m limit --limit 10/s -j NFLOG --nflog-prefix {prefix} --nflog-group {NFLOG_WAKEUP_GROUP} \
             --nflog-threshold {BATCH}\n\
             COMMIT\n"
        );
        self.iptables.execute_v4v6(&cmd)
    }
}

impl Drop for WakeupController {
    fn drop(&mut self) {
        if let Some(listener) = self.listener.take() {
            let _ = listener.unsubscribe(NFLOG_WAKEUP_GROUP);
        }
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn push_nla(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
        let len = (4 + payload.len()) as u16;
        buf.extend_from_slice(&len.to_ne_bytes());
        buf.extend_from_slice(&nla_type.to_ne_bytes());
        buf.extend_from_slice(payload);
        let aligned = align4(buf.len());
        buf.resize(aligned, 0);
    }

    #[test]
    fn test_parse_wakeup_nflog_attrs_ipv4_tcp() {
        let mut attrs = Vec::new();
        // NFULA_PACKET_HDR: ETH_P_IP (0x0800), hook=1, pad=0
        push_nla(&mut attrs, NFULA_PACKET_HDR, &[0x08, 0x00, 0x01, 0x00]);
        // NFULA_PREFIX
        push_nla(&mut attrs, NFULA_PREFIX, b"iface:wlan0\0");
        // NFULA_UID = 10123
        push_nla(&mut attrs, NFULA_UID, &10123u32.to_be_bytes());
        // NFULA_GID = 3003
        push_nla(&mut attrs, NFULA_GID, &3003u32.to_be_bytes());
        // NFULA_HWADDR: len=6, pad=0, mac=aa:bb:cc:dd:ee:ff
        push_nla(
            &mut attrs,
            NFULA_HWADDR,
            &[0x00, 0x06, 0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0, 0],
        );
        // NFULA_PAYLOAD: 20B IPv4 + 20B TCP
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 50]);
        pkt[16..20].copy_from_slice(&[8, 8, 8, 8]);
        pkt[20..22].copy_from_slice(&51234u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        push_nla(&mut attrs, NFULA_PAYLOAD, &pkt);

        let args = parse_wakeup_nflog_attrs(&attrs);
        assert_eq!(args.prefix, "iface:wlan0");
        assert_eq!(args.uid, 10123);
        assert_eq!(args.gid, 3003);
        assert_eq!(args.ethertype, ETH_P_IP as i32);
        assert_eq!(args.ip_next_header, IPPROTO_TCP as i32);
        assert_eq!(args.src_ip, "192.168.1.50");
        assert_eq!(args.dst_ip, "8.8.8.8");
        assert_eq!(args.src_port, 51234);
        assert_eq!(args.dst_port, 443);
        assert_eq!(args.dst_hw, vec![0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    }

    #[test]
    fn test_wakeup_controller_rules_and_validation() {
        struct MockRunner(Arc<Mutex<Vec<String>>>);
        impl WakeupIptablesRunner for MockRunner {
            fn execute_v4v6(&self, cmd: &str) -> Result<(), WakeupError> {
                self.0.lock().unwrap().push(cmd.to_string());
                Ok(())
            }
        }

        let cmds = Arc::new(Mutex::new(Vec::new()));
        let ctrl = WakeupController::with_runner(
            Arc::new(|_| {}),
            Box::new(MockRunner(cmds.clone())),
        );
        ctrl.add_interface("wlan0", "iface:wlan0", 0x100, 0xFFFF)
            .unwrap();
        ctrl.remove_interface("wlan0", "iface:wlan0", 0x100, 0xFFFF)
            .unwrap();
        assert!(ctrl.add_interface("bad iface!", "p", 0, 0).is_err());

        let log = cmds.lock().unwrap();
        assert_eq!(log.len(), 2);
        assert!(log[0].contains("-A wakeupctrl_mangle_INPUT -i wlan0"));
        assert!(log[1].contains("-D wakeupctrl_mangle_INPUT -i wlan0"));
    }
}
