// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Pure Rust `FwmarkServer` listening on init-inherited `/dev/socket/fwmarkd`
//! (`ANDROID_SOCKET_fwmarkd`), handling `accept4`, `recvmsg` (`SCM_RIGHTS`),
//! `SO_PEERCRED`, and `SO_MARK` getsockopt/setsockopt.
//!
//! Zero external crate dependencies (`std` + raw POSIX syscalls only).

use std::env;
use std::ffi::{c_int, c_void};
use std::io::Error as IoError;
use std::mem::size_of;
use std::os::unix::io::RawFd;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::fwmark_bits::{fwmark_decode, fwmark_encode};
use crate::network_ctrl::{NetworkController, Permission, NETID_UNSET};

// ---------------------------------------------------------------------------
// POSIX / Linux aarch64 Constants
// ---------------------------------------------------------------------------

pub const SOCKET_NAME: &str = "fwmarkd";
pub const ANDROID_SOCKET_ENV: &str = "ANDROID_SOCKET_fwmarkd";

const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;

const SOCK_CLOEXEC: c_int = 0x80000;
const SOL_SOCKET: c_int = 1;
const SCM_RIGHTS: c_int = 1;

const SO_PEERCRED: c_int = 17;
const SO_RCVTIMEO: c_int = 20;
const SO_SNDTIMEO: c_int = 21;
const SO_MARK: c_int = 36;
const SO_DOMAIN: c_int = 39;

const FWMARK_UPPER_PRESERVE_MASK: u32 = 0xFFE0_0000;

#[repr(C)]
#[derive(Clone, Copy)]
struct Timeval {
    tv_sec: i64,
    tv_usec: i64,
}

const MSG_NOSIGNAL: c_int = 0x4000;
const MSG_CMSG_CLOEXEC: c_int = 0x4000_0000;

const EPERM: i32 = 1;
const EINTR: i32 = 4;
const EIO: i32 = 5;
const EBADF: i32 = 9;
const EINVAL: i32 = 22;
const EPROTO: i32 = 71;
const EBADMSG: i32 = 74;
const EAFNOSUPPORT: i32 = 97;
const ESHUTDOWN: i32 = 108;

// ---------------------------------------------------------------------------
// Raw POSIX FFI structs & declarations (Linux LP64 / Bionic aarch64)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
struct IoVec {
    iov_base: *mut c_void,
    iov_len: usize,
}

#[repr(C)]
struct MsgHdr {
    msg_name: *mut c_void,
    msg_namelen: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: usize,
    msg_control: *mut c_void,
    msg_controllen: usize,
    msg_flags: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CmsgHdr {
    cmsg_len: usize,
    cmsg_level: c_int,
    cmsg_type: c_int,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

extern "C" {
    fn listen(sockfd: c_int, backlog: c_int) -> c_int;
    fn accept4(sockfd: c_int, addr: *mut c_void, addrlen: *mut u32, flags: c_int) -> c_int;
    fn recvmsg(sockfd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
    fn send(sockfd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    fn getsockopt(
        sockfd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> c_int;
    fn setsockopt(
        sockfd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    fn close(fd: c_int) -> c_int;
}

#[inline]
fn last_errno() -> i32 {
    IoError::last_os_error().raw_os_error().unwrap_or(EIO)
}

#[inline]
const fn cmsg_align(len: usize) -> usize {
    let align = size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

#[inline]
const fn cmsg_space(len: usize) -> usize {
    cmsg_align(len) + cmsg_align(size_of::<CmsgHdr>())
}

// ---------------------------------------------------------------------------
// FwmarkCommand Wire ABI
// ---------------------------------------------------------------------------

/// Command opcodes matching `FwmarkCommand.h` + Android 17 extensions.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FwmarkCmdId {
    OnAccept = 0,
    OnConnect = 1,
    SelectNetwork = 2,
    ProtectFromVpn = 3,
    SelectForUser = 4,
    TagSocket = 5,
    UntagSocket = 6,
    OnSendmmsg = 7,
    OnSendmsg = 8,
    OnSendto = 9,
    QueryUserAccess = 10,
    SetCounterSet = 11,
    OnConnectComplete = 12,
}

impl FwmarkCmdId {
    pub const fn from_i32(v: i32) -> Option<Self> {
        match v {
            0 => Some(Self::OnAccept),
            1 => Some(Self::OnConnect),
            2 => Some(Self::SelectNetwork),
            3 => Some(Self::ProtectFromVpn),
            4 => Some(Self::SelectForUser),
            5 => Some(Self::TagSocket),
            6 => Some(Self::UntagSocket),
            7 => Some(Self::OnSendmmsg),
            8 => Some(Self::OnSendmsg),
            9 => Some(Self::OnSendto),
            10 => Some(Self::QueryUserAccess),
            11 => Some(Self::SetCounterSet),
            12 => Some(Self::OnConnectComplete),
            _ => None,
        }
    }
}

/// Wire layout of `struct sockaddr_in6` (28 bytes on Linux aarch64).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SockAddrIn6 {
    pub sin6_family: u16,
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
}

/// Wire-compatible `struct FwmarkCommand` (44 bytes on Linux LP64 / aarch64).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FwmarkCommand {
    pub cmd_id: i32,
    pub net_id: u32,
    pub uid: u32,
    pub tag: u32,
    pub addr: SockAddrIn6,
}

impl FwmarkCommand {
    #[inline]
    pub const fn is_supported_family(family: i32) -> bool {
        family == AF_INET || family == AF_INET6
    }

    #[inline]
    pub const fn is_ipv6_link_local(&self) -> bool {
        self.addr.sin6_addr[0] == 0xfe && (self.addr.sin6_addr[1] & 0xc0) == 0x80
    }
}

// ---------------------------------------------------------------------------
// Socket Tagging / CounterSet / Connect-Complete Hook
// ---------------------------------------------------------------------------

/// Optional hook for BPF TrafficController tagging and connect telemetry.
pub trait SocketTagger: Send + Sync {
    fn tag_socket(&self, _sock_fd: RawFd, _tag: u32, _uid: u32, _caller_uid: u32) -> i32 {
        0
    }

    fn untag_socket(&self, _sock_fd: RawFd) -> i32 {
        0
    }

    fn set_counter_set(&self, _counter_set: u32, _uid: u32) -> i32 {
        0
    }

    fn on_connect_complete(
        &self,
        _net_id: u32,
        _uid: u32,
        _addr: &SockAddrIn6,
        _errno_val: i32,
    ) {
    }
}

#[derive(Debug, Default)]
pub struct NoopSocketTagger;

impl SocketTagger for NoopSocketTagger {}

// ---------------------------------------------------------------------------
// Socket Helper Functions
// ---------------------------------------------------------------------------

pub fn get_peer_cred(fd: RawFd) -> Result<PeerCred, i32> {
    let mut cred = PeerCred::default();
    let mut len = size_of::<PeerCred>() as u32;
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut cred as *mut PeerCred).cast::<c_void>(),
            &mut len,
        )
    };
    if rc == -1 {
        Err(-last_errno())
    } else {
        Ok(cred)
    }
}

pub fn get_socket_domain(fd: RawFd) -> Result<i32, i32> {
    let mut family: c_int = 0;
    let mut len = size_of::<c_int>() as u32;
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_DOMAIN,
            (&mut family as *mut c_int).cast::<c_void>(),
            &mut len,
        )
    };
    if rc == -1 {
        Err(-last_errno())
    } else {
        Ok(family)
    }
}

pub fn get_socket_mark(fd: RawFd) -> Result<u32, i32> {
    let mut mark: u32 = 0;
    let mut len = size_of::<u32>() as u32;
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_MARK,
            (&mut mark as *mut u32).cast::<c_void>(),
            &mut len,
        )
    };
    if rc == -1 {
        Err(-last_errno())
    } else {
        Ok(mark)
    }
}

pub fn set_socket_mark(fd: RawFd, mark: u32) -> Result<(), i32> {
    let rc = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_MARK,
            (&mark as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        )
    };
    if rc == -1 {
        Err(-last_errno())
    } else {
        Ok(())
    }
}

/// Receives one `FwmarkCommand` and at most one `SCM_RIGHTS` file descriptor.
pub fn recv_command_and_fd(client_fd: RawFd) -> Result<(FwmarkCommand, Option<RawFd>), i32> {
    let mut cmd = FwmarkCommand::default();
    let mut iov = IoVec {
        iov_base: (&mut cmd as *mut FwmarkCommand).cast::<c_void>(),
        iov_len: size_of::<FwmarkCommand>(),
    };

    // Room for 4 fds in control buffer so we can detect >1 fd and close extras cleanly.
    const MAX_FDS: usize = 4;
    let mut ctrl_buf = [0usize; cmsg_space(size_of::<RawFd>() * MAX_FDS) / size_of::<usize>() + 1];

    let mut msg = MsgHdr {
        msg_name: ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: ctrl_buf.as_mut_ptr().cast::<c_void>(),
        msg_controllen: ctrl_buf.len() * size_of::<usize>(),
        msg_flags: 0,
    };

    let n = loop {
        let r = unsafe { recvmsg(client_fd, &mut msg, MSG_CMSG_CLOEXEC) };
        if r < 0 && last_errno() == EINTR {
            continue;
        }
        break r;
    };

    if n < 0 {
        return Err(-last_errno());
    }
    if n == 0 {
        return Err(-ESHUTDOWN);
    }

    // Extract any SCM_RIGHTS fds even if message length is bad so we never leak fds.
    let mut received_fds: Vec<RawFd> = Vec::new();
    let ctrl_base = ctrl_buf.as_ptr().cast::<u8>();
    let ctrl_len = msg.msg_controllen;
    let mut offset = 0usize;

    while offset + size_of::<CmsgHdr>() <= ctrl_len {
        let hdr = unsafe { ptr::read_unaligned(ctrl_base.add(offset).cast::<CmsgHdr>()) };
        let Some(end) = offset.checked_add(hdr.cmsg_len) else {
            break;
        };
        if hdr.cmsg_len < size_of::<CmsgHdr>() || end > ctrl_len {
            break;
        }
        if hdr.cmsg_level == SOL_SOCKET && hdr.cmsg_type == SCM_RIGHTS {
            let data_off = offset + cmsg_align(size_of::<CmsgHdr>());
            if hdr.cmsg_len > cmsg_align(size_of::<CmsgHdr>()) {
                let data_bytes = hdr.cmsg_len - cmsg_align(size_of::<CmsgHdr>());
                let fd_count = data_bytes / size_of::<RawFd>();
                for i in 0..fd_count {
                    let fd_ptr = unsafe { ctrl_base.add(data_off + i * size_of::<RawFd>()) };
                    let fd = unsafe { ptr::read_unaligned(fd_ptr.cast::<RawFd>()) };
                    received_fds.push(fd);
                }
            }
        }
        let step = cmsg_align(hdr.cmsg_len);
        if step == 0 {
            break;
        }
        offset = offset.saturating_add(step);
    }

    if n as usize != size_of::<FwmarkCommand>() {
        for fd in received_fds {
            if fd >= 0 {
                unsafe {
                    close(fd);
                }
            }
        }
        return Err(-EBADMSG);
    }

    if received_fds.len() > 1 {
        for fd in received_fds {
            if fd >= 0 {
                unsafe {
                    close(fd);
                }
            }
        }
        return Err(-EBADF);
    }

    let opt_fd = received_fds.pop();
    if matches!(opt_fd, Some(fd) if fd < 0) {
        return Err(-EBADF);
    }

    Ok((cmd, opt_fd))
}

fn send_error_reply(client_fd: RawFd, error: i32) {
    let bytes = error.to_ne_bytes();
    let mut sent = 0usize;
    while sent < bytes.len() {
        let r = unsafe {
            send(
                client_fd,
                bytes.as_ptr().add(sent).cast::<c_void>(),
                bytes.len() - sent,
                MSG_NOSIGNAL,
            )
        };
        if r < 0 {
            if last_errno() == EINTR {
                continue;
            }
            break;
        }
        if r == 0 {
            break;
        }
        sent += r as usize;
    }
}

// ---------------------------------------------------------------------------
// FwmarkServer
// ---------------------------------------------------------------------------

/// Unix domain socket server handling `/dev/socket/fwmarkd` requests.
pub struct FwmarkServer {
    listen_fd: RawFd,
    owns_fd: bool,
    controller: Arc<NetworkController>,
    tagger: Arc<dyn SocketTagger>,
    running: AtomicBool,
}

impl FwmarkServer {
    /// Creates a `FwmarkServer` using the init-inherited `ANDROID_SOCKET_fwmarkd` fd.
    pub fn from_android_env(controller: Arc<NetworkController>) -> Result<Self, i32> {
        let raw = env::var(ANDROID_SOCKET_ENV).map_err(|_| -EINVAL)?;
        let fd: RawFd = raw.parse().map_err(|_| -EINVAL)?;
        if fd < 0 {
            return Err(-EBADF);
        }
        Ok(Self {
            listen_fd: fd,
            owns_fd: false,
            controller,
            tagger: Arc::new(NoopSocketTagger),
            running: AtomicBool::new(false),
        })
    }

    /// Creates a `FwmarkServer` bound to an existing listening socket fd.
    pub fn from_raw_fd(listen_fd: RawFd, owns_fd: bool, controller: Arc<NetworkController>) -> Self {
        Self {
            listen_fd,
            owns_fd,
            controller,
            tagger: Arc::new(NoopSocketTagger),
            running: AtomicBool::new(false),
        }
    }

    pub fn with_tagger(mut self, tagger: Arc<dyn SocketTagger>) -> Self {
        self.tagger = tagger;
        self
    }

    pub fn listen_fd(&self) -> RawFd {
        self.listen_fd
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::Release);
    }

    /// Blocking accept loop servicing incoming `fwmarkd` clients until `stop()`.
    pub fn run(&self) -> Result<(), i32> {
        // init binds `/dev/socket/fwmarkd` without calling listen(); do so before accept4().
        if unsafe { listen(self.listen_fd, 128) } < 0 {
            let err = last_errno();
            return Err(-err);
        }
        self.running.store(true, Ordering::Release);
        while self.running.load(Ordering::Acquire) {
            let client_fd = unsafe {
                accept4(
                    self.listen_fd,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    SOCK_CLOEXEC,
                )
            };
            if client_fd < 0 {
                let err = last_errno();
                if err == EINTR {
                    continue;
                }
                if !self.running.load(Ordering::Acquire) {
                    return Ok(());
                }
                return Err(-err);
            }
            // Bound per-client recvmsg/send so one stalled client cannot freeze fwmarkd.
            let tv = Timeval {
                tv_sec: 2,
                tv_usec: 0,
            };
            unsafe {
                let _ = setsockopt(
                    client_fd,
                    SOL_SOCKET,
                    SO_RCVTIMEO,
                    (&tv as *const Timeval).cast::<c_void>(),
                    size_of::<Timeval>() as u32,
                );
                let _ = setsockopt(
                    client_fd,
                    SOL_SOCKET,
                    SO_SNDTIMEO,
                    (&tv as *const Timeval).cast::<c_void>(),
                    size_of::<Timeval>() as u32,
                );
            }
            let _ = self.handle_client(client_fd);
            unsafe {
                close(client_fd);
            }
        }
        Ok(())
    }

    /// Handles a single accepted client connection: reads command + fd,
    /// processes the opcode, closes the transferred fd, and replies with `i32`.
    pub fn handle_client(&self, client_fd: RawFd) -> i32 {
        let peer = match get_peer_cred(client_fd) {
            Ok(p) => p,
            Err(e) => {
                send_error_reply(client_fd, e);
                return e;
            }
        };

        let (cmd, socket_fd) = match recv_command_and_fd(client_fd) {
            Ok(pair) => pair,
            Err(e) => {
                send_error_reply(client_fd, e);
                return e;
            }
        };

        let result = self.process_command(&cmd, peer, socket_fd);

        if let Some(fd) = socket_fd {
            if fd >= 0 {
                unsafe {
                    close(fd);
                }
            }
        }

        // Always send response so client never hangs waiting for reply.
        send_error_reply(client_fd, result);
        result
    }

    /// Pure command dispatcher usable both by live socket handling and unit tests.
    pub fn process_command(
        &self,
        cmd: &FwmarkCommand,
        peer: PeerCred,
        socket_fd: Option<RawFd>,
    ) -> i32 {
        let Some(opcode) = FwmarkCmdId::from_i32(cmd.cmd_id) else {
            return -EPROTO;
        };

        // Opcodes that do not require an attached socket fd:
        match opcode {
            FwmarkCmdId::QueryUserAccess => {
                let perm = self.controller.get_permission_for_user(peer.uid);
                if !perm.contains(Permission::SYSTEM) {
                    return -EPERM;
                }
                return match self.controller.check_user_network_access(cmd.uid, cmd.net_id) {
                    Ok(()) => 0,
                    Err(e) => e,
                };
            }
            FwmarkCmdId::SetCounterSet => {
                let perm = self.controller.get_permission_for_user(peer.uid);
                if !perm.contains(Permission::SYSTEM) {
                    return -EPERM;
                }
                return self.tagger.set_counter_set(cmd.tag, cmd.uid);
            }
            FwmarkCmdId::OnConnectComplete => {
                self.tagger
                    .on_connect_complete(cmd.net_id, peer.uid, &cmd.addr, cmd.tag as i32);
                return 0;
            }
            _ => {}
        }

        let Some(fd) = socket_fd else {
            return -EBADF;
        };

        let family = match get_socket_domain(fd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        if !FwmarkCommand::is_supported_family(family) {
            return -EAFNOSUPPORT;
        }

        let raw_mark = match get_socket_mark(fd) {
            Ok(m) => m,
            Err(e) => return e,
        };

        let mut permission = self.controller.get_permission_for_user(peer.uid);
        let mut fwmark = fwmark_decode(raw_mark);

        match opcode {
            FwmarkCmdId::OnAccept => {
                permission = permission.union(Permission::from_bits(fwmark.permission));
            }
            FwmarkCmdId::OnConnect => {
                if fwmark.explicitly_selected == 0 {
                    if family == AF_INET6
                        && cmd.addr.sin6_scope_id != 0
                        && cmd.is_ipv6_link_local()
                    {
                        fwmark.net_id = self
                            .controller
                            .get_network_for_ifindex(cmd.addr.sin6_scope_id)
                            as u16;
                    } else if fwmark.protected_from_vpn == 0 {
                        fwmark.net_id = self.controller.get_network_for_connect(peer.uid) as u16;
                    } else if !self.controller.is_virtual_network(u32::from(fwmark.net_id)) {
                        fwmark.net_id = self.controller.get_default_network() as u16;
                    }
                }
            }
            FwmarkCmdId::OnSendmmsg | FwmarkCmdId::OnSendmsg | FwmarkCmdId::OnSendto => {
                return 0;
            }
            FwmarkCmdId::SelectNetwork => {
                fwmark.net_id = cmd.net_id as u16;
                if cmd.net_id == NETID_UNSET {
                    fwmark.explicitly_selected = 0;
                    fwmark.protected_from_vpn = 0;
                    permission = Permission::NONE;
                } else {
                    if let Err(err) = self
                        .controller
                        .check_user_network_access(peer.uid, cmd.net_id)
                    {
                        return err;
                    }
                    fwmark.explicitly_selected = 1;
                    fwmark.protected_from_vpn =
                        u8::from(self.controller.can_protect(peer.uid, cmd.net_id));
                }
            }
            FwmarkCmdId::ProtectFromVpn => {
                if !self
                    .controller
                    .can_protect(peer.uid, u32::from(fwmark.net_id))
                {
                    return -EPERM;
                }
                if fwmark.explicitly_selected == 0
                    && self.controller.is_virtual_network(u32::from(fwmark.net_id))
                {
                    fwmark.net_id = self.controller.get_default_network() as u16;
                }
                fwmark.protected_from_vpn = 1;
                permission = permission.union(Permission::from_bits(fwmark.permission));
            }
            FwmarkCmdId::SelectForUser => {
                if !permission.contains(Permission::SYSTEM) {
                    return -EPERM;
                }
                fwmark.net_id = self.controller.get_network_for_user(cmd.uid) as u16;
                fwmark.protected_from_vpn = 1;
            }
            FwmarkCmdId::TagSocket => {
                let tag_uid = if cmd.uid as i32 == -1 {
                    peer.uid
                } else {
                    cmd.uid
                };
                return self.tagger.tag_socket(fd, cmd.tag, tag_uid, peer.uid);
            }
            FwmarkCmdId::UntagSocket => {
                return self.tagger.untag_socket(fd);
            }
            FwmarkCmdId::QueryUserAccess
            | FwmarkCmdId::SetCounterSet
            | FwmarkCmdId::OnConnectComplete => unreachable!(),
        }

        fwmark.permission = permission.bits();
        let new_mark = (raw_mark & FWMARK_UPPER_PRESERVE_MASK) | fwmark_encode(fwmark);
        match set_socket_mark(fd, new_mark) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }
}

impl Drop for FwmarkServer {
    fn drop(&mut self) {
        self.stop();
        if self.owns_fd && self.listen_fd >= 0 {
            unsafe {
                close(self.listen_fd);
            }
            self.listen_fd = -1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_ctrl::NativeVpnType;

    #[test]
    fn fwmark_command_layout_and_link_local() {
        assert_eq!(size_of::<SockAddrIn6>(), 28);
        assert_eq!(size_of::<FwmarkCommand>(), 44);
        assert!(FwmarkCommand::is_supported_family(AF_INET));
        assert!(FwmarkCommand::is_supported_family(AF_INET6));
        assert!(!FwmarkCommand::is_supported_family(1));

        let mut cmd = FwmarkCommand::default();
        cmd.addr.sin6_addr[0] = 0xfe;
        cmd.addr.sin6_addr[1] = 0x80;
        assert!(cmd.is_ipv6_link_local());

        cmd.addr.sin6_addr[1] = 0x00;
        assert!(!cmd.is_ipv6_link_local());
    }

    #[test]
    fn query_user_access_and_counter_set_opcodes() {
        let ctrl = Arc::new(NetworkController::new());
        ctrl.create_physical_network(100, Permission::NONE, false)
            .unwrap();
        ctrl.create_physical_network(101, Permission::NETWORK, false)
            .unwrap();
        ctrl.create_virtual_network(105, true, NativeVpnType::Service, false)
            .unwrap();

        let srv = FwmarkServer::from_raw_fd(-1, false, Arc::clone(&ctrl));
        let sys_peer = PeerCred {
            pid: 1,
            uid: 1000,
            gid: 1000,
        };
        let app_peer = PeerCred {
            pid: 2,
            uid: 10050,
            gid: 10050,
        };

        let query_ok = FwmarkCommand {
            cmd_id: FwmarkCmdId::QueryUserAccess as i32,
            net_id: 100,
            uid: 10050,
            ..FwmarkCommand::default()
        };
        assert_eq!(srv.process_command(&query_ok, sys_peer, None), 0);
        assert_eq!(srv.process_command(&query_ok, app_peer, None), -EPERM);

        let query_denied = FwmarkCommand {
            cmd_id: FwmarkCmdId::QueryUserAccess as i32,
            net_id: 101,
            uid: 10050,
            ..FwmarkCommand::default()
        };
        assert_eq!(srv.process_command(&query_denied, sys_peer, None), -13); // -EACCES

        let counter_cmd = FwmarkCommand {
            cmd_id: FwmarkCmdId::SetCounterSet as i32,
            uid: 10050,
            tag: 1,
            ..FwmarkCommand::default()
        };
        assert_eq!(srv.process_command(&counter_cmd, sys_peer, None), 0);
        assert_eq!(srv.process_command(&counter_cmd, app_peer, None), -EPERM);

        let connect_done = FwmarkCommand {
            cmd_id: FwmarkCmdId::OnConnectComplete as i32,
            net_id: 100,
            ..FwmarkCommand::default()
        };
        assert_eq!(srv.process_command(&connect_done, app_peer, None), 0);

        let unknown = FwmarkCommand {
            cmd_id: 99,
            ..FwmarkCommand::default()
        };
        assert_eq!(srv.process_command(&unknown, sys_peer, None), -EPROTO);
    }
}
