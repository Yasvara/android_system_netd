// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Pure Rust `SockDiag` with dual `NETLINK_INET_DIAG` sockets (`sock_fd` for
//! dumps and `write_sock_fd` for `SOCK_DESTROY`), bytecode filter construction,
//! and live TCP/UDP socket teardown.
//!
//! Zero external crate dependencies (`std` + raw POSIX syscalls only).

use std::ffi::{c_int, c_void};
use std::io::Error as IoError;
use std::mem::size_of;
use std::net::IpAddr;
use std::ptr;

use crate::fwmark_bits::{fwmark_encode, FwmarkFields};
use crate::sock_diag_parse::{
    is_loopback_socket, parse_inet_diag_attrs, AF_INET, AF_INET6, INET_DIAG_INFO,
    INET_DIAG_MSG_LEN, NLMSG_HDRLEN, SOCK_DIAG_BY_FAMILY,
};

// ---------------------------------------------------------------------------
// Linux Netlink & INET_DIAG Constants
// ---------------------------------------------------------------------------

const PF_NETLINK: c_int = 16;
const AF_NETLINK: u16 = 16;
const SOCK_DGRAM: c_int = 2;
const SOCK_CLOEXEC: c_int = 0x80000;
const NETLINK_INET_DIAG: c_int = 4;

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

pub const SOCK_DESTROY: u16 = 21;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_ALIGNTO: usize = 4;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ROOT: u16 = 0x0100;
const NLM_F_MATCH: u16 = 0x0200;
const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

const INET_DIAG_REQ_BYTECODE: u16 = 2;

pub const INET_DIAG_BC_JMP: u8 = 1;
pub const INET_DIAG_BC_S_COND: u8 = 7;
pub const INET_DIAG_BC_MARK_COND: u8 = 10;

pub const TCP_ESTABLISHED: u32 = 1;
pub const TCP_SYN_SENT: u32 = 2;
pub const TCP_SYN_RECV: u32 = 3;
pub const TCP_TIME_WAIT: u32 = 6;
pub const TCP_CLOSE: u32 = 7;

pub const LIVE_TCP_STATES: u32 =
    (1 << TCP_ESTABLISHED) | (1 << TCP_SYN_SENT) | (1 << TCP_SYN_RECV);

const MSG_PEEK: c_int = 0x02;
const MSG_DONTWAIT: c_int = 0x40;

const EINTR: i32 = 4;
const EIO: i32 = 5;
const EAGAIN: i32 = 11;
const EINVAL: i32 = 22;
const EBADFD: i32 = 77;
const EAFNOSUPPORT: i32 = 97;

const DUMP_BUFFER_SIZE: usize = 16 * 1024;

// ---------------------------------------------------------------------------
// Linux Netlink / inet_diag UAPI Structs
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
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
struct NlMsgErr {
    error: i32,
    msg: NlMsgHdr,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct InetDiagSockId {
    pub idiag_sport: u16,
    pub idiag_dport: u16,
    pub idiag_src: [u32; 4],
    pub idiag_dst: [u32; 4],
    pub idiag_if: u32,
    pub idiag_cookie: [u32; 2],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct InetDiagReqV2 {
    pub sdiag_family: u8,
    pub sdiag_protocol: u8,
    pub idiag_ext: u8,
    pub pad: u8,
    pub idiag_states: u32,
    pub id: InetDiagSockId,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct InetDiagMsg {
    pub idiag_family: u8,
    pub idiag_state: u8,
    pub idiag_timer: u8,
    pub idiag_retrans: u8,
    pub id: InetDiagSockId,
    pub idiag_expires: u32,
    pub idiag_rqueue: u32,
    pub idiag_wqueue: u32,
    pub idiag_uid: u32,
    pub idiag_inode: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct NlAttr {
    nla_len: u16,
    nla_type: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct InetDiagBcOp {
    code: u8,
    yes: u8,
    no: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct InetDiagHostCond {
    family: u8,
    prefix_len: u8,
    port: i32,
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
struct DestroyRequest {
    nlh: NlMsgHdr,
    req: InetDiagReqV2,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IoVec {
    iov_base: *const c_void,
    iov_len: usize,
}

extern "C" {
    fn socket(domain: c_int, sock_type: c_int, protocol: c_int) -> c_int;
    fn connect(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn writev(fd: c_int, iov: *const crate::netlink_cmd::IoVec, iovcnt: c_int) -> isize;
    fn recv(sockfd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn close(fd: c_int) -> c_int;
}

#[inline]
fn last_errno() -> i32 {
    IoError::last_os_error().raw_os_error().unwrap_or(EIO)
}

#[inline]
const fn nlmsg_align(len: usize) -> usize {
    (len + NLMSG_ALIGNTO - 1) & !(NLMSG_ALIGNTO - 1)
}

fn check_netlink_error(fd: c_int) -> Result<(), i32> {
    #[repr(C, packed)]
    struct Ack {
        h: NlMsgHdr,
        err: NlMsgErr,
    }
    let mut ack = Ack {
        h: NlMsgHdr::default(),
        err: NlMsgErr::default(),
    };
    let n = unsafe {
        recv(
            fd,
            (&mut ack as *mut Ack).cast::<c_void>(),
            size_of::<Ack>(),
            MSG_DONTWAIT | MSG_PEEK,
        )
    };
    if n == -1 {
        let err = last_errno();
        return if err == EAGAIN { Ok(()) } else { Err(-err) };
    }
    if n as usize == size_of::<Ack>() && ack.h.nlmsg_type == NLMSG_ERROR {
        let _ = unsafe {
            recv(
                fd,
                (&mut ack as *mut Ack).cast::<c_void>(),
                size_of::<Ack>(),
                0,
            )
        };
        let code = ack.err.error;
        return if code == 0 { Ok(()) } else { Err(code) };
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Bytecode Filter Builders (pure, bounds-checked)
// ---------------------------------------------------------------------------

/// Builds an `INET_DIAG_REQ_BYTECODE` netlink attribute filtering sockets whose
/// source address matches `addr` (supports IPv4-mapped IPv6 when `family == AF_INET6`).
pub fn build_addr_bytecode_attr(family: u8, addr: IpAddr) -> Result<Vec<u8>, i32> {
    let addr_bytes: Vec<u8> = match (addr, family) {
        (IpAddr::V4(v4), f) if f == AF_INET => v4.octets().to_vec(),
        (IpAddr::V4(v4), f) if f == AF_INET6 => {
            let mut mapped = [0u8; 16];
            mapped[10] = 0xff;
            mapped[11] = 0xff;
            mapped[12..16].copy_from_slice(&v4.octets());
            mapped.to_vec()
        }
        (IpAddr::V6(v6), f) if f == AF_INET6 => v6.octets().to_vec(),
        _ => return Err(-EAFNOSUPPORT),
    };

    let addr_len = addr_bytes.len();
    let prefix_len = (addr_len * 8) as u8;
    let yes_jump = (size_of::<InetDiagBcOp>() + size_of::<InetDiagHostCond>() + addr_len) as u8;
    let no_jump = (yes_jump as u16) + 4;

    let nla_len =
        (size_of::<NlAttr>() + size_of::<InetDiagBcOp>() + size_of::<InetDiagHostCond>() + addr_len)
            as u16;

    let nla = NlAttr {
        nla_len,
        nla_type: INET_DIAG_REQ_BYTECODE,
    };
    let op = InetDiagBcOp {
        code: INET_DIAG_BC_S_COND,
        yes: yes_jump,
        no: no_jump,
    };
    let cond = InetDiagHostCond {
        family,
        prefix_len,
        port: -1,
    };

    let mut buf = Vec::with_capacity(nlmsg_align(nla_len as usize));
    buf.extend_from_slice(&nla.nla_len.to_ne_bytes());
    buf.extend_from_slice(&nla.nla_type.to_ne_bytes());
    buf.push(op.code);
    buf.push(op.yes);
    buf.extend_from_slice(&op.no.to_ne_bytes());
    buf.push(cond.family);
    buf.push(cond.prefix_len);
    buf.extend_from_slice(&[0u8; 2]); // struct inet_diag_hostcond padding before port
    buf.extend_from_slice(&cond.port.to_ne_bytes());
    buf.extend_from_slice(&addr_bytes);

    let aligned = nlmsg_align(buf.len());
    buf.resize(aligned, 0);
    Ok(buf)
}

/// Builds an `INET_DIAG_REQ_BYTECODE` netlink attribute selecting sockets on
/// `net_id` that lack `(explicitly_selected && permission)`.
pub fn build_permission_bytecode_attr(net_id: u32, permission: u8) -> Vec<u8> {
    const MATCH_LEN: u8 = 12; // InetDiagBcOp (4) + mark (4) + mask (4)
    const JMP_LEN: u8 = 4;
    const REJECT_OFFSET: u16 = 4;
    const BYTECODE_LEN: u16 = (MATCH_LEN as u16) * 2 + (JMP_LEN as u16); // 28

    let net_id_mark = fwmark_encode(FwmarkFields {
        net_id: net_id as u16,
        ..FwmarkFields::default()
    });
    let net_id_mask = fwmark_encode(FwmarkFields {
        net_id: 0xffff,
        ..FwmarkFields::default()
    });
    let control_mark = fwmark_encode(FwmarkFields {
        explicitly_selected: 1,
        permission,
        ..FwmarkFields::default()
    });

    let nla_len = (size_of::<NlAttr>() as u16) + BYTECODE_LEN;
    let mut buf = Vec::with_capacity(nla_len as usize);

    // nlattr header
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&INET_DIAG_REQ_BYTECODE.to_ne_bytes());

    // 1. netIdMatch: if netId matches continue, else jump past end (reject)
    buf.push(INET_DIAG_BC_MARK_COND);
    buf.push(MATCH_LEN);
    buf.extend_from_slice(&(BYTECODE_LEN + REJECT_OFFSET).to_ne_bytes());
    buf.extend_from_slice(&net_id_mark.to_ne_bytes());
    buf.extend_from_slice(&net_id_mask.to_ne_bytes());

    // 2. controlMatch: if explicit+permission match go to JMP (reject), else jump to end (accept)
    buf.push(INET_DIAG_BC_MARK_COND);
    buf.push(MATCH_LEN);
    buf.extend_from_slice(&((MATCH_LEN as u16) + (JMP_LEN as u16)).to_ne_bytes());
    buf.extend_from_slice(&control_mark.to_ne_bytes());
    buf.extend_from_slice(&control_mark.to_ne_bytes());

    // 3. controlJump: unconditional reject jump for kernel verifier reachability
    buf.push(INET_DIAG_BC_JMP);
    buf.push(JMP_LEN);
    buf.extend_from_slice(&((JMP_LEN as u16) + REJECT_OFFSET).to_ne_bytes());

    buf
}

// ---------------------------------------------------------------------------
// SockDiag
// ---------------------------------------------------------------------------

/// Dual-socket `NETLINK_INET_DIAG` client for socket inspection and teardown.
pub struct SockDiag {
    sock_fd: c_int,
    write_sock_fd: c_int,
    sockets_destroyed: usize,
}

impl Default for SockDiag {
    fn default() -> Self {
        Self::new()
    }
}

impl SockDiag {
    pub const fn new() -> Self {
        Self {
            sock_fd: -1,
            write_sock_fd: -1,
            sockets_destroyed: 0,
        }
    }

    #[inline]
    pub const fn is_open(&self) -> bool {
        self.sock_fd >= 0 && self.write_sock_fd >= 0
    }

    #[inline]
    pub const fn sockets_destroyed(&self) -> usize {
        self.sockets_destroyed
    }

    /// Opens and connects both `NETLINK_INET_DIAG` sockets (dump + destroy).
    pub fn open(&mut self) -> Result<(), i32> {
        if self.is_open() {
            return Err(-EBADFD);
        }

        self.sock_fd = unsafe { socket(PF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_INET_DIAG) };
        self.write_sock_fd =
            unsafe { socket(PF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_INET_DIAG) };

        if !self.is_open() {
            let err = last_errno();
            self.close();
            return Err(-err);
        }

        let nl = SockAddrNl {
            nl_family: AF_NETLINK,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };

        let rc1 = unsafe {
            connect(
                self.sock_fd,
                (&nl as *const SockAddrNl).cast::<c_void>(),
                size_of::<SockAddrNl>() as u32,
            )
        };
        let rc2 = unsafe {
            connect(
                self.write_sock_fd,
                (&nl as *const SockAddrNl).cast::<c_void>(),
                size_of::<SockAddrNl>() as u32,
            )
        };

        if rc1 == -1 || rc2 == -1 {
            let err = last_errno();
            self.close();
            return Err(-err);
        }

        Ok(())
    }

    pub fn close(&mut self) {
        if self.sock_fd >= 0 {
            unsafe {
                close(self.sock_fd);
            }
            self.sock_fd = -1;
        }
        if self.write_sock_fd >= 0 {
            unsafe {
                close(self.write_sock_fd);
            }
            self.write_sock_fd = -1;
        }
    }

    pub fn is_loopback(msg: &InetDiagMsg) -> bool {
        let mut src = [0u8; 16];
        let mut dst = [0u8; 16];
        for i in 0..4 {
            src[i * 4..i * 4 + 4].copy_from_slice(&msg.id.idiag_src[i].to_ne_bytes());
            dst[i * 4..i * 4 + 4].copy_from_slice(&msg.id.idiag_dst[i].to_ne_bytes());
        }
        is_loopback_socket(msg.idiag_family, &src, &dst)
    }

    pub fn send_dump_request(
        &self,
        proto: u8,
        family: u8,
        extensions: u8,
        states: u32,
        extra_attrs: &[u8],
    ) -> Result<(), i32> {
        if !self.is_open() {
            return Err(-EBADFD);
        }

        let total_len = size_of::<DestroyRequest>() + extra_attrs.len();
        let req = DestroyRequest {
            nlh: NlMsgHdr {
                nlmsg_len: total_len as u32,
                nlmsg_type: SOCK_DIAG_BY_FAMILY,
                nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
                nlmsg_seq: 0,
                nlmsg_pid: 0,
            },
            req: InetDiagReqV2 {
                sdiag_family: family,
                sdiag_protocol: proto,
                idiag_ext: extensions,
                pad: 0,
                idiag_states: states,
                id: InetDiagSockId::default(),
            },
        };

        let iovs = [
            IoVec {
                iov_base: (&req as *const DestroyRequest).cast::<c_void>(),
                iov_len: size_of::<DestroyRequest>(),
            },
            IoVec {
                iov_base: extra_attrs.as_ptr().cast::<c_void>(),
                iov_len: extra_attrs.len(),
            },
        ];
        let iovcnt = if extra_attrs.is_empty() { 1 } else { 2 };

        let written = unsafe { writev(self.sock_fd, iovs.as_ptr().cast(), iovcnt) };
        if written != total_len as isize {
            return Err(-last_errno());
        }

        check_netlink_error(self.sock_fd)
    }

    pub fn send_dump_request_states(
        &self,
        proto: u8,
        family: u8,
        states: u32,
    ) -> Result<(), i32> {
        self.send_dump_request(proto, family, 0, states, &[])
    }

    pub fn send_dump_request_addr(&self, proto: u8, family: u8, addr: IpAddr) -> Result<(), i32> {
        let attr = build_addr_bytecode_attr(family, addr)?;
        let states = !(1u32 << TCP_TIME_WAIT);
        self.send_dump_request(proto, family, 0, states, &attr)
    }

    fn process_netlink_dump<F>(&self, mut on_msg: F) -> Result<(), i32>
    where
        F: FnMut(&[u8]),
    {
        if !self.is_open() {
            return Err(-EBADFD);
        }
        let mut buf = vec![0u8; DUMP_BUFFER_SIZE];

        loop {
            let n = loop {
                let r = unsafe {
                    recv(
                        self.sock_fd,
                        buf.as_mut_ptr().cast::<c_void>(),
                        buf.len(),
                        0,
                    )
                };
                if r < 0 && last_errno() == EINTR {
                    continue;
                }
                break r;
            };
            if n < 0 {
                return Err(-last_errno());
            }
            if n == 0 {
                return Ok(());
            }

            let total = n as usize;
            let mut offset = 0usize;
            while offset + NLMSG_HDRLEN <= total {
                let nlh = unsafe { ptr::read_unaligned(buf.as_ptr().add(offset).cast::<NlMsgHdr>()) };
                let msg_len = nlh.nlmsg_len as usize;
                if msg_len < NLMSG_HDRLEN || offset + msg_len > total {
                    break;
                }
                match nlh.nlmsg_type {
                    NLMSG_DONE => return Ok(()),
                    NLMSG_ERROR => {
                        if msg_len >= NLMSG_HDRLEN + size_of::<i32>() {
                            let err = unsafe {
                                ptr::read_unaligned(
                                    buf.as_ptr().add(offset + NLMSG_HDRLEN).cast::<i32>(),
                                )
                            };
                            if err != 0 {
                                return Err(err);
                            }
                        }
                        return Ok(());
                    }
                    _ => {
                        on_msg(&buf[offset..offset + msg_len]);
                    }
                }
                let step = nlmsg_align(msg_len);
                if step == 0 {
                    break;
                }
                offset = offset.saturating_add(step);
            }
        }
    }

    pub fn sock_destroy(&mut self, proto: u8, msg: &InetDiagMsg) -> Result<(), i32> {
        if !self.is_open() {
            return Err(-EBADFD);
        }
        let req = DestroyRequest {
            nlh: NlMsgHdr {
                nlmsg_len: size_of::<DestroyRequest>() as u32,
                nlmsg_type: SOCK_DESTROY,
                nlmsg_flags: NLM_F_REQUEST,
                nlmsg_seq: 0,
                nlmsg_pid: 0,
            },
            req: InetDiagReqV2 {
                sdiag_family: msg.idiag_family,
                sdiag_protocol: proto,
                idiag_ext: 0,
                pad: 0,
                idiag_states: 1u32.checked_shl(u32::from(msg.idiag_state)).unwrap_or(0),
                id: msg.id,
            },
        };

        let n = unsafe {
            write(
                self.write_sock_fd,
                (&req as *const DestroyRequest).cast::<c_void>(),
                size_of::<DestroyRequest>(),
            )
        };
        if n != size_of::<DestroyRequest>() as isize {
            return Err(-last_errno());
        }

        check_netlink_error(self.write_sock_fd)?;
        self.sockets_destroyed += 1;
        Ok(())
    }

    pub fn read_diag_msg<F>(&mut self, proto: u8, mut should_destroy: F) -> Result<(), i32>
    where
        F: FnMut(u8, &InetDiagMsg) -> bool,
    {
        let mut to_destroy: Vec<InetDiagMsg> = Vec::new();
        self.process_netlink_dump(|raw_msg| {
            if raw_msg.len() < NLMSG_HDRLEN + INET_DIAG_MSG_LEN {
                return;
            }
            let nlh = unsafe { ptr::read_unaligned(raw_msg.as_ptr().cast::<NlMsgHdr>()) };
            if nlh.nlmsg_type != SOCK_DIAG_BY_FAMILY {
                return;
            }
            let msg = unsafe {
                ptr::read_unaligned(raw_msg.as_ptr().add(NLMSG_HDRLEN).cast::<InetDiagMsg>())
            };
            if should_destroy(proto, &msg) {
                to_destroy.push(msg);
            }
        })?;

        for msg in &to_destroy {
            let _ = self.sock_destroy(proto, msg);
        }
        Ok(())
    }

    pub fn read_diag_msg_with_tcp_info<F>(&self, mut callback: F) -> Result<(), i32>
    where
        F: FnMut(u32, &InetDiagMsg, &[u8]),
    {
        self.process_netlink_dump(|raw_msg| {
            let parsed = parse_inet_diag_attrs(raw_msg);
            if parsed.valid == 0 || raw_msg.len() < NLMSG_HDRLEN + INET_DIAG_MSG_LEN {
                return;
            }
            let mark = if parsed.has_mark != 0 {
                parsed.fwmark
            } else {
                0
            };
            let tcp_info_slice: &[u8] = if parsed.has_tcp_info != 0 {
                let start = parsed.tcp_info_offset as usize;
                let end = start.saturating_add(parsed.tcp_info_len as usize);
                if end <= raw_msg.len() {
                    &raw_msg[start..end]
                } else {
                    &[]
                }
            } else {
                &[]
            };
            let msg = unsafe {
                ptr::read_unaligned(raw_msg.as_ptr().add(NLMSG_HDRLEN).cast::<InetDiagMsg>())
            };
            callback(mark, &msg, tcp_info_slice);
        })
    }

    /// Destroys all TCP sockets bound to `addrstr` (matching `ifindex` if non-zero).
    pub fn destroy_sockets(&mut self, addrstr: &str, ifindex: i32) -> Result<usize, i32> {
        let addr: IpAddr = addrstr.parse().map_err(|_| -EINVAL)?;
        self.sockets_destroyed = 0;

        if matches!(addr, IpAddr::V4(_)) {
            self.send_dump_request_addr(IPPROTO_TCP, AF_INET, addr)?;
            self.read_diag_msg(IPPROTO_TCP, |_, msg| {
                ifindex == 0 || ifindex == msg.id.idiag_if as i32
            })?;
        }
        self.send_dump_request_addr(IPPROTO_TCP, AF_INET6, addr)?;
        self.read_diag_msg(IPPROTO_TCP, |_, msg| {
            ifindex == 0 || ifindex == msg.id.idiag_if as i32
        })?;

        Ok(self.sockets_destroyed)
    }

    /// Destroys all live sockets for `proto` and `uid`.
    pub fn destroy_sockets_for_uid(
        &mut self,
        proto: u8,
        uid: u32,
        exclude_loopback: bool,
    ) -> Result<usize, i32> {
        self.sockets_destroyed = 0;
        for family in [AF_INET, AF_INET6] {
            self.send_dump_request_states(proto, family, LIVE_TCP_STATES)?;
            self.read_diag_msg(proto, |_, msg| {
                msg.idiag_uid == uid && !(exclude_loopback && Self::is_loopback(msg))
            })?;
        }
        Ok(self.sockets_destroyed)
    }

    /// Destroys all live TCP sockets matching `should_destroy` and optional kernel bytecode filter.
    pub fn destroy_live_sockets<F>(
        &mut self,
        mut should_destroy: F,
        bytecode_attr: &[u8],
    ) -> Result<(), i32>
    where
        F: FnMut(u8, &InetDiagMsg) -> bool,
    {
        for family in [AF_INET, AF_INET6] {
            self.send_dump_request(IPPROTO_TCP, family, 0, LIVE_TCP_STATES, bytecode_attr)?;
            self.read_diag_msg(IPPROTO_TCP, |proto, msg| should_destroy(proto, msg))?;
        }
        Ok(())
    }

    /// Destroys all live TCP sockets on `net_id` lacking `(explicit && permission)`.
    pub fn destroy_sockets_lacking_permission(
        &mut self,
        net_id: u32,
        permission: u8,
        exclude_loopback: bool,
    ) -> Result<usize, i32> {
        self.sockets_destroyed = 0;
        let bytecode_attr = build_permission_bytecode_attr(net_id, permission);
        self.destroy_live_sockets(
            |_, msg| !(exclude_loopback && Self::is_loopback(msg)),
            &bytecode_attr,
        )?;
        Ok(self.sockets_destroyed)
    }

    /// Destroys UDP sockets on `addrstr` (or all UDP sockets if `addrstr` is empty),
    /// optionally filtered by `ifindex`, `uid`, and loopback exclusion.
    pub fn destroy_udp_sockets(
        &mut self,
        addrstr: &str,
        ifindex: i32,
        uid: Option<u32>,
        exclude_loopback: bool,
    ) -> Result<usize, i32> {
        self.sockets_destroyed = 0;
        let udp_states = (1u32 << TCP_ESTABLISHED) | (1u32 << TCP_CLOSE);

        if addrstr.is_empty() {
            for family in [AF_INET, AF_INET6] {
                self.send_dump_request_states(IPPROTO_UDP, family, udp_states)?;
                self.read_diag_msg(IPPROTO_UDP, |_, msg| {
                    let uid_ok = uid.map(|u| msg.idiag_uid == u).unwrap_or(true);
                    let if_ok = ifindex == 0 || ifindex == msg.id.idiag_if as i32;
                    uid_ok && if_ok && !(exclude_loopback && Self::is_loopback(msg))
                })?;
            }
        } else {
            let addr: IpAddr = addrstr.parse().map_err(|_| -EINVAL)?;
            if matches!(addr, IpAddr::V4(_)) {
                let attr = build_addr_bytecode_attr(AF_INET, addr)?;
                self.send_dump_request(IPPROTO_UDP, AF_INET, 0, udp_states, &attr)?;
                self.read_diag_msg(IPPROTO_UDP, |_, msg| {
                    let uid_ok = uid.map(|u| msg.idiag_uid == u).unwrap_or(true);
                    let if_ok = ifindex == 0 || ifindex == msg.id.idiag_if as i32;
                    uid_ok && if_ok && !(exclude_loopback && Self::is_loopback(msg))
                })?;
            }
            let attr6 = build_addr_bytecode_attr(AF_INET6, addr)?;
            self.send_dump_request(IPPROTO_UDP, AF_INET6, 0, udp_states, &attr6)?;
            self.read_diag_msg(IPPROTO_UDP, |_, msg| {
                let uid_ok = uid.map(|u| msg.idiag_uid == u).unwrap_or(true);
                let if_ok = ifindex == 0 || ifindex == msg.id.idiag_if as i32;
                uid_ok && if_ok && !(exclude_loopback && Self::is_loopback(msg))
            })?;
        }

        Ok(self.sockets_destroyed)
    }

    /// Dumps `struct tcp_info` for all live TCP sockets (`ESTABLISHED | SYN_SENT | SYN_RECV`).
    pub fn get_live_tcp_infos<F>(&self, mut callback: F) -> Result<(), i32>
    where
        F: FnMut(u32, &InetDiagMsg, &[u8]),
    {
        let extensions: u8 = 1u8 << (INET_DIAG_INFO - 1);
        for family in [AF_INET, AF_INET6] {
            self.send_dump_request(IPPROTO_TCP, family, extensions, LIVE_TCP_STATES, &[])?;
            self.read_diag_msg_with_tcp_info(&mut callback)?;
        }
        Ok(())
    }
}

impl Drop for SockDiag {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn uapi_struct_sizes_match_linux_abi() {
        assert_eq!(size_of::<NlMsgHdr>(), 16);
        assert_eq!(size_of::<InetDiagSockId>(), 48);
        assert_eq!(size_of::<InetDiagReqV2>(), 56);
        assert_eq!(size_of::<InetDiagMsg>(), 72);
        assert_eq!(size_of::<DestroyRequest>(), 72);
        assert_eq!(size_of::<InetDiagBcOp>(), 4);
        assert_eq!(size_of::<InetDiagHostCond>(), 8);
    }

    #[test]
    fn addr_bytecode_v4_and_v4_mapped_v6() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let attr4 = build_addr_bytecode_attr(AF_INET, v4).unwrap();
        assert_eq!(attr4.len(), 20); // 4 nla + 4 op + 8 cond + 4 addr
        assert_eq!(u16::from_ne_bytes([attr4[0], attr4[1]]), 20);
        assert_eq!(
            u16::from_ne_bytes([attr4[2], attr4[3]]),
            INET_DIAG_REQ_BYTECODE
        );
        assert_eq!(attr4[4], INET_DIAG_BC_S_COND);
        assert_eq!(attr4[5], 16); // yesjump = 4 + 8 + 4
        assert_eq!(u16::from_ne_bytes([attr4[6], attr4[7]]), 20); // nojump = yes + 4
        assert_eq!(&attr4[16..20], &[192, 0, 2, 1]);

        let attr6 = build_addr_bytecode_attr(AF_INET6, v4).unwrap();
        assert_eq!(attr6.len(), 32); // 4 nla + 4 op + 8 cond + 16 addr
        assert_eq!(&attr6[26..32], &[0xff, 0xff, 192, 0, 2, 1]);

        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(
            build_addr_bytecode_attr(AF_INET, v6),
            Err(-EAFNOSUPPORT)
        );
    }

    #[test]
    fn permission_bytecode_layout() {
        let attr = build_permission_bytecode_attr(100, 0x1);
        assert_eq!(attr.len(), 32); // 4 nla + 28 bytecode
        assert_eq!(u16::from_ne_bytes([attr[0], attr[1]]), 32);
        assert_eq!(
            u16::from_ne_bytes([attr[2], attr[3]]),
            INET_DIAG_REQ_BYTECODE
        );
        // Instruction 1: MARK_COND for netId=100, mask=0xffff
        assert_eq!(attr[4], INET_DIAG_BC_MARK_COND);
        assert_eq!(attr[5], 12);
        assert_eq!(u16::from_ne_bytes([attr[6], attr[7]]), 32);
        assert_eq!(u32::from_ne_bytes([attr[8], attr[9], attr[10], attr[11]]), 100);
        assert_eq!(
            u32::from_ne_bytes([attr[12], attr[13], attr[14], attr[15]]),
            0xffff
        );
        // Instruction 3: JMP reject
        assert_eq!(attr[28], INET_DIAG_BC_JMP);
        assert_eq!(attr[29], 4);
        assert_eq!(u16::from_ne_bytes([attr[30], attr[31]]), 8);
    }
}
