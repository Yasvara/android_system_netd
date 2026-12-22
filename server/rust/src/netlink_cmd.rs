// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency Linux `NETLINK_ROUTE` command transport, message builders,
//! and attribute parsers for Android 17 `netd`.
//!
//! Direct Pure-Rust replacement for `NetlinkCommands.h/.cpp` using only `std`
//! and raw POSIX/Linux `extern "C"` syscalls (no `libc` crate).

use core::ffi::{c_int, c_void};
use core::mem::{size_of, zeroed};
use std::io;

// ---------------------------------------------------------------------------
// Socket / Netlink / RTNetlink constants (Linux UAPI, aarch64 & x86_64)
// ---------------------------------------------------------------------------

pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;
pub const AF_NETLINK: u16 = 16;

pub const SOCK_DGRAM: c_int = 2;
pub const SOCK_CLOEXEC: c_int = 0x80000;

pub const NETLINK_ROUTE: c_int = 0;

// Netlink message flags (<linux/netlink.h>)
pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_MULTI: u16 = 0x0002;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_ECHO: u16 = 0x0008;

pub const NLM_F_ROOT: u16 = 0x0100;
pub const NLM_F_MATCH: u16 = 0x0200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

pub const NLM_F_REPLACE: u16 = 0x0100;
pub const NLM_F_EXCL: u16 = 0x0200;
pub const NLM_F_CREATE: u16 = 0x0400;
pub const NLM_F_APPEND: u16 = 0x0800;

// Standard Netlink message types
pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLMSG_OVERRUN: u16 = 4;

// Netd convenience flag combinations (matching NetlinkCommands.h)
pub const NETLINK_REQUEST_FLAGS: u16 = NLM_F_REQUEST | NLM_F_ACK;
pub const NETLINK_ROUTE_CREATE_FLAGS: u16 = NETLINK_REQUEST_FLAGS | NLM_F_CREATE | NLM_F_EXCL;
pub const NETLINK_ROUTE_REPLACE_FLAGS: u16 = NETLINK_REQUEST_FLAGS | NLM_F_REPLACE;
pub const NETLINK_RULE_CREATE_FLAGS: u16 = NETLINK_REQUEST_FLAGS | NLM_F_CREATE;
pub const NETLINK_DUMP_FLAGS: u16 = NLM_F_REQUEST | NLM_F_DUMP;

pub const NETLINK_DUMP_BUFFER_SIZE: usize = 8192;

// Alignment constants
pub const NLMSG_ALIGNTO: usize = 4;
pub const NLMSG_HDRLEN: usize = size_of::<NlMsgHdr>();
pub const RTA_ALIGNTO: usize = 4;
pub const RTA_HDRLEN: usize = size_of::<RtAttr>();

// RTNetlink message types (<linux/rtnetlink.h>)
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;
pub const RTM_NEWRULE: u16 = 32;
pub const RTM_DELRULE: u16 = 33;
pub const RTM_GETRULE: u16 = 34;

// Route types (rtm_type)
pub const RTN_UNSPEC: u8 = 0;
pub const RTN_UNICAST: u8 = 1;
pub const RTN_LOCAL: u8 = 2;
pub const RTN_BROADCAST: u8 = 3;
pub const RTN_ANYCAST: u8 = 4;
pub const RTN_MULTICAST: u8 = 5;
pub const RTN_BLACKHOLE: u8 = 6;
pub const RTN_UNREACHABLE: u8 = 7;
pub const RTN_PROHIBIT: u8 = 8;
pub const RTN_THROW: u8 = 9;

// Route protocols (rtm_protocol)
pub const RTPROT_UNSPEC: u8 = 0;
pub const RTPROT_BOOT: u8 = 3;
pub const RTPROT_STATIC: u8 = 4;

// Route scopes (rtm_scope)
pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RT_SCOPE_SITE: u8 = 200;
pub const RT_SCOPE_LINK: u8 = 253;
pub const RT_SCOPE_HOST: u8 = 254;
pub const RT_SCOPE_NOWHERE: u8 = 255;

// Reserved routing table IDs (<linux/rtnetlink.h>)
pub const RT_TABLE_UNSPEC: u32 = 0;
pub const RT_TABLE_COMPAT: u32 = 252;
pub const RT_TABLE_DEFAULT: u32 = 253;
pub const RT_TABLE_MAIN: u32 = 254;
pub const RT_TABLE_LOCAL: u32 = 255;

// Route attribute types (RTA_*)
pub const RTA_UNSPEC: u16 = 0;
pub const RTA_DST: u16 = 1;
pub const RTA_SRC: u16 = 2;
pub const RTA_IIF: u16 = 3;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;
pub const RTA_PREFSRC: u16 = 7;
pub const RTA_METRICS: u16 = 8;
pub const RTA_TABLE: u16 = 15;

// Nested route metric attribute types (RTAX_*)
pub const RTAX_MTU: u16 = 2;
pub const RTAX_INITCWND: u16 = 11;
pub const RTAX_INITRWND: u16 = 14;

// FIB rule attribute types (<linux/fib_rules.h>)
pub const FRA_UNSPEC: u16 = 0;
pub const FRA_DST: u16 = 1;
pub const FRA_SRC: u16 = 2;
pub const FRA_IIFNAME: u16 = 3;
pub const FRA_GOTO: u16 = 4;
pub const FRA_PRIORITY: u16 = 6;
pub const FRA_FWMARK: u16 = 10;
pub const FRA_FLOW: u16 = 11;
pub const FRA_TUN_ID: u16 = 12;
pub const FRA_SUPPRESS_IFGROUP: u16 = 13;
pub const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
pub const FRA_TABLE: u16 = 15;
pub const FRA_FWMASK: u16 = 16;
pub const FRA_OIFNAME: u16 = 17;
pub const FRA_UID_RANGE: u16 = 20;

// FIB rule actions (FR_ACT_*)
pub const FR_ACT_UNSPEC: u8 = 0;
pub const FR_ACT_TO_TBL: u8 = 1;
pub const FR_ACT_GOTO: u8 = 2;
pub const FR_ACT_NOP: u8 = 3;
pub const FR_ACT_BLACKHOLE: u8 = 6;
pub const FR_ACT_UNREACHABLE: u8 = 7;
pub const FR_ACT_PROHIBIT: u8 = 8;

// Interface address attributes (<linux/if_addr.h>)
pub const IFA_UNSPEC: u16 = 0;
pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const IFA_LABEL: u16 = 3;
pub const IFA_BROADCAST: u16 = 4;
pub const IFA_ANYCAST: u16 = 5;
pub const IFA_CACHEINFO: u16 = 6;
pub const IFA_FLAGS: u16 = 8;

// Interface address flags (IFA_F_*)
pub const IFA_F_SECONDARY: u8 = 0x01;
pub const IFA_F_NODAD: u8 = 0x02;
pub const IFA_F_OPTIMISTIC: u8 = 0x04;
pub const IFA_F_DADFAILED: u8 = 0x08;
pub const IFA_F_HOMEADDRESS: u8 = 0x10;
pub const IFA_F_DEPRECATED: u8 = 0x20;
pub const IFA_F_TENTATIVE: u8 = 0x40;
pub const IFA_F_PERMANENT: u8 = 0x80;

// Common Linux errno values (positive magnitudes)
pub const ENOENT: i32 = 2;
pub const EIO: i32 = 5;
pub const EBADMSG: i32 = 74;
pub const EINVAL: i32 = 22;
pub const ENAMETOOLONG: i32 = 36;

// ---------------------------------------------------------------------------
// Raw libc / POSIX syscall declarations (zero external crates)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct IoVec {
    pub iov_base: *mut c_void,
    pub iov_len: usize,
}

extern "C" {
    fn socket(domain: c_int, sock_type: c_int, protocol: c_int) -> c_int;
    fn connect(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn recv(sockfd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn writev(fd: c_int, iov: *const IoVec, iovcnt: c_int) -> isize;
    fn close(fd: c_int) -> c_int;
}

/// Returns the negative errno from the most recent OS error.
#[inline]
pub fn last_neg_errno() -> i32 {
    -io::Error::last_os_error().raw_os_error().unwrap_or(EIO)
}

// ---------------------------------------------------------------------------
// Alignment helpers
// ---------------------------------------------------------------------------

#[inline]
pub const fn nlmsg_align(len: usize) -> usize {
    len.saturating_add(NLMSG_ALIGNTO - 1) & !(NLMSG_ALIGNTO - 1)
}

#[inline]
pub const fn rta_align(len: usize) -> usize {
    len.saturating_add(RTA_ALIGNTO - 1) & !(RTA_ALIGNTO - 1)
}

#[inline]
pub const fn rta_length(payload_len: usize) -> usize {
    RTA_HDRLEN.saturating_add(payload_len)
}

#[inline]
pub const fn rta_space(payload_len: usize) -> usize {
    rta_align(rta_length(payload_len))
}

// ---------------------------------------------------------------------------
// Kernel Netlink UAPI structs (#[repr(C)])
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockAddrNl {
    pub nl_family: u16,
    pub nl_pad: u16,
    pub nl_pid: u32,
    pub nl_groups: u32,
}

pub const KERNEL_NLADDR: SockAddrNl = SockAddrNl {
    nl_family: AF_NETLINK,
    nl_pad: 0,
    nl_pid: 0,
    nl_groups: 0,
};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NlMsgHdr {
    pub nlmsg_len: u32,
    pub nlmsg_type: u16,
    pub nlmsg_flags: u16,
    pub nlmsg_seq: u32,
    pub nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NlMsgErr {
    pub error: i32,
    pub msg: NlMsgHdr,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RtMsg {
    pub rtm_family: u8,
    pub rtm_dst_len: u8,
    pub rtm_src_len: u8,
    pub rtm_tos: u8,
    pub rtm_table: u8,
    pub rtm_protocol: u8,
    pub rtm_scope: u8,
    pub rtm_type: u8,
    pub rtm_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FibRuleHdr {
    pub family: u8,
    pub dst_len: u8,
    pub src_len: u8,
    pub tos: u8,
    pub table: u8,
    pub res1: u8,
    pub res2: u8,
    pub action: u8,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FibRuleUidRange {
    pub start: u32,
    pub end: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IfAddrMsg {
    pub ifa_family: u8,
    pub ifa_prefixlen: u8,
    pub ifa_flags: u8,
    pub ifa_scope: u8,
    pub ifa_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RtAttr {
    pub rta_len: u16,
    pub rta_type: u16,
}

/// Converts a `#[repr(C)]` plain-old-data value into its native-endian byte slice.
#[inline]
pub fn struct_as_bytes<T: Copy>(val: &T) -> &[u8] {
    unsafe { core::slice::from_raw_parts((val as *const T).cast::<u8>(), size_of::<T>()) }
}

/// Reads a `#[repr(C)]` value from the front of `bytes` using unaligned read.
#[inline]
pub fn read_struct<T: Copy>(bytes: &[u8]) -> Option<T> {
    if bytes.len() < size_of::<T>() {
        return None;
    }
    Some(unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}

// ---------------------------------------------------------------------------
// RtNetlinkMsg builder (4-byte RTA_ALIGN guaranteed)
// ---------------------------------------------------------------------------

/// Contiguous, 4-byte-aligned RTNetlink message builder.
///
/// Builds `[NlMsgHdr][family payload header][RtAttr...]` with exact kernel
/// `RTA_ALIGN` padding and supports nested attributes (such as `RTA_METRICS`).
#[derive(Clone, Debug)]
pub struct RtNetlinkMsg {
    buf: Vec<u8>,
}

impl RtNetlinkMsg {
    /// Creates a new RTNetlink message with an initialized `NlMsgHdr`.
    pub fn new(msg_type: u16, flags: u16) -> Self {
        let mut buf = Vec::with_capacity(128);
        let hdr = NlMsgHdr {
            nlmsg_len: NLMSG_HDRLEN as u32,
            nlmsg_type: msg_type,
            nlmsg_flags: flags,
            nlmsg_seq: 0,
            nlmsg_pid: 0,
        };
        buf.extend_from_slice(struct_as_bytes(&hdr));
        Self { buf }
    }

    /// Creates a new RTNetlink message and immediately appends a fixed header
    /// payload (`RtMsg`, `FibRuleHdr`, `IfAddrMsg`, etc.).
    pub fn with_header<T: Copy>(msg_type: u16, flags: u16, payload_hdr: &T) -> Self {
        let mut msg = Self::new(msg_type, flags);
        msg.put_header(payload_hdr);
        msg
    }

    /// Appends a fixed-size header struct right after `NlMsgHdr`.
    pub fn put_header<T: Copy>(&mut self, payload_hdr: &T) -> &mut Self {
        self.buf.extend_from_slice(struct_as_bytes(payload_hdr));
        self.pad_to_4();
        self
    }

    /// Appends raw bytes with 4-byte alignment padding.
    pub fn put_raw_aligned(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        self.pad_to_4();
        self
    }

    /// Appends an `rtattr` with raw byte payload and 4-byte `RTA_ALIGN` padding.
    pub fn put_attr(&mut self, attr_type: u16, data: &[u8]) -> &mut Self {
        let rta_len = rta_length(data.len());
        debug_assert!(rta_len <= u16::MAX as usize);
        let rta = RtAttr {
            rta_len: rta_len as u16,
            rta_type: attr_type,
        };
        self.buf.extend_from_slice(struct_as_bytes(&rta));
        self.buf.extend_from_slice(data);
        let pad = rta_space(data.len()) - rta_len;
        for _ in 0..pad {
            self.buf.push(0);
        }
        self
    }

    /// Appends a `u32` routing attribute.
    #[inline]
    pub fn put_attr_u32(&mut self, attr_type: u16, val: u32) -> &mut Self {
        self.put_attr(attr_type, &val.to_ne_bytes())
    }

    /// Appends an `i32` routing attribute.
    #[inline]
    pub fn put_attr_i32(&mut self, attr_type: u16, val: i32) -> &mut Self {
        self.put_attr(attr_type, &val.to_ne_bytes())
    }

    /// Appends a NUL-terminated C string attribute (e.g., `FRA_IIFNAME`, `FRA_OIFNAME`)
    /// with 4-byte `RTA_ALIGN` padding.
    ///
    /// Returns `Err(-ENAMETOOLONG)` if `s.len() + 1 > max_len`.
    pub fn put_attr_cstr(&mut self, attr_type: u16, s: &str, max_len: usize) -> Result<&mut Self, i32> {
        let bytes = s.as_bytes();
        if bytes.contains(&0) {
            return Err(-EINVAL);
        }
        let len_with_nul = bytes.len().saturating_add(1);
        if len_with_nul > max_len {
            return Err(-ENAMETOOLONG);
        }
        let rta_len = rta_length(len_with_nul);
        let rta = RtAttr {
            rta_len: rta_len as u16,
            rta_type: attr_type,
        };
        self.buf.extend_from_slice(struct_as_bytes(&rta));
        self.buf.extend_from_slice(bytes);
        self.buf.push(0);
        let pad = rta_space(len_with_nul) - rta_len;
        for _ in 0..pad {
            self.buf.push(0);
        }
        Ok(self)
    }

    /// Appends a `FRA_UID_RANGE` (`fib_rule_uid_range`) attribute.
    #[inline]
    pub fn put_attr_uid_range(&mut self, start: u32, end: u32) -> &mut Self {
        let range = FibRuleUidRange { start, end };
        self.put_attr(FRA_UID_RANGE, struct_as_bytes(&range))
    }

    /// Appends a nested attribute container (e.g., `RTA_METRICS`).
    ///
    /// The closure `f` writes child attributes into `self`; the outer `rta_len`
    /// is patched once `f` returns. If `f` emits no bytes, the empty container
    /// is rolled back so no empty attribute is sent.
    pub fn put_nested<F>(&mut self, attr_type: u16, f: F) -> &mut Self
    where
        F: FnOnce(&mut Self),
    {
        let start = self.buf.len();
        let placeholder = RtAttr {
            rta_len: RTA_HDRLEN as u16,
            rta_type: attr_type,
        };
        self.buf.extend_from_slice(struct_as_bytes(&placeholder));
        let body_start = self.buf.len();
        f(self);
        if self.buf.len() == body_start {
            // No nested attributes were added; omit container entirely.
            self.buf.truncate(start);
            return self;
        }
        let total_len = self.buf.len() - start;
        debug_assert!(total_len <= u16::MAX as usize);
        let len_bytes = (total_len as u16).to_ne_bytes();
        self.buf[start] = len_bytes[0];
        self.buf[start + 1] = len_bytes[1];
        self.pad_to_4();
        self
    }

    /// Updates `nlmsg_type` in the header.
    #[inline]
    pub fn set_type(&mut self, msg_type: u16) -> &mut Self {
        let b = msg_type.to_ne_bytes();
        self.buf[4] = b[0];
        self.buf[5] = b[1];
        self
    }

    /// Updates `nlmsg_flags` in the header.
    #[inline]
    pub fn set_flags(&mut self, flags: u16) -> &mut Self {
        let b = flags.to_ne_bytes();
        self.buf[6] = b[0];
        self.buf[7] = b[1];
        self
    }

    /// Patches `nlmsg_len` to the current buffer length and returns the bytes.
    pub fn finalize(&mut self) -> &[u8] {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        &self.buf
    }

    /// Returns the raw byte slice without modifying `nlmsg_len`.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Returns the current message byte length.
    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` if only the header (or less) is present.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.len() <= NLMSG_HDRLEN
    }

    #[inline]
    fn pad_to_4(&mut self) {
        let rem = self.buf.len() & (RTA_ALIGNTO - 1);
        if rem != 0 {
            let pad = RTA_ALIGNTO - rem;
            for _ in 0..pad {
                self.buf.push(0);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Safe Netlink message & attribute iterators / parsers
// ---------------------------------------------------------------------------

/// Iterator over valid `nlmsghdr`-framed messages in a Netlink receive buffer.
pub struct NlMsgIter<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> NlMsgIter<'a> {
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, offset: 0 }
    }
}

impl<'a> Iterator for NlMsgIter<'a> {
    type Item = (NlMsgHdr, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let remaining = self.buf.len().checked_sub(self.offset)?;
        if remaining < NLMSG_HDRLEN {
            return None;
        }
        let slice = &self.buf[self.offset..];
        let hdr = read_struct::<NlMsgHdr>(slice)?;
        let msg_len = hdr.nlmsg_len as usize;
        if msg_len < NLMSG_HDRLEN || msg_len > remaining {
            return None;
        }
        let msg_bytes = &slice[..msg_len];
        let step = nlmsg_align(msg_len);
        self.offset = if step == 0 || step < msg_len {
            self.buf.len()
        } else {
            self.offset.saturating_add(step)
        };
        Some((hdr, msg_bytes))
    }
}

/// Iterator over `rtattr` entries in an attribute payload slice.
pub struct RtAttrIter<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> RtAttrIter<'a> {
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, offset: 0 }
    }

    /// Creates an attribute iterator skipping `NLMSG_HDRLEN + payload_hdr_len`
    /// bytes of a complete Netlink message.
    pub fn from_nlmsg(nlmsg: &'a [u8], payload_hdr_len: usize) -> Self {
        let start = NLMSG_HDRLEN.saturating_add(payload_hdr_len);
        if nlmsg.len() <= start {
            Self::new(&[])
        } else {
            Self::new(&nlmsg[start..])
        }
    }
}

impl<'a> Iterator for RtAttrIter<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let remaining = self.buf.len().checked_sub(self.offset)?;
        if remaining < RTA_HDRLEN {
            return None;
        }
        let slice = &self.buf[self.offset..];
        let rta = read_struct::<RtAttr>(slice)?;
        let rta_len = rta.rta_len as usize;
        if rta_len < RTA_HDRLEN || rta_len > remaining {
            return None;
        }
        let payload = &slice[RTA_HDRLEN..rta_len];
        let step = rta_align(rta_len);
        self.offset = if step == 0 || step < rta_len {
            self.buf.len()
        } else {
            self.offset.saturating_add(step)
        };
        Some((rta.rta_type, payload))
    }
}

/// Extracts a `u32` attribute from a Netlink `rtmsg`/`fib_rule_hdr` message.
/// Returns `0` if absent or malformed (matching `NetlinkCommands::getRtmU32Attribute`).
#[inline]
pub fn get_rtm_u32_attribute(nlmsg: &[u8], attribute: u16) -> u32 {
    crate::netlink_rtm::get_rtm_u32_attr_from_slice(nlmsg, attribute)
}

// ---------------------------------------------------------------------------
// RAII Netlink socket & synchronous request/ack/dump/flush operations
// ---------------------------------------------------------------------------

/// RAII wrapper around a connected `AF_NETLINK` socket file descriptor.
#[derive(Debug)]
pub struct NetlinkSocket {
    fd: c_int,
}

impl NetlinkSocket {
    /// Opens an `AF_NETLINK` datagram socket (`SOCK_CLOEXEC`) and connects it
    /// to the kernel (`KERNEL_NLADDR`).
    pub fn open(protocol: c_int) -> Result<Self, i32> {
        let fd = unsafe { socket(c_int::from(AF_NETLINK), SOCK_DGRAM | SOCK_CLOEXEC, protocol) };
        if fd < 0 {
            return Err(last_neg_errno());
        }
        let rc = unsafe {
            connect(
                fd,
                (&KERNEL_NLADDR as *const SockAddrNl).cast::<c_void>(),
                size_of::<SockAddrNl>() as u32,
            )
        };
        if rc < 0 {
            let err = last_neg_errno();
            unsafe {
                close(fd);
            }
            return Err(err);
        }
        Ok(Self { fd })
    }

    #[inline]
    pub fn as_raw_fd(&self) -> c_int {
        self.fd
    }

    /// Writes a finalized Netlink message buffer to the socket.
    pub fn write_all_msg(&self, msg: &[u8]) -> i32 {
        let n = unsafe { write(self.fd, msg.as_ptr().cast::<c_void>(), msg.len()) };
        if n < 0 {
            last_neg_errno()
        } else {
            0
        }
    }

    /// Receives a Netlink ACK/error reply. Returns `0` on success or negative errno.
    #[inline]
    pub fn recv_ack(&self) -> i32 {
        recv_netlink_ack(self.fd)
    }

    /// Reads a multi-part Netlink dump until `NLMSG_DONE` or `NLMSG_ERROR`.
    #[inline]
    pub fn process_dump<F>(&self, callback: &mut F) -> i32
    where
        F: FnMut(&[u8]),
    {
        process_netlink_dump(self.fd, callback)
    }
}

impl Drop for NetlinkSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                close(self.fd);
            }
            self.fd = -1;
        }
    }
}

/// Opens a `NETLINK_*` socket connected to the kernel.
/// Equivalent to `android::net::openNetlinkSocket`.
pub fn open_netlink_socket(protocol: c_int) -> Result<NetlinkSocket, i32> {
    NetlinkSocket::open(protocol)
}

/// Receives a Netlink ACK from `sock`.
///
/// Returns `0` if the kernel acknowledged success, or negative errno if
/// receiving failed, the frame size was wrong (`-EBADMSG`), or the kernel
/// reported an error in `nlmsgerr.error`.
pub fn recv_netlink_ack(sock: c_int) -> i32 {
    #[repr(C)]
    struct AckResponse {
        msg: NlMsgHdr,
        err: NlMsgErr,
    }

    let mut resp: AckResponse = unsafe { zeroed() };
    let expected = size_of::<AckResponse>();
    let ret = unsafe { recv(sock, (&mut resp as *mut AckResponse).cast::<c_void>(), expected, 0) };
    if ret < 0 {
        return last_neg_errno();
    }
    if (ret as usize) != expected {
        return -EBADMSG;
    }
    resp.err.error
}

/// Processes a Netlink dump stream from `sock`, invoking `callback` for every
/// non-control message until `NLMSG_DONE` or `NLMSG_ERROR`.
///
/// Equivalent to `android::net::processNetlinkDump`.
pub fn process_netlink_dump<F>(sock: c_int, callback: &mut F) -> i32
where
    F: FnMut(&[u8]),
{
    let mut buf = [0u8; NETLINK_DUMP_BUFFER_SIZE];

    loop {
        let bytes_read = unsafe { read(sock, buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
        if bytes_read < 0 {
            return last_neg_errno();
        }
        if bytes_read == 0 {
            return 0;
        }

        let slice = &buf[..bytes_read as usize];
        for (hdr, msg_bytes) in NlMsgIter::new(slice) {
            match hdr.nlmsg_type {
                NLMSG_DONE => return 0,
                NLMSG_ERROR => {
                    if let Some(err) = read_struct::<NlMsgErr>(&msg_bytes[NLMSG_HDRLEN..]) {
                        return err.error;
                    }
                    return -EBADMSG;
                }
                _ => callback(msg_bytes),
            }
        }
    }
}

/// Sends a synchronous `NETLINK_ROUTE` request built from `action`, `flags`,
/// and `payload` (the bytes following `NlMsgHdr`), waiting for an ACK if
/// `NLM_F_ACK` is set or streaming a dump to `callback` if `NLM_F_DUMP` is set.
///
/// Equivalent to `android::net::sendNetlinkRequest`.
pub fn send_netlink_request(
    action: u16,
    flags: u16,
    payload: &[u8],
    callback: Option<&mut dyn FnMut(&[u8])>,
) -> i32 {
    let sock = match open_netlink_socket(NETLINK_ROUTE) {
        Ok(s) => s,
        Err(e) => return e,
    };

    let mut hdr = NlMsgHdr {
        nlmsg_len: (NLMSG_HDRLEN + payload.len()) as u32,
        nlmsg_type: action,
        nlmsg_flags: flags,
        nlmsg_seq: 0,
        nlmsg_pid: 0,
    };

    let iov = [
        IoVec {
            iov_base: (&mut hdr as *mut NlMsgHdr).cast::<c_void>(),
            iov_len: NLMSG_HDRLEN,
        },
        IoVec {
            iov_base: payload.as_ptr() as *mut c_void,
            iov_len: payload.len(),
        },
    ];
    let iov_cnt: c_int = if payload.is_empty() { 1 } else { 2 };

    let written = unsafe { writev(sock.as_raw_fd(), iov.as_ptr(), iov_cnt) };
    if written < 0 {
        return last_neg_errno();
    }

    if (flags & NLM_F_ACK) != 0 {
        sock.recv_ack()
    } else if (flags & NLM_F_DUMP) != 0 {
        if let Some(cb) = callback {
            let mut adapter = |msg: &[u8]| cb(msg);
            sock.process_dump(&mut adapter)
        } else {
            0
        }
    } else {
        0
    }
}

/// Sends a finalized [`RtNetlinkMsg`] over a fresh `NETLINK_ROUTE` socket.
pub fn send_netlink_msg(
    msg: &mut RtNetlinkMsg,
    callback: Option<&mut dyn FnMut(&[u8])>,
) -> i32 {
    let bytes = msg.finalize();
    if bytes.len() < NLMSG_HDRLEN {
        return -EINVAL;
    }
    let hdr = match read_struct::<NlMsgHdr>(bytes) {
        Some(h) => h,
        None => return -EINVAL,
    };
    send_netlink_request(hdr.nlmsg_type, hdr.nlmsg_flags, &bytes[NLMSG_HDRLEN..], callback)
}

/// Flushes RTNetlink objects that carry an `rtmsg`/`fib_rule_hdr` header
/// (routes, FIB rules) across both `AF_INET` and `AF_INET6`.
///
/// Equivalent to `android::net::rtNetlinkFlush`.
pub fn rt_netlink_flush<F>(get_action: u16, delete_action: u16, mut should_delete: F) -> i32
where
    F: FnMut(&[u8]) -> bool,
{
    // RTM_GETxxx is always RTM_DELxxx + 1 in <linux/rtnetlink.h>.
    if get_action != delete_action.saturating_add(1) {
        return -EINVAL;
    }

    let write_sock = match open_netlink_socket(NETLINK_ROUTE) {
        Ok(s) => s,
        Err(e) => return e,
    };

    let mut delete_buf = Vec::with_capacity(256);

    for &family in &[AF_INET, AF_INET6] {
        let req = RtMsg {
            rtm_family: family,
            ..RtMsg::default()
        };
        let mut cb = |nlmsg: &[u8]| {
            if !should_delete(nlmsg) || nlmsg.len() < NLMSG_HDRLEN {
                return;
            }
            delete_buf.clear();
            delete_buf.extend_from_slice(nlmsg);
            // Patch nlmsg_type = delete_action and nlmsg_flags = NETLINK_REQUEST_FLAGS.
            delete_buf[4..6].copy_from_slice(&delete_action.to_ne_bytes());
            delete_buf[6..8].copy_from_slice(&NETLINK_REQUEST_FLAGS.to_ne_bytes());

            if write_sock.write_all_msg(&delete_buf) == 0 {
                // Ignore -ENOENT if the kernel already removed the entry between dump and delete.
                let _ = write_sock.recv_ack();
            }
        };

        let ret = send_netlink_request(
            get_action,
            NETLINK_DUMP_FLAGS,
            struct_as_bytes(&req),
            Some(&mut cb),
        );
        if ret != 0 {
            return ret;
        }
    }

    0
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn struct_sizes_match_linux_uapi() {
        assert_eq!(size_of::<SockAddrNl>(), 12);
        assert_eq!(size_of::<NlMsgHdr>(), 16);
        assert_eq!(size_of::<NlMsgErr>(), 20);
        assert_eq!(size_of::<RtMsg>(), 12);
        assert_eq!(size_of::<FibRuleHdr>(), 12);
        assert_eq!(size_of::<FibRuleUidRange>(), 8);
        assert_eq!(size_of::<IfAddrMsg>(), 8);
        assert_eq!(size_of::<RtAttr>(), 4);
    }

    #[test]
    fn rta_alignment_and_spacing() {
        assert_eq!(rta_align(0), 0);
        assert_eq!(rta_align(1), 4);
        assert_eq!(rta_align(4), 4);
        assert_eq!(rta_align(5), 8);
        assert_eq!(rta_length(4), 8);
        assert_eq!(rta_space(4), 8);
        assert_eq!(rta_length(3), 7);
        assert_eq!(rta_space(3), 8);
    }

    #[test]
    fn builder_route_with_nested_metrics_and_iter() {
        let rt = RtMsg {
            rtm_family: AF_INET,
            rtm_dst_len: 0,
            rtm_protocol: RTPROT_STATIC,
            rtm_scope: RT_SCOPE_UNIVERSE,
            rtm_type: RTN_UNICAST,
            ..RtMsg::default()
        };
        let mut msg = RtNetlinkMsg::with_header(RTM_NEWROUTE, NETLINK_ROUTE_CREATE_FLAGS, &rt);
        msg.put_attr_u32(RTA_TABLE, 1005)
            .put_attr(RTA_DST, &[0, 0, 0, 0])
            .put_attr_u32(RTA_OIF, 5)
            .put_attr(RTA_GATEWAY, &[192, 168, 1, 1])
            .put_nested(RTA_METRICS, |m| {
                m.put_attr_u32(RTAX_MTU, 1500)
                    .put_attr_u32(RTAX_INITCWND, 32)
                    .put_attr_u32(RTAX_INITRWND, 64);
            });

        let bytes = msg.finalize();
        assert_eq!(bytes.len() % 4, 0);

        let hdr = read_struct::<NlMsgHdr>(bytes).unwrap();
        assert_eq!(hdr.nlmsg_len as usize, bytes.len());
        assert_eq!(hdr.nlmsg_type, RTM_NEWROUTE);
        assert_eq!(hdr.nlmsg_flags, NETLINK_ROUTE_CREATE_FLAGS);

        assert_eq!(get_rtm_u32_attribute(bytes, RTA_TABLE), 1005);
        assert_eq!(get_rtm_u32_attribute(bytes, RTA_OIF), 5);

        let attrs: Vec<(u16, &[u8])> = RtAttrIter::from_nlmsg(bytes, size_of::<RtMsg>()).collect();
        assert_eq!(attrs.len(), 5);
        assert_eq!(attrs[4].0, RTA_METRICS);

        let metrics: Vec<(u16, u32)> = RtAttrIter::new(attrs[4].1)
            .map(|(t, v)| (t, u32::from_ne_bytes([v[0], v[1], v[2], v[3]])))
            .collect();
        assert_eq!(
            metrics,
            vec![(RTAX_MTU, 1500), (RTAX_INITCWND, 32), (RTAX_INITRWND, 64)]
        );
    }

    #[test]
    fn builder_fib_rule_cstr_padding_and_uid_range() {
        let rule = FibRuleHdr {
            family: AF_INET6,
            action: FR_ACT_TO_TBL,
            ..FibRuleHdr::default()
        };
        let mut msg = RtNetlinkMsg::with_header(RTM_NEWRULE, NETLINK_RULE_CREATE_FLAGS, &rule);
        msg.put_attr_u32(FRA_PRIORITY, 13000)
            .put_attr_u32(FRA_TABLE, 1007)
            .put_attr_uid_range(10000, 19999);
        msg.put_attr_cstr(FRA_IIFNAME, "lo", 16).unwrap();
        msg.put_attr_cstr(FRA_OIFNAME, "tun0", 16).unwrap();

        let bytes = msg.finalize();
        assert_eq!(bytes.len() % 4, 0);
        assert_eq!(get_rtm_u32_attribute(bytes, FRA_PRIORITY), 13000);
        assert_eq!(get_rtm_u32_attribute(bytes, FRA_TABLE), 1007);

        let attrs: Vec<(u16, &[u8])> =
            RtAttrIter::from_nlmsg(bytes, size_of::<FibRuleHdr>()).collect();
        assert_eq!(attrs[3], (FRA_IIFNAME, b"lo\0".as_slice()));
        assert_eq!(attrs[4], (FRA_OIFNAME, b"tun0\0".as_slice()));
    }

    #[test]
    fn cstr_rejects_too_long_or_embedded_nul() {
        let mut msg = RtNetlinkMsg::new(RTM_NEWRULE, NETLINK_RULE_CREATE_FLAGS);
        assert_eq!(
            msg.put_attr_cstr(FRA_IIFNAME, "0123456789abcdef", 16).unwrap_err(),
            -ENAMETOOLONG
        );
        assert_eq!(
            msg.put_attr_cstr(FRA_IIFNAME, "eth0\0bad", 16).unwrap_err(),
            -EINVAL
        );
    }

    #[test]
    fn empty_nested_attr_is_omitted() {
        let rt = RtMsg::default();
        let mut msg = RtNetlinkMsg::with_header(RTM_NEWROUTE, NETLINK_ROUTE_CREATE_FLAGS, &rt);
        let before = msg.len();
        msg.put_nested(RTA_METRICS, |_| {});
        assert_eq!(msg.len(), before);
    }

    #[test]
    fn nlmsg_iter_walks_multiple_frames() {
        let mut m1 = RtNetlinkMsg::with_header(RTM_NEWROUTE, 0, &RtMsg::default());
        m1.put_attr_u32(RTA_TABLE, 97);
        let mut m2 = RtNetlinkMsg::new(NLMSG_DONE, 0);

        let mut stream = Vec::new();
        stream.extend_from_slice(m1.finalize());
        stream.extend_from_slice(m2.finalize());

        let frames: Vec<u16> = NlMsgIter::new(&stream).map(|(h, _)| h.nlmsg_type).collect();
        assert_eq!(frames, vec![RTM_NEWROUTE, NLMSG_DONE]);
    }
}
