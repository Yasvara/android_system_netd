// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust implementation of Android 17 `XfrmController` (VoWiFi & IPsec VPN).
//!
//! Zero external crate dependencies (`std` + raw POSIX/Linux syscalls only; target
//! `aarch64-linux-android`, zero SVE/SVE2). Implements:
//! - `NETLINK_XFRM` socket (`XFRM_MSG_NEWSA`, `XFRM_MSG_DELSA`, `XFRM_MSG_UPDSA`,
//!   `XFRM_MSG_ALLOCSPI`, `XFRM_MSG_NEWPOLICY`, `XFRM_MSG_DELPOLICY`,
//!   `XFRM_MSG_UPDPOLICY`, `XFRM_MSG_FLUSHSA`, `XFRM_MSG_FLUSHPOLICY`,
//!   `XFRM_MSG_MIGRATE`)
//! - Transport-mode socket transforms via `setsockopt(SOL_IP/SOL_IPV6,
//!   IP_XFRM_POLICY/IPV6_XFRM_POLICY)`
//! - `NETLINK_ROUTE` `RTM_NEWLINK`/`RTM_DELLINK` for XFRM-I (`xfrm`) and VTI
//!   (`vti`/`vti6`) virtual tunnel interfaces
//! - Full AOSP `XfrmController` API surface

use std::ffi::{c_int, c_void};
use std::fmt;
use std::fs;
use std::mem::{align_of, size_of};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::io::RawFd;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

// ============================================================================
// Linux UAPI Constants (aarch64-linux-android / Linux 6.12)
// ============================================================================

pub const AF_UNSPEC: u16 = 0;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const AF_NETLINK: c_int = 16;

const SOCK_DGRAM: c_int = 2;
const SOCK_CLOEXEC: c_int = 0o2000000;

pub const NETLINK_ROUTE: c_int = 0;
pub const NETLINK_XFRM: c_int = 6;

pub const IPPROTO_UDP: c_int = 17;
pub const IPPROTO_ESP: u8 = 50;
pub const IPSEC_PROTO_ANY: u8 = 255;

pub const SOL_IP: c_int = 0;
pub const SOL_IPV6: c_int = 41;
pub const IP_XFRM_POLICY: c_int = 17;
pub const IPV6_XFRM_POLICY: c_int = 34;

pub const UDP_ENCAP: c_int = 100;
pub const UDP_ENCAP_ESPINUDP_NON_IKE: u16 = 1;
pub const UDP_ENCAP_ESPINUDP: u16 = 2;

// Netlink message flags & control types
pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_EXCL: u16 = 0x0200;
pub const NLM_F_CREATE: u16 = 0x0400;

pub const NETLINK_REQUEST_FLAGS: u16 = NLM_F_REQUEST | NLM_F_ACK;
pub const NETLINK_ROUTE_CREATE_FLAGS: u16 = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;

pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLMSG_OVERRUN: u16 = 4;

// XFRM message types (<linux/xfrm.h>)
pub const XFRM_MSG_BASE: u16 = 0x10;
pub const XFRM_MSG_NEWSA: u16 = 0x10;
pub const XFRM_MSG_DELSA: u16 = 0x11;
pub const XFRM_MSG_GETSA: u16 = 0x12;
pub const XFRM_MSG_NEWPOLICY: u16 = 0x13;
pub const XFRM_MSG_DELPOLICY: u16 = 0x14;
pub const XFRM_MSG_GETPOLICY: u16 = 0x15;
pub const XFRM_MSG_ALLOCSPI: u16 = 0x16;
pub const XFRM_MSG_UPDPOLICY: u16 = 0x19;
pub const XFRM_MSG_UPDSA: u16 = 0x1a;
pub const XFRM_MSG_FLUSHSA: u16 = 0x1c;
pub const XFRM_MSG_FLUSHPOLICY: u16 = 0x1d;
pub const XFRM_MSG_MIGRATE: u16 = 0x21;
pub const XFRM_MSG_MAX: u16 = 0x28;

// XFRM Netlink Attributes (<linux/xfrm.h>)
pub const XFRMA_ALG_AUTH: u16 = 1;
pub const XFRMA_ALG_CRYPT: u16 = 2;
pub const XFRMA_TMPL: u16 = 4;
pub const XFRMA_ENCAP: u16 = 7;
pub const XFRMA_MIGRATE: u16 = 13;
pub const XFRMA_ALG_AEAD: u16 = 18;
pub const XFRMA_ALG_AUTH_TRUNC: u16 = 20;
pub const XFRMA_MARK: u16 = 21;
pub const XFRMA_REPLAY_ESN_VAL: u16 = 23;
pub const XFRMA_OUTPUT_MARK: u16 = 28;
pub const XFRMA_IF_ID: u16 = 33;

// XFRM Policy / State constants
pub const XFRM_POLICY_IN: u8 = 0;
pub const XFRM_POLICY_OUT: u8 = 1;
pub const XFRM_POLICY_FWD: u8 = 2;
pub const XFRM_POLICY_MASK: u8 = 3;

pub const XFRM_POLICY_ALLOW: u8 = 0;
pub const XFRM_POLICY_LOCALOK: u8 = 1;
pub const XFRM_SHARE_UNIQUE: u8 = 2;

pub const XFRM_MODE_TRANSPORT: u8 = 0;
pub const XFRM_MODE_TUNNEL: u8 = 1;
pub const XFRM_STATE_AF_UNSPEC: u8 = 32;
pub const XFRM_INF: u64 = !0u64;

// RTNL link constants
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_LINKINFO: u16 = 18;
pub const IFLA_INFO_KIND: u16 = 1;
pub const IFLA_INFO_DATA: u16 = 2;
pub const IFLA_XFRM_LINK: u16 = 1;
pub const IFLA_XFRM_IF_ID: u16 = 2;
pub const IFLA_VTI_IKEY: u16 = 2;
pub const IFLA_VTI_OKEY: u16 = 3;
pub const IFLA_VTI_LOCAL: u16 = 4;
pub const IFLA_VTI_REMOTE: u16 = 5;

pub const ALGO_MASK_AUTH_ALL: u32 = !0u32;
pub const ALGO_MASK_CRYPT_ALL: u32 = !0u32;
pub const ALGO_MASK_AEAD_ALL: u32 = !0u32;
pub const REPLAY_WINDOW_SIZE: u8 = 0;
pub const REPLAY_WINDOW_SIZE_ESN: u32 = 4096;
pub const MAX_KEY_LENGTH: usize = 128;

const RAND_SPI_MIN: u32 = 256;
const RAND_SPI_MAX: u32 = 0xFFFF_FFFE;
const INVALID_SPI: u32 = 0;
const LOOPBACK_IFINDEX: u32 = 1;
const IFNAMSIZ: usize = 16;
const IPSEC_INTERFACE_PREFIX: &str = "ipsec";
const PERMISSION_SYSTEM: u32 = 0x3;

// Errnos
pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const EINVAL: i32 = 22;
pub const EBADMSG: i32 = 74;
pub const EAFNOSUPPORT: i32 = 97;

// ============================================================================
// Raw POSIX Syscalls
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrStorage {
    ss_family: u16,
    _pad: [u8; 126],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct StatBuf {
    #[cfg(target_arch = "aarch64")]
    st_dev: u64,
    #[cfg(target_arch = "aarch64")]
    st_ino: u64,
    #[cfg(target_arch = "aarch64")]
    st_mode: u32,
    #[cfg(target_arch = "aarch64")]
    st_nlink: u32,
    #[cfg(target_arch = "aarch64")]
    st_uid: u32,
    #[cfg(target_arch = "aarch64")]
    st_gid: u32,
    #[cfg(target_arch = "aarch64")]
    _rest: [u8; 96],

    #[cfg(not(target_arch = "aarch64"))]
    st_dev: u64,
    #[cfg(not(target_arch = "aarch64"))]
    st_ino: u64,
    #[cfg(not(target_arch = "aarch64"))]
    st_nlink: u64,
    #[cfg(not(target_arch = "aarch64"))]
    st_mode: u32,
    #[cfg(not(target_arch = "aarch64"))]
    st_uid: u32,
    #[cfg(not(target_arch = "aarch64"))]
    st_gid: u32,
    #[cfg(not(target_arch = "aarch64"))]
    _rest: [u8; 108],
}

const S_IFMT: u32 = 0o170000;
const S_IFSOCK: u32 = 0o140000;

extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn setsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    fn getsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> c_int;
    fn getsockname(fd: c_int, addr: *mut c_void, addrlen: *mut u32) -> c_int;
    fn fstat(fd: c_int, buf: *mut StatBuf) -> c_int;
    fn fchown(fd: c_int, owner: u32, group: u32) -> c_int;
}

// ============================================================================
// Kernel UAPI `#[repr(C)]` Structures (Verified against Linux 6.12 aarch64 ABI)
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SockAddrNl {
    pub nl_family: u16,
    pub nl_pad: u16,
    pub nl_pid: u32,
    pub nl_groups: u32,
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
pub struct NlMsgErr {
    pub error: i32,
    pub msg: NlMsgHdr,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct NlAttr {
    pub nla_len: u16,
    pub nla_type: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct IfInfoMsg {
    pub ifi_family: u8,
    pub _pad: u8,
    pub ifi_type: u16,
    pub ifi_index: i32,
    pub ifi_flags: u32,
    pub ifi_change: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XfrmId {
    pub daddr: [u8; 16],
    pub spi: u32, // network byte order
    pub proto: u8,
    pub _pad: [u8; 3],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XfrmSelector {
    pub daddr: [u8; 16],
    pub saddr: [u8; 16],
    pub dport: u16,
    pub dport_mask: u16,
    pub sport: u16,
    pub sport_mask: u16,
    pub family: u16,
    pub prefixlen_d: u8,
    pub prefixlen_s: u8,
    pub proto: u8,
    pub _pad: [u8; 3],
    pub ifindex: i32,
    pub user: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XfrmLifetimeCfg {
    pub soft_byte_limit: u64,
    pub hard_byte_limit: u64,
    pub soft_packet_limit: u64,
    pub hard_packet_limit: u64,
    pub soft_add_expires_seconds: u64,
    pub hard_add_expires_seconds: u64,
    pub soft_use_expires_seconds: u64,
    pub hard_use_expires_seconds: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XfrmLifetimeCur {
    pub bytes: u64,
    pub packets: u64,
    pub add_time: u64,
    pub use_time: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XfrmStats {
    pub replay_window: u32,
    pub replay: u32,
    pub integrity_failed: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct XfrmUserSaInfo {
    pub sel: XfrmSelector,
    pub id: XfrmId,
    pub saddr: [u8; 16],
    pub lft: XfrmLifetimeCfg,
    pub curlft: XfrmLifetimeCur,
    pub stats: XfrmStats,
    pub seq: u32,
    pub reqid: u32,
    pub family: u16,
    pub mode: u8,
    pub replay_window: u8,
    pub flags: u8,
    pub _pad: [u8; 7],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct XfrmUserSpiInfo {
    pub info: XfrmUserSaInfo,
    pub min: u32,
    pub max: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct XfrmUserSaId {
    pub daddr: [u8; 16],
    pub spi: u32,
    pub family: u16,
    pub proto: u8,
    pub _pad: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct XfrmUserSaFlush {
    pub proto: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct XfrmUserPolicyInfo {
    pub sel: XfrmSelector,
    pub lft: XfrmLifetimeCfg,
    pub curlft: XfrmLifetimeCur,
    pub priority: u32,
    pub index: u32,
    pub dir: u8,
    pub action: u8,
    pub flags: u8,
    pub share: u8,
    pub _pad: [u8; 4],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct XfrmUserPolicyId {
    pub sel: XfrmSelector,
    pub index: u32,
    pub dir: u8,
    pub _pad: [u8; 3],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct XfrmUserTmpl {
    pub id: XfrmId,
    pub family: u16,
    pub _pad0: u16,
    pub saddr: [u8; 16],
    pub reqid: u32,
    pub mode: u8,
    pub share: u8,
    pub optional: u8,
    pub _pad1: u8,
    pub aalgos: u32,
    pub ealgos: u32,
    pub calgos: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XfrmAlgoHdr {
    pub alg_name: [u8; 64],
    pub alg_key_len: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XfrmAlgoAuthHdr {
    pub alg_name: [u8; 64],
    pub alg_key_len: u32,
    pub alg_trunc_len: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XfrmAlgoAeadHdr {
    pub alg_name: [u8; 64],
    pub alg_key_len: u32,
    pub alg_icv_len: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct XfrmEncapTmpl {
    pub encap_type: u16,
    pub encap_sport: u16,
    pub encap_dport: u16,
    pub _pad: u16,
    pub encap_oa: [u8; 16],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XfrmMark {
    pub v: u32,
    pub m: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct XfrmReplayStateEsn {
    pub bmp_len: u32,
    pub oseq: u32,
    pub seq: u32,
    pub oseq_hi: u32,
    pub seq_hi: u32,
    pub replay_window: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct XfrmUserMigrate {
    pub old_daddr: [u8; 16],
    pub old_saddr: [u8; 16],
    pub new_daddr: [u8; 16],
    pub new_saddr: [u8; 16],
    pub proto: u8,
    pub mode: u8,
    pub reserved: u16,
    pub reqid: u32,
    pub old_family: u16,
    pub new_family: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct SockOptXfrmPolicy {
    info: XfrmUserPolicyInfo,
    tmpl: XfrmUserTmpl,
}

// Compile-time ABI size assertions matching Linux 64-bit UAPI headers.
const _: () = {
    assert!(size_of::<NlMsgHdr>() == 16);
    assert!(size_of::<NlAttr>() == 4);
    assert!(size_of::<IfInfoMsg>() == 16);
    assert!(size_of::<XfrmSelector>() == 56);
    assert!(size_of::<XfrmId>() == 24);
    assert!(size_of::<XfrmUserSaInfo>() == 224);
    assert!(align_of::<XfrmUserSaInfo>() == 8);
    assert!(size_of::<XfrmUserSpiInfo>() == 232);
    assert!(size_of::<XfrmUserSaId>() == 24);
    assert!(size_of::<XfrmUserPolicyInfo>() == 168);
    assert!(align_of::<XfrmUserPolicyInfo>() == 8);
    assert!(size_of::<XfrmUserPolicyId>() == 64);
    assert!(size_of::<XfrmUserTmpl>() == 64);
    assert!(size_of::<XfrmAlgoHdr>() == 68);
    assert!(size_of::<XfrmAlgoAuthHdr>() == 72);
    assert!(size_of::<XfrmAlgoAeadHdr>() == 72);
    assert!(size_of::<XfrmEncapTmpl>() == 24);
    assert!(size_of::<XfrmMark>() == 8);
    assert!(size_of::<XfrmReplayStateEsn>() == 24);
    assert!(size_of::<XfrmUserMigrate>() == 76);
};

// ============================================================================
// High-Level Domain Types
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum XfrmDirection {
    In = XFRM_POLICY_IN,
    Out = XFRM_POLICY_OUT,
    Forward = XFRM_POLICY_FWD,
    Mask = XFRM_POLICY_MASK,
}

impl XfrmDirection {
    pub fn from_i32(v: i32) -> Result<Self, XfrmError> {
        match v {
            0 => Ok(Self::In),
            1 => Ok(Self::Out),
            2 => Ok(Self::Forward),
            3 => Ok(Self::Mask),
            _ => Err(XfrmError::new(EINVAL, format!("invalid XfrmDirection: {v}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum XfrmMode {
    Transport = XFRM_MODE_TRANSPORT,
    Tunnel = XFRM_MODE_TUNNEL,
}

impl XfrmMode {
    pub fn from_i32(v: i32) -> Result<Self, XfrmError> {
        match v {
            0 => Ok(Self::Transport),
            1 => Ok(Self::Tunnel),
            _ => Err(XfrmError::new(EINVAL, format!("invalid XfrmMode: {v}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum XfrmEncapType {
    None = 0,
    EspInUdpNonIke = UDP_ENCAP_ESPINUDP_NON_IKE,
    EspInUdp = UDP_ENCAP_ESPINUDP,
}

impl XfrmEncapType {
    pub fn from_i32(v: i32) -> Result<Self, XfrmError> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::EspInUdpNonIke),
            2 => Ok(Self::EspInUdp),
            _ => Err(XfrmError::new(EINVAL, format!("invalid XfrmEncapType: {v}"))),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct XfrmAlgo {
    pub name: String,
    pub key: Vec<u8>,
    pub trunc_len_bits: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct XfrmEncap {
    pub encap_type: XfrmEncapType,
    pub src_port: u16,
    pub dst_port: u16,
}

impl Default for XfrmEncap {
    fn default() -> Self {
        Self {
            encap_type: XfrmEncapType::None,
            src_port: 0,
            dst_port: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XfrmError {
    pub errno: i32,
    pub message: String,
}

impl XfrmError {
    pub fn new(errno: i32, message: impl Into<String>) -> Self {
        Self {
            errno,
            message: message.into(),
        }
    }
}

impl fmt::Display for XfrmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "XfrmError(errno={}): {}", self.errno, self.message)
    }
}

impl std::error::Error for XfrmError {}

/// Parameters for `ip_sec_add_security_association`.
#[derive(Debug, Clone)]
pub struct AddSaParams {
    pub transform_id: i32,
    pub mode: XfrmMode,
    pub source_address: String,
    pub destination_address: String,
    pub underlying_net_id: i32,
    pub spi: i32,
    pub mark_value: i32,
    pub mark_mask: i32,
    pub auth: XfrmAlgo,
    pub crypt: XfrmAlgo,
    pub aead: XfrmAlgo,
    pub encap: XfrmEncap,
    pub xfrm_interface_id: i32,
}

// ============================================================================
// Netlink Message Builder & Socket Abstractions
// ============================================================================

#[inline]
const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn as_bytes<T>(val: &T) -> &[u8] {
    unsafe { slice::from_raw_parts((val as *const T).cast::<u8>(), size_of::<T>()) }
}

/// Safe, zero-copy-friendly Netlink packet builder with 4-byte NLA alignment.
#[derive(Debug, Default, Clone)]
pub struct NetlinkBuilder {
    buf: Vec<u8>,
}

impl NetlinkBuilder {
    pub fn new(msg_type: u16, flags: u16, seq: u32) -> Self {
        let mut b = Self {
            buf: Vec::with_capacity(512),
        };
        let hdr = NlMsgHdr {
            nlmsg_len: 0,
            nlmsg_type: msg_type,
            nlmsg_flags: flags,
            nlmsg_seq: seq,
            nlmsg_pid: 0,
        };
        b.buf.extend_from_slice(as_bytes(&hdr));
        b
    }

    pub fn push_struct<T>(&mut self, val: &T) {
        self.buf.extend_from_slice(as_bytes(val));
        self.pad4();
    }

    pub fn push_attr_bytes(&mut self, nla_type: u16, payload: &[u8]) {
        let nla = NlAttr {
            nla_len: (size_of::<NlAttr>() + payload.len()) as u16,
            nla_type,
        };
        self.buf.extend_from_slice(as_bytes(&nla));
        self.buf.extend_from_slice(payload);
        self.pad4();
    }

    pub fn push_attr_u32(&mut self, nla_type: u16, val: u32) {
        self.push_attr_bytes(nla_type, &val.to_ne_bytes());
    }

    pub fn push_attr_struct<T>(&mut self, nla_type: u16, val: &T) {
        self.push_attr_bytes(nla_type, as_bytes(val));
    }

    pub fn push_attr_struct_with_tail<T>(&mut self, nla_type: u16, val: &T, tail: &[u8]) {
        let total = size_of::<NlAttr>() + size_of::<T>() + tail.len();
        let nla = NlAttr {
            nla_len: total as u16,
            nla_type,
        };
        self.buf.extend_from_slice(as_bytes(&nla));
        self.buf.extend_from_slice(as_bytes(val));
        self.buf.extend_from_slice(tail);
        self.pad4();
    }

    pub fn start_nested(&mut self, nla_type: u16) -> usize {
        let offset = self.buf.len();
        let nla = NlAttr {
            nla_len: 0,
            nla_type,
        };
        self.buf.extend_from_slice(as_bytes(&nla));
        offset
    }

    pub fn end_nested(&mut self, start_offset: usize) {
        let len = (self.buf.len() - start_offset) as u16;
        let len_bytes = len.to_ne_bytes();
        self.buf[start_offset] = len_bytes[0];
        self.buf[start_offset + 1] = len_bytes[1];
        self.pad4();
    }

    fn pad4(&mut self) {
        let aligned = align4(self.buf.len());
        self.buf.resize(aligned, 0);
    }

    pub fn finish(mut self) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

/// Validates a kernel Netlink ACK/response message.
pub fn validate_netlink_response(resp: &[u8], is_xfrm: bool) -> Result<(), XfrmError> {
    if resp.len() < size_of::<NlMsgHdr>() {
        return Err(XfrmError::new(EBADMSG, "truncated netlink response"));
    }
    let nlmsg_type = u16::from_ne_bytes([resp[4], resp[5]]);
    match nlmsg_type {
        NLMSG_NOOP | NLMSG_DONE => Ok(()),
        NLMSG_OVERRUN => Err(XfrmError::new(EBADMSG, "kernel netlink buffer overrun")),
        NLMSG_ERROR => {
            if resp.len() < size_of::<NlMsgHdr>() + size_of::<NlMsgErr>() {
                return Err(XfrmError::new(EBADMSG, "malformed NLMSG_ERROR response"));
            }
            let err_code = i32::from_ne_bytes([resp[16], resp[17], resp[18], resp[19]]);
            if err_code == 0 {
                Ok(())
            } else {
                Err(XfrmError::new(-err_code, "netlink kernel error"))
            }
        }
        t if is_xfrm && (XFRM_MSG_BASE..=XFRM_MSG_MAX).contains(&t) => Ok(()),
        _ if !is_xfrm => Ok(()),
        t => Err(XfrmError::new(
            EBADMSG,
            format!("out-of-range netlink message type: {t}"),
        )),
    }
}

/// Transport abstraction for `NETLINK_XFRM` and `NETLINK_ROUTE` transactions.
pub trait NetlinkTransport: Send + Sync {
    fn send_xfrm(&self, msg: &[u8]) -> Result<(), XfrmError>;
    fn send_rtnl(&self, msg: &[u8]) -> Result<(), XfrmError>;
}

/// Production Netlink transport opening `NETLINK_XFRM` and `NETLINK_ROUTE` sockets.
pub struct KernelNetlinkTransport;

impl KernelNetlinkTransport {
    fn transact(protocol: c_int, msg: &[u8], is_xfrm: bool) -> Result<(), XfrmError> {
        let fd = unsafe { socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, protocol) };
        if fd < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            return Err(XfrmError::new(err, "failed to open netlink socket"));
        }

        let res = (|| {
            let addr = SockAddrNl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: 0,
            };
            if unsafe {
                bind(
                    fd,
                    (&addr as *const SockAddrNl).cast(),
                    size_of::<SockAddrNl>() as u32,
                )
            } < 0
            {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(EINVAL);
                return Err(XfrmError::new(err, "failed to bind netlink socket"));
            }

            let sent = unsafe { send(fd, msg.as_ptr().cast(), msg.len(), 0) };
            if sent < 0 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(EINVAL);
                return Err(XfrmError::new(err, "netlink send failed"));
            }
            if sent as usize != msg.len() {
                return Err(XfrmError::new(EBADMSG, "short netlink send"));
            }

            let mut resp = [0u8; 8192];
            let recvd = unsafe { recv(fd, resp.as_mut_ptr().cast(), resp.len(), 0) };
            if recvd < 0 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(EINVAL);
                return Err(XfrmError::new(err, "netlink recv failed"));
            }

            validate_netlink_response(&resp[..recvd as usize], is_xfrm)
        })();

        unsafe {
            let _ = close(fd);
        }
        res
    }
}

impl NetlinkTransport for KernelNetlinkTransport {
    fn send_xfrm(&self, msg: &[u8]) -> Result<(), XfrmError> {
        Self::transact(NETLINK_XFRM, msg, true)
    }

    fn send_rtnl(&self, msg: &[u8]) -> Result<(), XfrmError> {
        Self::transact(NETLINK_ROUTE, msg, false)
    }
}

// ============================================================================
// Address Parsing & SPI Generator Helpers
// ============================================================================

fn parse_xfrm_addr(addr: &str) -> Result<(u16, [u8; 16]), XfrmError> {
    if addr.is_empty() {
        return Ok((AF_UNSPEC, [0u8; 16]));
    }
    if let Ok(v6) = addr.parse::<Ipv6Addr>() {
        return Ok((AF_INET6, v6.octets()));
    }
    if let Ok(v4) = addr.parse::<Ipv4Addr>() {
        let mut buf = [0u8; 16];
        buf[..4].copy_from_slice(&v4.octets());
        return Ok((AF_INET, buf));
    }
    Err(XfrmError::new(
        EAFNOSUPPORT,
        format!("invalid IP address: {addr}"),
    ))
}

fn parse_endpoint_pair(
    src_addr: &str,
    dst_addr: &str,
) -> Result<(u16, [u8; 16], [u8; 16]), XfrmError> {
    let (src_fam, src_bytes) = parse_xfrm_addr(src_addr)
        .map_err(|_| XfrmError::new(EINVAL, format!("invalid source address: {src_addr}")))?;
    let (dst_fam, dst_bytes) = parse_xfrm_addr(dst_addr)
        .map_err(|_| XfrmError::new(EINVAL, format!("invalid destination address: {dst_addr}")))?;

    if dst_fam == AF_UNSPEC || (src_fam != AF_UNSPEC && src_fam != dst_fam) {
        return Err(XfrmError::new(
            EINVAL,
            "invalid or mismatched endpoint address families",
        ));
    }
    Ok((dst_fam, src_bytes, dst_bytes))
}

fn fill_algo_name(dst: &mut [u8; 64], name: &str) {
    dst.fill(0);
    let bytes = name.as_bytes();
    let copy_len = bytes.len().min(63);
    dst[..copy_len].copy_from_slice(&bytes[..copy_len]);
}

fn default_lifetime_cfg() -> XfrmLifetimeCfg {
    XfrmLifetimeCfg {
        soft_byte_limit: XFRM_INF,
        hard_byte_limit: XFRM_INF,
        soft_packet_limit: XFRM_INF,
        hard_packet_limit: XFRM_INF,
        ..XfrmLifetimeCfg::default()
    }
}

fn fill_selector(family: u16) -> XfrmSelector {
    XfrmSelector {
        family,
        proto: AF_UNSPEC as u8,
        ..XfrmSelector::default()
    }
}

struct RandomSpi {
    next_val: u64,
    size: u64,
    min: u64,
    remaining: u64,
}

impl RandomSpi {
    fn new(min: u32, max: u32) -> Self {
        let seed = Self::seed_u64();
        let size = (max as u64).saturating_sub(min as u64) + 1;
        Self {
            next_val: seed,
            size,
            min: min as u64,
            remaining: size,
        }
    }

    fn seed_u64() -> u64 {
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            use std::io::Read;
            let mut buf = [0u8; 8];
            if f.read_exact(&mut buf).is_ok() {
                return u64::from_ne_bytes(buf);
            }
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x5EED_CAFE_BABE_1234)
    }

    fn next(&mut self) -> u32 {
        if self.remaining == 0 {
            return INVALID_SPI;
        }
        self.remaining -= 1;
        let v = (self.next_val % self.size) + self.min;
        self.next_val = self.next_val.wrapping_add(1);
        v as u32
    }
}

// ============================================================================
// XfrmController
// ============================================================================

/// Pure-Rust `XfrmController` for Android IPsec VPN & VoWiFi.
pub struct XfrmController {
    xfrm_intf_supported: AtomicBool,
    transport: Box<dyn NetlinkTransport>,
}

impl XfrmController {
    pub fn new() -> Self {
        Self::with_transport(false, Box::new(KernelNetlinkTransport))
    }

    pub fn with_transport(
        xfrm_intf_supported: bool,
        transport: Box<dyn NetlinkTransport>,
    ) -> Self {
        Self {
            xfrm_intf_supported: AtomicBool::new(xfrm_intf_supported),
            transport,
        }
    }

    pub fn is_xfrm_intf_supported_cached(&self) -> bool {
        self.xfrm_intf_supported.load(Ordering::Acquire)
    }

    /// Initializes the XFRM subsystem: removes stale `ipsec*` interfaces, probes
    /// kernel XFRM-I (`xfrm`) support, and flushes SAD + SPD.
    pub fn init(&self) -> Result<(), XfrmError> {
        self.flush_interfaces()?;
        let supported = self.probe_xfrm_intf_support();
        self.xfrm_intf_supported.store(supported, Ordering::Release);
        self.flush_sa_db()?;
        self.flush_policy_db()
    }

    pub fn flush_interfaces(&self) -> Result<(), XfrmError> {
        if let Ok(entries) = fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if name.starts_with(IPSEC_INTERFACE_PREFIX) {
                        self.ip_sec_remove_tunnel_interface(name)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn flush_sa_db(&self) -> Result<(), XfrmError> {
        let mut b = NetlinkBuilder::new(XFRM_MSG_FLUSHSA, NETLINK_REQUEST_FLAGS, 0);
        b.push_struct(&XfrmUserSaFlush {
            proto: IPSEC_PROTO_ANY,
        });
        self.transport.send_xfrm(&b.finish())
    }

    pub fn flush_policy_db(&self) -> Result<(), XfrmError> {
        let b = NetlinkBuilder::new(XFRM_MSG_FLUSHPOLICY, NETLINK_REQUEST_FLAGS, 0);
        self.transport.send_xfrm(&b.finish())
    }

    fn probe_xfrm_intf_support(&self) -> bool {
        const TEST_IFACE: &str = "ipsec_test";
        const TEST_IF_ID: i32 = 0xFFFF;
        let add_ok = self
            .add_xfrm_interface(TEST_IFACE, TEST_IF_ID, NETLINK_ROUTE_CREATE_FLAGS)
            .is_ok();
        let del_ok = self.ip_sec_remove_tunnel_interface(TEST_IFACE).is_ok();
        add_ok && del_ok
    }

    // ------------------------------------------------------------------------
    // Encap Socket Owner
    // ------------------------------------------------------------------------

    pub fn ip_sec_set_encap_socket_owner(
        socket_fd: RawFd,
        new_uid: u32,
        caller_uid: u32,
    ) -> Result<(), XfrmError> {
        let mut st = unsafe { core::mem::zeroed::<StatBuf>() };
        if unsafe { fstat(socket_fd, &mut st) } != 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            return Err(XfrmError::new(err, "fstat failed on encap socket"));
        }
        if st.st_uid != caller_uid {
            return Err(XfrmError::new(
                EPERM,
                "fchown disabled for non-owner calls",
            ));
        }
        if (st.st_mode & S_IFMT) != S_IFSOCK {
            return Err(XfrmError::new(EINVAL, "fd is not a socket"));
        }

        let mut optval: c_int = 0;
        let mut optlen: u32 = size_of::<c_int>() as u32;
        if unsafe {
            getsockopt(
                socket_fd,
                IPPROTO_UDP,
                UDP_ENCAP,
                (&mut optval as *mut c_int).cast(),
                &mut optlen,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            return Err(XfrmError::new(err, "getsockopt(UDP_ENCAP) failed"));
        }
        if optval != UDP_ENCAP_ESPINUDP as c_int
            && optval != UDP_ENCAP_ESPINUDP_NON_IKE as c_int
        {
            return Err(XfrmError::new(
                EINVAL,
                "socket does not have UDP-encap sockopt set",
            ));
        }
        if unsafe { fchown(socket_fd, new_uid, u32::MAX) } != 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            return Err(XfrmError::new(err, "fchown failed on encap socket"));
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // SPI Allocation (`XFRM_MSG_ALLOCSPI`)
    // ------------------------------------------------------------------------

    pub fn ip_sec_allocate_spi(
        &self,
        transform_id: i32,
        local_address: &str,
        remote_address: &str,
        in_spi: i32,
    ) -> Result<i32, XfrmError> {
        let (family, src_addr, dst_addr) = parse_endpoint_pair(local_address, remote_address)?;

        let (min_spi, max_spi) = if in_spi != 0 {
            (in_spi as u32, in_spi as u32)
        } else {
            (RAND_SPI_MIN, RAND_SPI_MAX)
        };

        let mut spi_info = XfrmUserSpiInfo {
            info: XfrmUserSaInfo {
                sel: fill_selector(AF_UNSPEC),
                id: XfrmId {
                    daddr: dst_addr,
                    spi: 0,
                    proto: IPPROTO_ESP,
                    _pad: [0; 3],
                },
                saddr: src_addr,
                lft: default_lifetime_cfg(),
                curlft: XfrmLifetimeCur::default(),
                stats: XfrmStats::default(),
                seq: 0,
                reqid: transform_id as u32,
                family,
                mode: XFRM_MODE_TRANSPORT,
                replay_window: REPLAY_WINDOW_SIZE,
                flags: 0,
                _pad: [0; 7],
            },
            min: 0,
            max: 0,
        };

        let mut rng = RandomSpi::new(min_spi, max_spi);
        let mut last_err = XfrmError::new(ENOENT, "no SPI available in range");
        loop {
            let candidate = rng.next();
            if candidate == INVALID_SPI {
                return Err(last_err);
            }
            spi_info.min = candidate;
            spi_info.max = candidate;

            let mut b = NetlinkBuilder::new(XFRM_MSG_ALLOCSPI, NETLINK_REQUEST_FLAGS, 0);
            b.push_struct(&spi_info);
            match self.transport.send_xfrm(&b.finish()) {
                Ok(()) => return Ok(candidate as i32),
                Err(e) if e.errno == ENOENT => {
                    last_err = e;
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }

    // ------------------------------------------------------------------------
    // Security Associations (`XFRM_MSG_UPDSA` / `XFRM_MSG_NEWSA` / `XFRM_MSG_DELSA`)
    // ------------------------------------------------------------------------

    pub fn ip_sec_add_security_association(&self, params: &AddSaParams) -> Result<(), XfrmError> {
        self.write_security_association(params, XFRM_MSG_UPDSA)
    }

    pub fn ip_sec_new_security_association(&self, params: &AddSaParams) -> Result<(), XfrmError> {
        self.write_security_association(params, XFRM_MSG_NEWSA)
    }

    fn write_security_association(
        &self,
        params: &AddSaParams,
        msg_type: u16,
    ) -> Result<(), XfrmError> {
        let (family, src_addr, dst_addr) =
            parse_endpoint_pair(&params.source_address, &params.destination_address)?;

        if !params.aead.name.is_empty()
            && (!params.auth.name.is_empty() || !params.crypt.name.is_empty())
        {
            return Err(XfrmError::new(
                EINVAL,
                "AEAD is mutually exclusive with Authentication and Encryption",
            ));
        }

        if params.aead.key.len() > MAX_KEY_LENGTH
            || params.auth.key.len() > MAX_KEY_LENGTH
            || params.crypt.key.len() > MAX_KEY_LENGTH
        {
            return Err(XfrmError::new(EINVAL, "key length exceeds MAX_KEY_LENGTH"));
        }

        let xfrm_intf_supported = self.is_xfrm_intf_supported_cached();
        let (xfrm_if_id, mark) = if xfrm_intf_supported {
            (params.xfrm_interface_id as u32, XfrmMark::default())
        } else {
            (
                0u32,
                XfrmMark {
                    v: params.mark_value as u32,
                    m: params.mark_mask as u32,
                },
            )
        };

        if params.mode != XfrmMode::Tunnel
            && (xfrm_if_id != 0
                || params.underlying_net_id != 0
                || mark.v != 0
                || mark.m != 0)
        {
            return Err(XfrmError::new(
                EINVAL,
                "xfrm_if_id, mark, and netId invalid for non-tunnel-mode transform",
            ));
        }
        if params.mode == XfrmMode::Tunnel && !xfrm_intf_supported && xfrm_if_id != 0 {
            return Err(XfrmError::new(
                EINVAL,
                "xfrm_if_id set for VTI Security Association",
            ));
        }

        let usersa = XfrmUserSaInfo {
            sel: fill_selector(AF_UNSPEC),
            id: XfrmId {
                daddr: dst_addr,
                spi: (params.spi as u32).to_be(),
                proto: IPPROTO_ESP,
                _pad: [0; 3],
            },
            saddr: src_addr,
            lft: default_lifetime_cfg(),
            curlft: XfrmLifetimeCur::default(),
            stats: XfrmStats::default(),
            seq: 0,
            reqid: params.transform_id as u32,
            family,
            mode: params.mode as u8,
            replay_window: REPLAY_WINDOW_SIZE,
            flags: if params.mode == XfrmMode::Transport {
                0
            } else {
                XFRM_STATE_AF_UNSPEC
            },
            _pad: [0; 7],
        };

        let mut b = NetlinkBuilder::new(msg_type, NETLINK_REQUEST_FLAGS, 0);
        b.push_struct(&usersa);

        // XFRMA_ALG_CRYPT
        if !params.crypt.name.is_empty() {
            let mut hdr = XfrmAlgoHdr {
                alg_name: [0; 64],
                alg_key_len: (params.crypt.key.len() * 8) as u32,
            };
            fill_algo_name(&mut hdr.alg_name, &params.crypt.name);
            b.push_attr_struct_with_tail(XFRMA_ALG_CRYPT, &hdr, &params.crypt.key);
        }

        // XFRMA_ALG_AUTH_TRUNC
        if !params.auth.name.is_empty() {
            let mut hdr = XfrmAlgoAuthHdr {
                alg_name: [0; 64],
                alg_key_len: (params.auth.key.len() * 8) as u32,
                alg_trunc_len: params.auth.trunc_len_bits as u32,
            };
            fill_algo_name(&mut hdr.alg_name, &params.auth.name);
            b.push_attr_struct_with_tail(XFRMA_ALG_AUTH_TRUNC, &hdr, &params.auth.key);
        }

        // XFRMA_ALG_AEAD
        if !params.aead.name.is_empty() {
            let mut hdr = XfrmAlgoAeadHdr {
                alg_name: [0; 64],
                alg_key_len: (params.aead.key.len() * 8) as u32,
                alg_icv_len: params.aead.trunc_len_bits as u32,
            };
            fill_algo_name(&mut hdr.alg_name, &params.aead.name);
            b.push_attr_struct_with_tail(XFRMA_ALG_AEAD, &hdr, &params.aead.key);
        }

        // XFRMA_MARK
        if mark.v != 0 || mark.m != 0 {
            b.push_attr_struct(XFRMA_MARK, &mark);
        }

        // XFRMA_OUTPUT_MARK (tunnel mode only)
        if params.mode == XfrmMode::Tunnel {
            let output_mark = if params.underlying_net_id != 0 {
                ((params.underlying_net_id as u32) & 0xFFFF)
                    | (1u32 << 16) // explicitlySelected
                    | (1u32 << 17) // protectedFromVpn
                    | (PERMISSION_SYSTEM << 18)
            } else {
                0u32
            };
            b.push_attr_u32(XFRMA_OUTPUT_MARK, output_mark);
        }

        // XFRMA_ENCAP
        if params.encap.encap_type != XfrmEncapType::None {
            let encap = XfrmEncapTmpl {
                encap_type: params.encap.encap_type as u16,
                encap_sport: params.encap.src_port.to_be(),
                encap_dport: params.encap.dst_port.to_be(),
                _pad: 0,
                encap_oa: [0; 16],
            };
            b.push_attr_struct(XFRMA_ENCAP, &encap);
        }

        // XFRMA_IF_ID
        if xfrm_if_id != 0 {
            b.push_attr_u32(XFRMA_IF_ID, xfrm_if_id);
        }

        // XFRMA_REPLAY_ESN_VAL (BMP extended replay window = 4096)
        let replay = XfrmReplayStateEsn {
            bmp_len: REPLAY_WINDOW_SIZE_ESN.div_ceil(32),
            replay_window: REPLAY_WINDOW_SIZE_ESN,
            ..XfrmReplayStateEsn::default()
        };
        b.push_attr_struct(XFRMA_REPLAY_ESN_VAL, &replay);

        self.transport.send_xfrm(&b.finish())
    }

    pub fn ip_sec_delete_security_association(
        &self,
        _transform_id: i32,
        source_address: &str,
        destination_address: &str,
        spi: i32,
        mark_value: i32,
        mark_mask: i32,
        xfrm_interface_id: i32,
    ) -> Result<(), XfrmError> {
        let (family, _src_addr, dst_addr) =
            parse_endpoint_pair(source_address, destination_address)?;

        let said = XfrmUserSaId {
            daddr: dst_addr,
            spi: (spi as u32).to_be(),
            family,
            proto: IPPROTO_ESP,
            _pad: 0,
        };

        let mut b = NetlinkBuilder::new(XFRM_MSG_DELSA, NETLINK_REQUEST_FLAGS, 0);
        b.push_struct(&said);

        if self.is_xfrm_intf_supported_cached() {
            if xfrm_interface_id != 0 {
                b.push_attr_u32(XFRMA_IF_ID, xfrm_interface_id as u32);
            }
        } else if mark_value != 0 || mark_mask != 0 {
            b.push_attr_struct(
                XFRMA_MARK,
                &XfrmMark {
                    v: mark_value as u32,
                    m: mark_mask as u32,
                },
            );
        }

        self.transport.send_xfrm(&b.finish())
    }

    // ------------------------------------------------------------------------
    // Transport Mode Socket Transforms (`setsockopt`)
    // ------------------------------------------------------------------------

    pub fn ip_sec_apply_transport_mode_transform(
        socket_fd: RawFd,
        transform_id: i32,
        direction: XfrmDirection,
        local_address: &str,
        remote_address: &str,
        spi: i32,
    ) -> Result<(), XfrmError> {
        let mut saddr = unsafe { core::mem::zeroed::<SockAddrStorage>() };
        let mut slen = size_of::<SockAddrStorage>() as u32;
        if unsafe { getsockname(socket_fd, (&mut saddr as *mut SockAddrStorage).cast(), &mut slen) }
            != 0
        {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            return Err(XfrmError::new(err, "getsockname failed"));
        }

        let (family, src_addr, dst_addr) = parse_endpoint_pair(local_address, remote_address)?;
        if saddr.ss_family == AF_INET && family != AF_INET {
            return Err(XfrmError::new(
                EINVAL,
                "IPv4 socket family does not match transform address family",
            ));
        }

        let effective_spi = if direction == XfrmDirection::Out {
            (spi as u32).to_be()
        } else {
            0
        };

        let policy = SockOptXfrmPolicy {
            info: XfrmUserPolicyInfo {
                sel: fill_selector(family),
                lft: default_lifetime_cfg(),
                curlft: XfrmLifetimeCur::default(),
                priority: 0,
                index: 0,
                dir: direction as u8,
                action: XFRM_POLICY_ALLOW,
                flags: XFRM_POLICY_LOCALOK,
                share: XFRM_SHARE_UNIQUE,
                _pad: [0; 4],
            },
            tmpl: XfrmUserTmpl {
                id: XfrmId {
                    daddr: dst_addr,
                    spi: effective_spi,
                    proto: IPPROTO_ESP,
                    _pad: [0; 3],
                },
                family,
                _pad0: 0,
                saddr: src_addr,
                reqid: transform_id as u32,
                mode: XFRM_MODE_TRANSPORT,
                share: XFRM_SHARE_UNIQUE,
                optional: 0,
                _pad1: 0,
                aalgos: ALGO_MASK_AUTH_ALL,
                ealgos: ALGO_MASK_CRYPT_ALL,
                calgos: 0,
            },
        };

        let (layer, opt) = match saddr.ss_family {
            AF_INET => (SOL_IP, IP_XFRM_POLICY),
            AF_INET6 => (SOL_IPV6, IPV6_XFRM_POLICY),
            _ => return Err(XfrmError::new(EAFNOSUPPORT, "unsupported socket family")),
        };

        if unsafe {
            setsockopt(
                socket_fd,
                layer,
                opt,
                (&policy as *const SockOptXfrmPolicy).cast(),
                size_of::<SockOptXfrmPolicy>() as u32,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            return Err(XfrmError::new(err, "setsockopt(XFRM_POLICY) failed"));
        }
        Ok(())
    }

    pub fn ip_sec_remove_transport_mode_transform(socket_fd: RawFd) -> Result<(), XfrmError> {
        let mut saddr = unsafe { core::mem::zeroed::<SockAddrStorage>() };
        let mut slen = size_of::<SockAddrStorage>() as u32;
        if unsafe { getsockname(socket_fd, (&mut saddr as *mut SockAddrStorage).cast(), &mut slen) }
            != 0
        {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            return Err(XfrmError::new(err, "getsockname failed"));
        }

        let (layer, opt) = match saddr.ss_family {
            AF_INET => (SOL_IP, IP_XFRM_POLICY),
            AF_INET6 => (SOL_IPV6, IPV6_XFRM_POLICY),
            _ => return Err(XfrmError::new(EAFNOSUPPORT, "unsupported socket family")),
        };

        if unsafe { setsockopt(socket_fd, layer, opt, core::ptr::null(), 0) } != 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            return Err(XfrmError::new(err, "setsockopt(XFRM_POLICY, null) failed"));
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Tunnel Mode Security Policies (`NEWPOLICY` / `UPDPOLICY` / `DELPOLICY`)
    // ------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn ip_sec_add_security_policy(
        &self,
        transform_id: i32,
        sel_addr_family: u16,
        direction: XfrmDirection,
        tmpl_src_address: &str,
        tmpl_dst_address: &str,
        spi: i32,
        mark_value: i32,
        mark_mask: i32,
        xfrm_interface_id: i32,
    ) -> Result<(), XfrmError> {
        self.process_security_policy(
            transform_id,
            sel_addr_family,
            direction,
            tmpl_src_address,
            tmpl_dst_address,
            spi,
            mark_value,
            mark_mask,
            xfrm_interface_id,
            XFRM_MSG_NEWPOLICY,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn ip_sec_update_security_policy(
        &self,
        transform_id: i32,
        sel_addr_family: u16,
        direction: XfrmDirection,
        tmpl_src_address: &str,
        tmpl_dst_address: &str,
        spi: i32,
        mark_value: i32,
        mark_mask: i32,
        xfrm_interface_id: i32,
    ) -> Result<(), XfrmError> {
        self.process_security_policy(
            transform_id,
            sel_addr_family,
            direction,
            tmpl_src_address,
            tmpl_dst_address,
            spi,
            mark_value,
            mark_mask,
            xfrm_interface_id,
            XFRM_MSG_UPDPOLICY,
        )
    }

    pub fn ip_sec_delete_security_policy(
        &self,
        transform_id: i32,
        sel_addr_family: u16,
        direction: XfrmDirection,
        mark_value: i32,
        mark_mask: i32,
        xfrm_interface_id: i32,
    ) -> Result<(), XfrmError> {
        self.process_security_policy(
            transform_id,
            sel_addr_family,
            direction,
            "",
            "",
            0,
            mark_value,
            mark_mask,
            xfrm_interface_id,
            XFRM_MSG_DELPOLICY,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn process_security_policy(
        &self,
        transform_id: i32,
        sel_addr_family: u16,
        direction: XfrmDirection,
        tmpl_src_address: &str,
        tmpl_dst_address: &str,
        spi: i32,
        mark_value: i32,
        mark_mask: i32,
        xfrm_interface_id: i32,
        msg_type: u16,
    ) -> Result<(), XfrmError> {
        let xfrm_intf_supported = self.is_xfrm_intf_supported_cached();

        let mut b = NetlinkBuilder::new(msg_type, NETLINK_REQUEST_FLAGS, 0);

        if msg_type == XFRM_MSG_DELPOLICY {
            let pid = XfrmUserPolicyId {
                sel: fill_selector(sel_addr_family),
                index: 0,
                dir: direction as u8,
                _pad: [0; 3],
            };
            b.push_struct(&pid);
        } else {
            let (family, src_addr, dst_addr) =
                parse_endpoint_pair(tmpl_src_address, tmpl_dst_address)?;
            let policy = XfrmUserPolicyInfo {
                sel: fill_selector(sel_addr_family),
                lft: default_lifetime_cfg(),
                curlft: XfrmLifetimeCur::default(),
                priority: 0,
                index: 0,
                dir: direction as u8,
                action: XFRM_POLICY_ALLOW,
                flags: XFRM_POLICY_LOCALOK,
                share: XFRM_SHARE_UNIQUE,
                _pad: [0; 4],
            };
            let tmpl = XfrmUserTmpl {
                id: XfrmId {
                    daddr: dst_addr,
                    spi: (spi as u32).to_be(),
                    proto: IPPROTO_ESP,
                    _pad: [0; 3],
                },
                family,
                _pad0: 0,
                saddr: src_addr,
                reqid: transform_id as u32,
                mode: XFRM_MODE_TUNNEL,
                share: XFRM_SHARE_UNIQUE,
                optional: 0,
                _pad1: 0,
                aalgos: ALGO_MASK_AUTH_ALL,
                ealgos: ALGO_MASK_CRYPT_ALL,
                calgos: 0,
            };
            b.push_struct(&policy);
            b.push_attr_struct(XFRMA_TMPL, &tmpl);
        }

        if xfrm_intf_supported {
            if xfrm_interface_id != 0 {
                b.push_attr_u32(XFRMA_IF_ID, xfrm_interface_id as u32);
            }
        } else if mark_value != 0 || mark_mask != 0 {
            b.push_attr_struct(
                XFRMA_MARK,
                &XfrmMark {
                    v: mark_value as u32,
                    m: mark_mask as u32,
                },
            );
        }

        self.transport.send_xfrm(&b.finish())
    }

    // ------------------------------------------------------------------------
    // Tunnel Interfaces: XFRM-I (`xfrm`) & VTI (`vti`/`vti6`) via RTNL
    // ------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn ip_sec_add_tunnel_interface(
        &self,
        device_name: &str,
        local_address: &str,
        remote_address: &str,
        ikey: i32,
        okey: i32,
        interface_id: i32,
    ) -> Result<(), XfrmError> {
        self.add_or_update_tunnel_interface(
            device_name,
            local_address,
            remote_address,
            ikey,
            okey,
            interface_id,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn ip_sec_update_tunnel_interface(
        &self,
        device_name: &str,
        local_address: &str,
        remote_address: &str,
        ikey: i32,
        okey: i32,
        interface_id: i32,
    ) -> Result<(), XfrmError> {
        self.add_or_update_tunnel_interface(
            device_name,
            local_address,
            remote_address,
            ikey,
            okey,
            interface_id,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn add_or_update_tunnel_interface(
        &self,
        device_name: &str,
        local_address: &str,
        remote_address: &str,
        ikey: i32,
        okey: i32,
        interface_id: i32,
        is_update: bool,
    ) -> Result<(), XfrmError> {
        let flags = if is_update {
            NETLINK_REQUEST_FLAGS
        } else {
            NETLINK_ROUTE_CREATE_FLAGS
        };
        if self.is_xfrm_intf_supported_cached() {
            self.add_xfrm_interface(device_name, interface_id, flags)
        } else {
            self.add_vti_interface(
                device_name,
                local_address,
                remote_address,
                ikey,
                okey,
                flags,
            )
        }
    }

    fn add_xfrm_interface(
        &self,
        device_name: &str,
        interface_id: i32,
        flags: u16,
    ) -> Result<(), XfrmError> {
        if device_name.is_empty() || device_name.len() >= IFNAMSIZ {
            return Err(XfrmError::new(EINVAL, "invalid XFRM interface name"));
        }

        let mut b = NetlinkBuilder::new(RTM_NEWLINK, flags, 0);
        b.push_struct(&IfInfoMsg::default());

        let mut ifname = [0u8; IFNAMSIZ];
        ifname[..device_name.len()].copy_from_slice(device_name.as_bytes());
        b.push_attr_bytes(IFLA_IFNAME, &ifname);

        let link_info = b.start_nested(IFLA_LINKINFO);
        b.push_attr_bytes(IFLA_INFO_KIND, b"xfrm\0");
        let info_data = b.start_nested(IFLA_INFO_DATA);
        b.push_attr_u32(IFLA_XFRM_LINK, LOOPBACK_IFINDEX);
        b.push_attr_u32(IFLA_XFRM_IF_ID, interface_id as u32);
        b.end_nested(info_data);
        b.end_nested(link_info);

        self.transport.send_rtnl(&b.finish())
    }

    fn add_vti_interface(
        &self,
        device_name: &str,
        local_address: &str,
        remote_address: &str,
        ikey: i32,
        okey: i32,
        flags: u16,
    ) -> Result<(), XfrmError> {
        if device_name.is_empty()
            || device_name.len() >= IFNAMSIZ
            || local_address.is_empty()
            || remote_address.is_empty()
        {
            return Err(XfrmError::new(
                EINVAL,
                "required VTI creation parameter missing or invalid",
            ));
        }

        let (loc_fam, loc_bytes) = parse_xfrm_addr(local_address)?;
        let (rem_fam, rem_bytes) = parse_xfrm_addr(remote_address)?;
        if loc_fam != rem_fam || (loc_fam != AF_INET && loc_fam != AF_INET6) {
            return Err(XfrmError::new(
                EINVAL,
                "local and remote VTI address families do not match",
            ));
        }
        let addr_len = if loc_fam == AF_INET { 4 } else { 16 };
        let kind: &[u8] = if loc_fam == AF_INET6 {
            b"vti6\0"
        } else {
            b"vti\0"
        };

        let mut b = NetlinkBuilder::new(RTM_NEWLINK, flags, 0);
        b.push_struct(&IfInfoMsg::default());
        b.push_attr_bytes(IFLA_IFNAME, device_name.as_bytes());

        let link_info = b.start_nested(IFLA_LINKINFO);
        b.push_attr_bytes(IFLA_INFO_KIND, kind);
        let info_data = b.start_nested(IFLA_INFO_DATA);
        b.push_attr_bytes(IFLA_VTI_LOCAL, &loc_bytes[..addr_len]);
        b.push_attr_bytes(IFLA_VTI_REMOTE, &rem_bytes[..addr_len]);
        b.push_attr_u32(IFLA_VTI_IKEY, (ikey as u32).to_be());
        b.push_attr_u32(IFLA_VTI_OKEY, (okey as u32).to_be());
        b.end_nested(info_data);
        b.end_nested(link_info);

        self.transport.send_rtnl(&b.finish())
    }

    pub fn ip_sec_remove_tunnel_interface(&self, device_name: &str) -> Result<(), XfrmError> {
        if device_name.is_empty() || device_name.len() >= IFNAMSIZ {
            return Err(XfrmError::new(EINVAL, "invalid interface name"));
        }

        let mut b = NetlinkBuilder::new(RTM_DELLINK, NETLINK_REQUEST_FLAGS, 0);
        b.push_struct(&IfInfoMsg::default());
        b.push_attr_bytes(IFLA_IFNAME, device_name.as_bytes());
        self.transport.send_rtnl(&b.finish())
    }

    // ------------------------------------------------------------------------
    // MOBIKE / Tunnel Migration (`XFRM_MSG_MIGRATE`)
    // ------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn ip_sec_migrate(
        &self,
        transform_id: i32,
        sel_addr_family: u16,
        direction: XfrmDirection,
        old_source_address: &str,
        old_destination_address: &str,
        new_source_address: &str,
        new_destination_address: &str,
        xfrm_interface_id: i32,
    ) -> Result<(), XfrmError> {
        let (old_family, old_saddr, old_daddr) =
            parse_endpoint_pair(old_source_address, old_destination_address)?;
        let (new_family, new_saddr, new_daddr) =
            parse_endpoint_pair(new_source_address, new_destination_address)?;

        let policy_id = XfrmUserPolicyId {
            sel: fill_selector(sel_addr_family),
            index: 0,
            dir: direction as u8,
            _pad: [0; 3],
        };

        let migrate = XfrmUserMigrate {
            old_daddr,
            old_saddr,
            new_daddr,
            new_saddr,
            proto: IPPROTO_ESP,
            mode: XFRM_MODE_TUNNEL,
            reserved: 0,
            reqid: transform_id as u32,
            old_family,
            new_family,
        };

        let mut b = NetlinkBuilder::new(XFRM_MSG_MIGRATE, NETLINK_REQUEST_FLAGS, 0);
        b.push_struct(&policy_id);
        b.push_attr_struct(XFRMA_MIGRATE, &migrate);
        if self.is_xfrm_intf_supported_cached() && xfrm_interface_id != 0 {
            b.push_attr_u32(XFRMA_IF_ID, xfrm_interface_id as u32);
        }

        self.transport.send_xfrm(&b.finish())
    }

    pub fn dump(&self) -> String {
        format!(
            "XfrmController\n  XFRM-I support: {}\n",
            self.is_xfrm_intf_supported_cached() as u8
        )
    }
}

impl Default for XfrmController {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct MockTransport {
        xfrm_msgs: Arc<Mutex<Vec<Vec<u8>>>>,
        rtnl_msgs: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl NetlinkTransport for MockTransport {
        fn send_xfrm(&self, msg: &[u8]) -> Result<(), XfrmError> {
            self.xfrm_msgs.lock().unwrap().push(msg.to_vec());
            Ok(())
        }

        fn send_rtnl(&self, msg: &[u8]) -> Result<(), XfrmError> {
            self.rtnl_msgs.lock().unwrap().push(msg.to_vec());
            Ok(())
        }
    }

    #[test]
    fn test_add_sa_aead_and_migrate_xfrmi() {
        let xfrm_msgs = Arc::new(Mutex::new(Vec::new()));
        let rtnl_msgs = Arc::new(Mutex::new(Vec::new()));
        let ctrl = XfrmController::with_transport(
            true,
            Box::new(MockTransport {
                xfrm_msgs: xfrm_msgs.clone(),
                rtnl_msgs: rtnl_msgs.clone(),
            }),
        );

        let spi = ctrl
            .ip_sec_allocate_spi(1, "192.0.2.1", "198.51.100.1", 0x12345678)
            .unwrap();
        assert_eq!(spi, 0x12345678);

        let params = AddSaParams {
            transform_id: 1,
            mode: XfrmMode::Tunnel,
            source_address: "192.0.2.1".into(),
            destination_address: "198.51.100.1".into(),
            underlying_net_id: 100,
            spi,
            mark_value: 0,
            mark_mask: 0,
            auth: XfrmAlgo::default(),
            crypt: XfrmAlgo::default(),
            aead: XfrmAlgo {
                name: "rfc4106(gcm(aes))".into(),
                key: vec![0xAA; 20],
                trunc_len_bits: 128,
            },
            encap: XfrmEncap {
                encap_type: XfrmEncapType::EspInUdp,
                src_port: 4500,
                dst_port: 4500,
            },
            xfrm_interface_id: 42,
        };
        ctrl.ip_sec_add_security_association(&params).unwrap();

        ctrl.ip_sec_add_security_policy(
            1,
            AF_INET6,
            XfrmDirection::Out,
            "192.0.2.1",
            "198.51.100.1",
            spi,
            0,
            0,
            42,
        )
        .unwrap();

        ctrl.ip_sec_migrate(
            1,
            AF_INET6,
            XfrmDirection::Out,
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.5",
            "198.51.100.1",
            42,
        )
        .unwrap();

        ctrl.ip_sec_add_tunnel_interface("ipsec42", "192.0.2.1", "198.51.100.1", 0, 0, 42)
            .unwrap();
        ctrl.ip_sec_remove_tunnel_interface("ipsec42").unwrap();

        assert_eq!(xfrm_msgs.lock().unwrap().len(), 4);
        assert_eq!(rtnl_msgs.lock().unwrap().len(), 2);

        // Verify XFRM_MSG_UPDSA header type on message #1
        let sa_msg = &xfrm_msgs.lock().unwrap()[1];
        let msg_type = u16::from_ne_bytes([sa_msg[4], sa_msg[5]]);
        assert_eq!(msg_type, XFRM_MSG_UPDSA);
    }

    #[test]
    fn test_aead_mutual_exclusion_rejected() {
        let ctrl = XfrmController::with_transport(
            true,
            Box::new(MockTransport {
                xfrm_msgs: Arc::new(Mutex::new(Vec::new())),
                rtnl_msgs: Arc::new(Mutex::new(Vec::new())),
            }),
        );
        let params = AddSaParams {
            transform_id: 1,
            mode: XfrmMode::Transport,
            source_address: "10.0.0.1".into(),
            destination_address: "10.0.0.2".into(),
            underlying_net_id: 0,
            spi: 1000,
            mark_value: 0,
            mark_mask: 0,
            auth: XfrmAlgo {
                name: "hmac(sha256)".into(),
                key: vec![1; 32],
                trunc_len_bits: 128,
            },
            crypt: XfrmAlgo::default(),
            aead: XfrmAlgo {
                name: "rfc4106(gcm(aes))".into(),
                key: vec![2; 20],
                trunc_len_bits: 128,
            },
            encap: XfrmEncap::default(),
            xfrm_interface_id: 0,
        };
        assert_eq!(
            ctrl.ip_sec_add_security_association(&params).unwrap_err().errno,
            EINVAL
        );
    }
}
