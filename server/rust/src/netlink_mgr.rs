// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust implementation of Android 17 `NetlinkManager` and `NetlinkHandler`.
//!
//! Zero external crate dependencies (`std` + raw POSIX/Linux syscalls only; target
//! `aarch64-linux-android`, zero SVE/SVE2). Manages 4 Netlink listener threads:
//! 1. `NETLINK_KOBJECT_UEVENT` (`0xffffffff`, ASCII kobject uevents)
//! 2. `NETLINK_ROUTE` (`RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR |
//!    RTMGRP_IPV6_ROUTE | (1 << (RTNLGRP_ND_USEROPT - 1))`, binary RTNL)
//! 3. `NETLINK_NFLOG` (group 1 `NFLOG_QUOTA_GROUP`, `xt_quota2` / `qlog` / `xt_idletimer`)
//! 4. `NETLINK_NETFILTER` (group 0, binary unicast + NFLOG PF_UNBIND/PF_BIND/BIND
//!    for `strict` cleartext detection)
//!
//! Decodes kernel messages into `NetlinkEvent` and dispatches to `EventReporter`
//! (via `NetlinkEventSink`) and `InterfaceController`/`RouteController` hooks.

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void, CStr};
use std::fmt;
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::io::RawFd;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

// ============================================================================
// Linux Netlink / RTNL / Netfilter Constants & Raw Syscalls
// ============================================================================

const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const AF_NETLINK: c_int = 16;

const SOCK_DGRAM: c_int = 2;
const SOCK_CLOEXEC: c_int = 0o2000000;
const EFD_CLOEXEC: c_int = 0o2000000;
const EFD_NONBLOCK: c_int = 0o4000;

const SOL_SOCKET: c_int = 1;
const SO_RCVBUF: c_int = 8;
const SO_PASSCRED: c_int = 16;
const SO_RCVBUFFORCE: c_int = 33;

const POLLIN: i16 = 0x0001;
const EINTR: i32 = 4;
const EINVAL: i32 = 22;

// Netlink protocols
pub const NETLINK_ROUTE: c_int = 0;
pub const NETLINK_NFLOG: c_int = 5;
pub const NETLINK_NETFILTER: c_int = 12;
pub const NETLINK_KOBJECT_UEVENT: c_int = 15;

// AOSP NFLOG groups
pub const NFLOG_QUOTA_GROUP: u32 = 1;
pub const NETFILTER_STRICT_GROUP: u32 = 2;
pub const NFLOG_WAKEUP_GROUP: u32 = 3;

// RTNL multicast groups
pub const RTMGRP_LINK: u32 = 1;
pub const RTMGRP_IPV4_IFADDR: u32 = 0x10;
pub const RTMGRP_IPV6_IFADDR: u32 = 0x100;
pub const RTMGRP_IPV6_ROUTE: u32 = 0x400;
pub const RTNLGRP_ND_USEROPT: u32 = 20;
pub const ROUTE_NETLINK_GROUPS: u32 = RTMGRP_LINK
    | RTMGRP_IPV4_IFADDR
    | RTMGRP_IPV6_IFADDR
    | RTMGRP_IPV6_ROUTE
    | (1u32 << (RTNLGRP_ND_USEROPT - 1));

// RTNL message types
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_NEWNDUSEROPT: u16 = 68;

// Interface flags & attributes
const IFF_LOWER_UP: u32 = 1 << 16;
const IFLA_IFNAME: u16 = 3;

// Address attributes
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_FLAGS: u16 = 8;

// Route attributes
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTN_UNICAST: u8 = 1;
const RT_TABLE_MAIN: u8 = 254;

// ND useropt RDNSS
const ND_OPT_RDNSS: u8 = 25;
const NDUSEROPT_SRCADDR: u16 = 1;

// Netfilter NFLOG constants for strict socket config & parsing
const NLM_F_REQUEST: u16 = 0x0001;
const NFNL_SUBSYS_ULOG: u16 = 4;
const NFULNL_MSG_PACKET: u16 = 0;
const NFULNL_MSG_CONFIG: u16 = 1;
const NFULNL_MSG_TYPE_PACKET: u16 = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET;
const NFULNL_MSG_TYPE_CONFIG: u16 = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG;
const NFULA_CFG_CMD: u16 = 1;
const NFULNL_CFG_CMD_BIND: u8 = 1;
const NFULNL_CFG_CMD_PF_BIND: u8 = 3;
const NFULNL_CFG_CMD_PF_UNBIND: u8 = 4;
const NFULA_PAYLOAD: u16 = 9;
const NFULA_UID: u16 = 11;

const IFNAMSIZ: usize = 16;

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

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct NflogCfgCmd {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
    nfgen_family: u8,
    version: u8,
    res_id: u16,
    nfa_len: u16,
    nfa_type: u16,
    command: u8,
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
    fn if_indextoname(ifindex: u32, ifname: *mut c_char) -> *mut c_char;
}

// ============================================================================
// Errors & Format Types
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetlinkError {
    pub errno: i32,
    pub message: String,
}

impl NetlinkError {
    pub fn new(errno: i32, message: impl Into<String>) -> Self {
        Self {
            errno,
            message: message.into(),
        }
    }
}

impl fmt::Display for NetlinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NetlinkError(errno={}): {}", self.errno, self.message)
    }
}

impl std::error::Error for NetlinkError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetlinkFormat {
    Ascii,
    Binary,
    BinaryUnicast,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetlinkAction {
    Unknown,
    Add,
    Remove,
    Change,
    LinkUp,
    LinkDown,
    AddressUpdated,
    AddressRemoved,
    Rdnss,
    RouteUpdated,
    RouteRemoved,
}

/// Decoded kernel event matching `sysutils/NetlinkEvent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetlinkEvent {
    pub subsystem: String,
    pub action: NetlinkAction,
    pub params: HashMap<String, String>,
}

impl NetlinkEvent {
    pub fn new(subsystem: impl Into<String>, action: NetlinkAction) -> Self {
        Self {
            subsystem: subsystem.into(),
            action,
            params: HashMap::new(),
        }
    }

    pub fn insert_param(&mut self, key: impl Into<String>, val: impl Into<String>) {
        self.params.insert(key.into(), val.into());
    }

    pub fn find_param(&self, key: &str) -> Option<&str> {
        self.params.get(key).map(String::as_str)
    }
}

// ============================================================================
// EventReporter & Controller Dispatch Traits
// ============================================================================

/// Downstream sink for the 11 unsolicited events (implemented by `EventReporter`).
pub trait NetlinkEventSink: Send + Sync {
    fn on_interface_added(&self, if_name: &str);
    fn on_interface_removed(&self, if_name: &str);
    fn on_interface_changed(&self, if_name: &str, up: bool);
    fn on_interface_link_state_changed(&self, if_name: &str, up: bool);
    fn on_quota_limit_reached(&self, alert_name: &str, if_name: &str);
    fn on_interface_class_activity_changed(
        &self,
        is_active: bool,
        label: i32,
        timestamp: i64,
        uid: i32,
    );
    fn on_interface_address_updated(&self, addr: &str, if_name: &str, flags: i32, scope: i32);
    fn on_interface_address_removed(&self, addr: &str, if_name: &str, flags: i32, scope: i32);
    fn on_interface_dns_server_info(&self, if_name: &str, lifetime: i64, servers: &[String]);
    fn on_route_changed(&self, updated: bool, route: &str, gateway: &str, if_name: &str);
    fn on_strict_cleartext_detected(&self, uid: i32, hex: &str);
}

/// Hooks into `NetworkController` / `InterfaceController` / `RouteController` / `SockDiag`.
pub trait ControllerCallbacks: Send + Sync {
    fn add_interface_address(&self, if_index: u32, address: &str);
    /// Returns `true` if sockets bound to `address` should be destroyed via `SOCK_DIAG`.
    fn remove_interface_address(&self, if_index: u32, address: &str) -> bool;
    fn destroy_sockets(&self, ip_addr: &str, if_index: u32);
    fn on_interface_changed(&self, _if_name: &str, _added: bool) {}
    fn on_route_changed(&self, _updated: bool, _route: &str, _gateway: &str, _if_name: &str) {}
}

/// No-op default controller hooks for standalone testing.
pub struct NoopControllerCallbacks;

impl ControllerCallbacks for NoopControllerCallbacks {
    fn add_interface_address(&self, _if_index: u32, _address: &str) {}
    fn remove_interface_address(&self, _if_index: u32, _address: &str) -> bool {
        false
    }
    fn destroy_sockets(&self, _ip_addr: &str, _if_index: u32) {}
}

// ============================================================================
// Pure-Rust Netlink Decoders (ASCII, RTNL, NFLOG Quota, NFLOG Strict)
// ============================================================================

#[inline]
const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn lookup_ifname(ifindex: u32) -> String {
    if ifindex == 0 {
        return String::new();
    }
    let mut buf = [0 as c_char; IFNAMSIZ];
    let ptr = unsafe { if_indextoname(ifindex, buf.as_mut_ptr()) };
    if ptr.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

fn format_ip(family: u8, bytes: &[u8]) -> Option<String> {
    match family {
        AF_INET if bytes.len() >= 4 => {
            Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string())
        }
        AF_INET6 if bytes.len() >= 16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&bytes[..16]);
            Some(Ipv6Addr::from(arr).to_string())
        }
        _ => None,
    }
}

/// Decodes a NUL-separated `NETLINK_KOBJECT_UEVENT` ASCII message.
pub fn parse_ascii_uevent(buf: &[u8]) -> Option<NetlinkEvent> {
    let mut parts = buf.split(|&b| b == 0).filter(|s| !s.is_empty());
    let _header = parts.next()?;

    let mut subsystem = String::new();
    let mut action = NetlinkAction::Unknown;
    let mut params = HashMap::new();

    for entry in parts {
        let s = std::str::from_utf8(entry).ok()?;
        if let Some((k, v)) = s.split_once('=') {
            match k {
                "ACTION" => {
                    action = match v {
                        "add" => NetlinkAction::Add,
                        "remove" => NetlinkAction::Remove,
                        "change" => NetlinkAction::Change,
                        _ => NetlinkAction::Unknown,
                    };
                }
                "SUBSYSTEM" => subsystem = v.to_string(),
                _ => {
                    params.insert(k.to_string(), v.to_string());
                }
            }
        }
    }

    if subsystem.is_empty() {
        return None;
    }
    Some(NetlinkEvent {
        subsystem,
        action,
        params,
    })
}

/// Decodes a binary `NETLINK_ROUTE` message (`RTM_NEWLINK`/`DELLINK`/`NEWADDR`/
/// `DELADDR`/`NEWROUTE`/`DELROUTE`/`NEWNDUSEROPT`).
pub fn parse_rtnetlink_msg(buf: &[u8]) -> Option<NetlinkEvent> {
    if buf.len() < 16 {
        return None;
    }
    let nlmsg_len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let nlmsg_type = u16::from_ne_bytes([buf[4], buf[5]]);
    if nlmsg_len < 16 || nlmsg_len > buf.len() {
        return None;
    }
    let body = &buf[16..nlmsg_len];

    match nlmsg_type {
        RTM_NEWLINK | RTM_DELLINK => {
            if body.len() < 16 {
                return None;
            }
            let ifi_index = i32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
            let ifi_flags = u32::from_ne_bytes([body[8], body[9], body[10], body[11]]);
            let mut ifname = String::new();
            for_each_rta(&body[16..], |rta_type, payload| {
                if rta_type == IFLA_IFNAME {
                    let trimmed = payload.strip_suffix(&[0]).unwrap_or(payload);
                    ifname = String::from_utf8_lossy(trimmed).into_owned();
                }
            });
            if ifname.is_empty() && ifi_index > 0 {
                ifname = lookup_ifname(ifi_index as u32);
            }
            let action = if nlmsg_type == RTM_DELLINK {
                NetlinkAction::Remove
            } else if (ifi_flags & IFF_LOWER_UP) != 0 {
                NetlinkAction::LinkUp
            } else {
                NetlinkAction::LinkDown
            };
            let mut evt = NetlinkEvent::new("net", action);
            evt.insert_param("INTERFACE", ifname);
            Some(evt)
        }
        RTM_NEWADDR | RTM_DELADDR => {
            if body.len() < 8 {
                return None;
            }
            let family = body[0];
            let prefixlen = body[1];
            let mut flags = u32::from(body[2]);
            let scope = body[3];
            let ifindex = u32::from_ne_bytes([body[4], body[5], body[6], body[7]]);

            let mut addr_str = None;
            for_each_rta(&body[8..], |rta_type, payload| match rta_type {
                IFA_LOCAL => {
                    addr_str = format_ip(family, payload);
                }
                IFA_ADDRESS if addr_str.is_none() => {
                    addr_str = format_ip(family, payload);
                }
                IFA_FLAGS if payload.len() >= 4 => {
                    flags = u32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                }
                _ => {}
            });

            let ip = addr_str?;
            let action = if nlmsg_type == RTM_NEWADDR {
                NetlinkAction::AddressUpdated
            } else {
                NetlinkAction::AddressRemoved
            };
            let mut evt = NetlinkEvent::new("net", action);
            evt.insert_param("ADDRESS", format!("{ip}/{prefixlen}"));
            evt.insert_param("FLAGS", flags.to_string());
            evt.insert_param("SCOPE", scope.to_string());
            evt.insert_param("IFINDEX", ifindex.to_string());
            evt.insert_param("INTERFACE", lookup_ifname(ifindex));
            Some(evt)
        }
        RTM_NEWROUTE | RTM_DELROUTE => {
            if body.len() < 12 {
                return None;
            }
            let family = body[0];
            let dst_len = body[1];
            let src_len = body[2];
            let table = body[4];
            let rtm_type = body[7];
            if src_len != 0 || rtm_type != RTN_UNICAST || table != RT_TABLE_MAIN {
                return None;
            }

            let mut dst = None;
            let mut gw = None;
            let mut oif = 0u32;
            for_each_rta(&body[12..], |rta_type, payload| match rta_type {
                RTA_DST => dst = format_ip(family, payload),
                RTA_GATEWAY => gw = format_ip(family, payload),
                RTA_OIF if payload.len() >= 4 => {
                    oif = u32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                }
                _ => {}
            });

            let route_ip = dst.unwrap_or_else(|| {
                if family == AF_INET6 {
                    "::".to_string()
                } else {
                    "0.0.0.0".to_string()
                }
            });
            let action = if nlmsg_type == RTM_NEWROUTE {
                NetlinkAction::RouteUpdated
            } else {
                NetlinkAction::RouteRemoved
            };
            let mut evt = NetlinkEvent::new("net", action);
            evt.insert_param("ROUTE", format!("{route_ip}/{dst_len}"));
            if let Some(g) = gw {
                evt.insert_param("GATEWAY", g);
            }
            if oif != 0 {
                evt.insert_param("INTERFACE", lookup_ifname(oif));
            }
            Some(evt)
        }
        RTM_NEWNDUSEROPT => {
            // struct nduseroptmsg (16 bytes) followed by ICMPv6 ND option(s)
            if body.len() < 16 {
                return None;
            }
            let family = body[0];
            let opts_len = u16::from_ne_bytes([body[2], body[3]]) as usize;
            let ifindex = i32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
            let icmp_type = body[8];
            let icmp_code = body[9];
            // Match AOSP NetlinkEvent.cpp:466-473: require AF_INET6 + ND_ROUTER_ADVERT (134) + code 0.
            if family != AF_INET6 || icmp_type != 134 || icmp_code != 0 {
                return None;
            }
            if 16 + opts_len > body.len() || opts_len < 8 {
                return None;
            }
            let opt = &body[16..16 + opts_len];
            let opt_type = opt[0];
            let opt_units = usize::from(opt[1]) * 8;
            if opt_type != ND_OPT_RDNSS || opt_units < 24 || opt_units > opt.len() {
                let _ = NDUSEROPT_SRCADDR;
                return None;
            }
            let ifname = lookup_ifname(ifindex.max(0) as u32);
            let lifetime = u32::from_be_bytes([opt[4], opt[5], opt[6], opt[7]]);
            let mut servers = Vec::new();
            let mut pos = 8usize;
            while pos + 16 <= opt_units {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&opt[pos..pos + 16]);
                let addr = Ipv6Addr::from(arr);
                if arr[0] == 0xfe && (arr[1] & 0xc0) == 0x80 && !ifname.is_empty() {
                    servers.push(format!("{addr}%{ifname}"));
                } else {
                    servers.push(addr.to_string());
                }
                pos += 16;
            }
            if servers.is_empty() {
                return None;
            }
            let mut evt = NetlinkEvent::new("net", NetlinkAction::Rdnss);
            evt.insert_param("INTERFACE", ifname);
            evt.insert_param("LIFETIME", lifetime.to_string());
            evt.insert_param("SERVERS", servers.join(","));
            Some(evt)
        }
        _ => None,
    }
}

/// Decodes a `NETLINK_NFLOG` (ulog_packet_msg) message used by `xt_quota2` / `qlog`.
pub fn parse_nflog_quota_msg(buf: &[u8]) -> Option<NetlinkEvent> {
    // nlmsghdr (16) + ulog_packet_msg (mark:8, ts_sec:8, ts_usec:8, hook:4, indev:16, outdev:16,
    // data_len:8, prefix:32) -> minimum 16 + 100 bytes on 64-bit.
    if buf.len() < 16 + 100 {
        return None;
    }
    let body = &buf[16..];
    let indev = cstr_slice(&body[28..44]);
    let outdev = cstr_slice(&body[44..60]);
    let prefix = cstr_slice(&body[68..100]);
    let iface = if !indev.is_empty() { indev } else { outdev };

    let mut evt = NetlinkEvent::new("qlog", NetlinkAction::Change);
    evt.insert_param("ALERT_NAME", prefix);
    evt.insert_param("INTERFACE", iface);
    Some(evt)
}

/// Decodes a `NETLINK_NETFILTER` `NFULNL_MSG_PACKET` message for `strict` cleartext detection.
pub fn parse_nflog_strict_msg(buf: &[u8]) -> Option<NetlinkEvent> {
    if buf.len() < 20 {
        return None;
    }
    let nlmsg_len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let nlmsg_type = u16::from_ne_bytes([buf[4], buf[5]]);
    if nlmsg_type != NFULNL_MSG_TYPE_PACKET || nlmsg_len < 20 || nlmsg_len > buf.len() {
        return None;
    }

    let mut uid: Option<u32> = None;
    let mut payload_hex: Option<String> = None;

    for_each_rta(&buf[20..nlmsg_len], |nla_type, payload| match nla_type & 0x3FFF {
        NFULA_UID if payload.len() >= 4 => {
            uid = Some(u32::from_be_bytes([
                payload[0], payload[1], payload[2], payload[3],
            ]));
        }
        NFULA_PAYLOAD if !payload.is_empty() => {
            let cap = payload.len().min(64);
            let mut hex = String::with_capacity(cap * 2);
            for &b in &payload[..cap] {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                hex.push(HEX[(b >> 4) as usize] as char);
                hex.push(HEX[(b & 0x0F) as usize] as char);
            }
            payload_hex = Some(hex);
        }
        _ => {}
    });

    let mut evt = NetlinkEvent::new("strict", NetlinkAction::Change);
    evt.insert_param("UID", uid?.to_string());
    evt.insert_param("HEX", payload_hex?);
    Some(evt)
}

fn cstr_slice(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

fn for_each_rta<F: FnMut(u16, &[u8])>(buf: &[u8], mut f: F) {
    let mut off = 0usize;
    while off + 4 <= buf.len() {
        let len = u16::from_ne_bytes([buf[off], buf[off + 1]]) as usize;
        let ty = u16::from_ne_bytes([buf[off + 2], buf[off + 3]]);
        if len < 4 || off + len > buf.len() {
            break;
        }
        f(ty, &buf[off + 4..off + len]);
        let step = align4(len);
        if step == 0 {
            break;
        }
        off = match off.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }
}

// ============================================================================
// NetlinkHandler
// ============================================================================

/// Routes decoded `NetlinkEvent`s to `EventReporter` and controller callbacks.
pub struct NetlinkHandler {
    sink: Arc<dyn NetlinkEventSink>,
    controllers: Arc<dyn ControllerCallbacks>,
}

impl NetlinkHandler {
    pub fn new(
        sink: Arc<dyn NetlinkEventSink>,
        controllers: Arc<dyn ControllerCallbacks>,
    ) -> Self {
        Self { sink, controllers }
    }

    pub fn on_event(&self, evt: &NetlinkEvent) {
        match evt.subsystem.as_str() {
            "net" => self.handle_net_event(evt),
            "qlog" | "xt_quota2" => {
                if let (Some(alert), Some(iface)) =
                    (evt.find_param("ALERT_NAME"), evt.find_param("INTERFACE"))
                {
                    self.sink.on_quota_limit_reached(alert, iface);
                }
            }
            "strict" => {
                if let (Some(uid_str), Some(hex)) = (evt.find_param("UID"), evt.find_param("HEX")) {
                    if let Ok(uid) = uid_str.parse::<i32>() {
                        self.sink.on_strict_cleartext_detected(uid, hex);
                    }
                }
            }
            "xt_idletimer" => {
                if let Some(state) = evt.find_param("STATE") {
                    let is_active = state == "active";
                    let timestamp = evt
                        .find_param("TIME_NS")
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0);
                    if let Some(label_str) = evt.find_param("INTERFACE") {
                        if let Ok(label) = label_str.parse::<i32>() {
                            let uid = if is_active {
                                evt.find_param("UID")
                                    .and_then(|s| s.parse::<i32>().ok())
                                    .unwrap_or(-1)
                            } else {
                                -1
                            };
                            self.sink.on_interface_class_activity_changed(
                                is_active, label, timestamp, uid,
                            );
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_net_event(&self, evt: &NetlinkEvent) {
        let iface = evt.find_param("INTERFACE").unwrap_or("");
        match evt.action {
            NetlinkAction::Add => {
                self.controllers.on_interface_changed(iface, true);
                self.sink.on_interface_added(iface);
            }
            NetlinkAction::Remove => {
                self.controllers.on_interface_changed(iface, false);
                self.sink.on_interface_removed(iface);
            }
            NetlinkAction::Change => {
                if let (Some(alert), Some(ifn)) =
                    (evt.find_param("ALERT_NAME"), evt.find_param("INTERFACE"))
                {
                    if alert == "quotaReachedAlert" {
                        self.sink.on_quota_limit_reached(alert, ifn);
                    }
                } else {
                    self.sink.on_interface_changed("nana", true);
                }
            }
            NetlinkAction::LinkUp => self.sink.on_interface_link_state_changed(iface, true),
            NetlinkAction::LinkDown => self.sink.on_interface_link_state_changed(iface, false),
            NetlinkAction::AddressUpdated | NetlinkAction::AddressRemoved => {
                let Some(address) = evt.find_param("ADDRESS") else {
                    return;
                };
                let ip_only = address.split('/').next().unwrap_or(address);
                let if_index = evt
                    .find_param("IFINDEX")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let updated = evt.action == NetlinkAction::AddressUpdated;

                if updated {
                    self.controllers.add_interface_address(if_index, address);
                } else if self.controllers.remove_interface_address(if_index, address) {
                    let destroy_idx = if ip_only.starts_with("fe80:") {
                        if_index
                    } else {
                        0
                    };
                    self.controllers.destroy_sockets(ip_only, destroy_idx);
                }

                if !iface.is_empty() {
                    if let (Some(flags_s), Some(scope_s)) =
                        (evt.find_param("FLAGS"), evt.find_param("SCOPE"))
                    {
                        if let (Ok(flags), Ok(scope)) =
                            (flags_s.parse::<i32>(), scope_s.parse::<i32>())
                        {
                            if updated {
                                self.sink
                                    .on_interface_address_updated(address, iface, flags, scope);
                            } else {
                                self.sink
                                    .on_interface_address_removed(address, iface, flags, scope);
                            }
                        }
                    }
                }
            }
            NetlinkAction::Rdnss => {
                if let (Some(lifetime_s), Some(servers_s)) =
                    (evt.find_param("LIFETIME"), evt.find_param("SERVERS"))
                {
                    if let Ok(lifetime) = lifetime_s.parse::<i64>() {
                        let servers: Vec<String> = servers_s
                            .split(',')
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect();
                        self.sink
                            .on_interface_dns_server_info(iface, lifetime, &servers);
                    }
                }
            }
            NetlinkAction::RouteUpdated | NetlinkAction::RouteRemoved => {
                let Some(route) = evt.find_param("ROUTE") else {
                    return;
                };
                let gateway = evt.find_param("GATEWAY").unwrap_or("");
                let ifn = evt.find_param("INTERFACE").unwrap_or("");
                if !gateway.is_empty() || !ifn.is_empty() {
                    let updated = evt.action == NetlinkAction::RouteUpdated;
                    self.controllers
                        .on_route_changed(updated, route, gateway, ifn);
                    self.sink.on_route_changed(updated, route, gateway, ifn);
                }
            }
            NetlinkAction::Unknown => {}
        }
    }
}

// ============================================================================
// NetlinkManager (4 Listener Threads)
// ============================================================================

struct ListenerSlot {
    sock_fd: RawFd,
    event_fd: RawFd,
    thread: Option<JoinHandle<()>>,
}

impl ListenerSlot {
    fn stop(mut self) {
        let one: u64 = 1;
        unsafe {
            let _ = write(self.event_fd, (&one as *const u64).cast(), size_of::<u64>());
        }
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
        unsafe {
            let _ = close(self.sock_fd);
            let _ = close(self.event_fd);
        }
    }
}

struct ManagerState {
    uevent: Option<ListenerSlot>,
    route: Option<ListenerSlot>,
    quota: Option<ListenerSlot>,
    strict: Option<ListenerSlot>,
}

/// Manages the 4 Netlink listener threads (`UEVENT`, `ROUTE`, `NFLOG_QUOTA`, `STRICT`).
pub struct NetlinkManager {
    handler: Arc<NetlinkHandler>,
    state: Mutex<ManagerState>,
}

impl NetlinkManager {
    pub fn new(
        sink: Arc<dyn NetlinkEventSink>,
        controllers: Arc<dyn ControllerCallbacks>,
    ) -> Self {
        Self {
            handler: Arc::new(NetlinkHandler::new(sink, controllers)),
            state: Mutex::new(ManagerState {
                uevent: None,
                route: None,
                quota: None,
                strict: None,
            }),
        }
    }

    pub fn handler(&self) -> Arc<NetlinkHandler> {
        Arc::clone(&self.handler)
    }

    fn send_nflog_config_cmd(fd: RawFd, group: u16, command: u8, family: u8) -> Result<(), i32> {
        let cmd = NflogCfgCmd {
            nlmsg_len: size_of::<NflogCfgCmd>() as u32,
            nlmsg_type: NFULNL_MSG_TYPE_CONFIG,
            nlmsg_flags: NLM_F_REQUEST,
            nlmsg_seq: 0,
            nlmsg_pid: 0,
            nfgen_family: family,
            version: 0,
            res_id: group.to_be(),
            nfa_len: 5, // 4-byte nfattr + 1-byte command
            nfa_type: NFULA_CFG_CMD,
            command,
        };
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&cmd as *const NflogCfgCmd).cast::<u8>(),
                size_of::<NflogCfgCmd>(),
            )
        };
        let rc = unsafe { send(fd, bytes.as_ptr().cast(), bytes.len(), 0) };
        if rc < 0 {
            Err(std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL))
        } else {
            Ok(())
        }
    }

    fn setup_socket(
        &self,
        name: &str,
        family: c_int,
        groups: u32,
        format: NetlinkFormat,
        config_nflog: bool,
    ) -> Result<ListenerSlot, NetlinkError> {
        let sock_fd = unsafe { socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, family) };
        if sock_fd < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            return Err(NetlinkError::new(
                err,
                format!("socket(family={family}) failed for {name}"),
            ));
        }

        let sz: c_int = 64 * 1024;
        let on: c_int = 1;
        let rcvbuf_ok = unsafe {
            setsockopt(
                sock_fd,
                SOL_SOCKET,
                SO_RCVBUFFORCE,
                (&sz as *const c_int).cast(),
                size_of::<c_int>() as u32,
            ) == 0
                || setsockopt(
                    sock_fd,
                    SOL_SOCKET,
                    SO_RCVBUF,
                    (&sz as *const c_int).cast(),
                    size_of::<c_int>() as u32,
                ) == 0
        };
        if !rcvbuf_ok {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            unsafe {
                let _ = close(sock_fd);
            }
            return Err(NetlinkError::new(err, format!("SO_RCVBUF failed for {name}")));
        }

        if unsafe {
            setsockopt(
                sock_fd,
                SOL_SOCKET,
                SO_PASSCRED,
                (&on as *const c_int).cast(),
                size_of::<c_int>() as u32,
            )
        } < 0
        {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            unsafe {
                let _ = close(sock_fd);
            }
            return Err(NetlinkError::new(
                err,
                format!("SO_PASSCRED failed for {name}"),
            ));
        }

        let nladdr = SockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: groups,
        };
        if unsafe {
            bind(
                sock_fd,
                (&nladdr as *const SockAddrNl).cast(),
                size_of::<SockAddrNl>() as u32,
            )
        } < 0
        {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            unsafe {
                let _ = close(sock_fd);
            }
            return Err(NetlinkError::new(err, format!("bind failed for {name}")));
        }

        if config_nflog {
            let cfg_res = Self::send_nflog_config_cmd(sock_fd, 0, NFULNL_CFG_CMD_PF_UNBIND, AF_INET)
                .and_then(|_| {
                    Self::send_nflog_config_cmd(sock_fd, 0, NFULNL_CFG_CMD_PF_BIND, AF_INET)
                })
                .and_then(|_| {
                    Self::send_nflog_config_cmd(sock_fd, 0, NFULNL_CFG_CMD_BIND, AF_UNSPEC)
                });
            if let Err(err) = cfg_res {
                unsafe {
                    let _ = close(sock_fd);
                }
                return Err(NetlinkError::new(err, format!("NFLOG config failed for {name}")));
            }
        }

        let event_fd = unsafe { eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
        if event_fd < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EINVAL);
            unsafe {
                let _ = close(sock_fd);
            }
            return Err(NetlinkError::new(err, format!("eventfd failed for {name}")));
        }

        let handler = Arc::clone(&self.handler);
        let thread = thread::Builder::new()
            .name(name.to_string())
            .spawn(move || Self::listener_loop(sock_fd, event_fd, family, format, handler))
            .map_err(|e| {
                unsafe {
                    let _ = close(sock_fd);
                    let _ = close(event_fd);
                }
                NetlinkError::new(
                    e.raw_os_error().unwrap_or(EINVAL),
                    format!("failed to spawn {name}: {e}"),
                )
            })?;

        Ok(ListenerSlot {
            sock_fd,
            event_fd,
            thread: Some(thread),
        })
    }

    fn listener_loop(
        sock_fd: RawFd,
        event_fd: RawFd,
        family: c_int,
        format: NetlinkFormat,
        handler: Arc<NetlinkHandler>,
    ) {
        let mut buf = vec![0u8; 64 * 1024];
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
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == EINTR {
                    continue;
                }
                break;
            }
            if (fds[0].revents & POLLIN) != 0 {
                break;
            }
            if (fds[1].revents & POLLIN) != 0 {
                let n = unsafe { recv(sock_fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
                if n <= 0 {
                    if n < 0 {
                        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                        if err == 105 /* ENOBUFS */ {
                            eprintln!("netd: netlink recv ENOBUFS on family={family}");
                        }
                    }
                    continue;
                }
                let data = &buf[..n as usize];
                if family == NETLINK_ROUTE && format != NetlinkFormat::Ascii {
                    let mut off = 0usize;
                    while off + 16 <= data.len() {
                        let nlmsg_len = u32::from_ne_bytes([
                            data[off],
                            data[off + 1],
                            data[off + 2],
                            data[off + 3],
                        ]) as usize;
                        if nlmsg_len < 16 || off + nlmsg_len > data.len() {
                            break;
                        }
                        if let Some(e) = parse_rtnetlink_msg(&data[off..off + nlmsg_len]) {
                            handler.on_event(&e);
                        }
                        let aligned = (nlmsg_len + 3) & !3;
                        if aligned == 0 {
                            break;
                        }
                        off = off.saturating_add(aligned);
                    }
                } else {
                    let evt = match (family, format) {
                        (_, NetlinkFormat::Ascii) => parse_ascii_uevent(data),
                        (NETLINK_NFLOG, _) => parse_nflog_quota_msg(data),
                        (NETLINK_NETFILTER, NetlinkFormat::BinaryUnicast) => {
                            parse_nflog_strict_msg(data)
                        }
                        _ => None,
                    };
                    if let Some(e) = evt {
                        handler.on_event(&e);
                    }
                }
            }
        }
    }

    /// Starts all 4 Netlink listener threads (`UEVENT`, `ROUTE`, `QUOTA`, `STRICT`).
    /// Matches AOSP `NetlinkManager::start()`: `UEVENT` and `ROUTE` are mandatory,
    /// while `QUOTA` and `STRICT` are best-effort if unsupported by the kernel.
    pub fn start(&self) -> Result<(), NetlinkError> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());

        st.uevent = Some(self.setup_socket(
            "NetlinkUevent",
            NETLINK_KOBJECT_UEVENT,
            0xFFFF_FFFF,
            NetlinkFormat::Ascii,
            false,
        )?);

        st.route = Some(self.setup_socket(
            "NetlinkRoute",
            NETLINK_ROUTE,
            ROUTE_NETLINK_GROUPS,
            NetlinkFormat::Binary,
            false,
        )?);

        st.quota = self
            .setup_socket(
                "NetlinkQuota",
                NETLINK_NFLOG,
                NFLOG_QUOTA_GROUP,
                NetlinkFormat::Binary,
                false,
            )
            .ok();

        st.strict = self
            .setup_socket(
                "NetlinkStrict",
                NETLINK_NETFILTER,
                0,
                NetlinkFormat::BinaryUnicast,
                true,
            )
            .ok();

        Ok(())
    }

    pub fn stop(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = st.uevent.take() {
            s.stop();
        }
        if let Some(s) = st.route.take() {
            s.stop();
        }
        if let Some(s) = st.quota.take() {
            s.stop();
        }
        if let Some(s) = st.strict.take() {
            s.stop();
        }
    }
}

impl Drop for NetlinkManager {
    fn drop(&mut self) {
        self.stop();
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    struct RecordingSink {
        events: Mutex<Vec<String>>,
    }

    impl RecordingSink {
        fn new() -> Self {
            Self {
                events: Mutex::new(Vec::new()),
            }
        }
        fn push(&self, s: String) {
            self.events.lock().unwrap().push(s);
        }
    }

    impl NetlinkEventSink for RecordingSink {
        fn on_interface_added(&self, if_name: &str) {
            self.push(format!("add:{if_name}"));
        }
        fn on_interface_removed(&self, if_name: &str) {
            self.push(format!("rm:{if_name}"));
        }
        fn on_interface_changed(&self, if_name: &str, up: bool) {
            self.push(format!("chg:{if_name}:{up}"));
        }
        fn on_interface_link_state_changed(&self, if_name: &str, up: bool) {
            self.push(format!("link:{if_name}:{up}"));
        }
        fn on_quota_limit_reached(&self, alert_name: &str, if_name: &str) {
            self.push(format!("quota:{alert_name}:{if_name}"));
        }
        fn on_interface_class_activity_changed(
            &self,
            is_active: bool,
            label: i32,
            ts: i64,
            uid: i32,
        ) {
            self.push(format!("idle:{is_active}:{label}:{ts}:{uid}"));
        }
        fn on_interface_address_updated(&self, addr: &str, if_name: &str, flags: i32, scope: i32) {
            self.push(format!("addr+:{addr}:{if_name}:{flags}:{scope}"));
        }
        fn on_interface_address_removed(&self, addr: &str, if_name: &str, flags: i32, scope: i32) {
            self.push(format!("addr-:{addr}:{if_name}:{flags}:{scope}"));
        }
        fn on_interface_dns_server_info(&self, if_name: &str, lifetime: i64, servers: &[String]) {
            self.push(format!("rdnss:{if_name}:{lifetime}:{}", servers.join(",")));
        }
        fn on_route_changed(&self, updated: bool, route: &str, gateway: &str, if_name: &str) {
            self.push(format!("route:{updated}:{route}:{gateway}:{if_name}"));
        }
        fn on_strict_cleartext_detected(&self, uid: i32, hex: &str) {
            self.push(format!("strict:{uid}:{hex}"));
        }
    }

    #[test]
    fn test_ascii_uevent_and_idletimer_dispatch() {
        let sink = Arc::new(RecordingSink::new());
        let handler = NetlinkHandler::new(sink.clone(), Arc::new(NoopControllerCallbacks));

        let raw = b"change@/devices/virtual/xt_idletimer\0ACTION=change\0SUBSYSTEM=xt_idletimer\0INTERFACE=1\0STATE=active\0TIME_NS=123456789\0UID=10042\0";
        let evt = parse_ascii_uevent(raw).unwrap();
        handler.on_event(&evt);

        let raw_add = b"add@/class/net/wlan0\0ACTION=add\0SUBSYSTEM=net\0INTERFACE=wlan0\0";
        let evt_add = parse_ascii_uevent(raw_add).unwrap();
        handler.on_event(&evt_add);

        let events = sink.events.lock().unwrap();
        assert_eq!(events[0], "idle:true:1:123456789:10042");
        assert_eq!(events[1], "add:wlan0");
    }

    #[test]
    fn test_strict_nflog_parsing_and_dispatch() {
        let sink = Arc::new(RecordingSink::new());
        let handler = NetlinkHandler::new(sink.clone(), Arc::new(NoopControllerCallbacks));

        let mut msg = vec![0u8; 20];
        msg[4..6].copy_from_slice(&NFULNL_MSG_TYPE_PACKET.to_ne_bytes());
        // NFULA_UID = 10200
        msg.extend_from_slice(&8u16.to_ne_bytes());
        msg.extend_from_slice(&NFULA_UID.to_ne_bytes());
        msg.extend_from_slice(&10200u32.to_be_bytes());
        // NFULA_PAYLOAD = [0x45, 0x00, 0x00, 0x3c]
        msg.extend_from_slice(&8u16.to_ne_bytes());
        msg.extend_from_slice(&NFULA_PAYLOAD.to_ne_bytes());
        msg.extend_from_slice(&[0x45, 0x00, 0x00, 0x3c]);
        let total = msg.len() as u32;
        msg[0..4].copy_from_slice(&total.to_ne_bytes());

        let evt = parse_nflog_strict_msg(&msg).unwrap();
        handler.on_event(&evt);
        assert_eq!(sink.events.lock().unwrap()[0], "strict:10200:4500003c");
    }
}
