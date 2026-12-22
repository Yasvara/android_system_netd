// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Android 17 + Yasvara OS `RouteController`.
//!
//! Direct zero-dependency replacement for `RouteController.h/.cpp`, managing
//! Linux FIB policy routing rules (`10000..32000`), per-interface routing tables
//! (`97`, `ifindex + 1000`, `ifindex + 1_000_000_000`), `/data/misc/net/rt_tables`,
//! dummy network blackhole setup, and Yasvara OS TCP `initcwnd=32`/`initrwnd=64`
//! route metrics.

use core::ffi::{c_char, c_int, c_uint};
use core::mem::zeroed;
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Mutex;

use crate::cidr_parse::parse_prefix_str;
use crate::fwmark_bits::{fwmark_encode, FwmarkFields};
use crate::netlink_cmd::{
    get_rtm_u32_attribute, last_neg_errno, rt_netlink_flush, send_netlink_msg, FibRuleHdr,
    RtMsg, RtNetlinkMsg, AF_INET, AF_INET6, ENOENT, FRA_FWMARK, FRA_FWMASK, FRA_IIFNAME,
    FRA_OIFNAME, FRA_PRIORITY, FRA_TABLE, FR_ACT_PROHIBIT, FR_ACT_TO_TBL, FR_ACT_UNREACHABLE,
    NETLINK_REQUEST_FLAGS, NETLINK_ROUTE_CREATE_FLAGS, NETLINK_ROUTE_REPLACE_FLAGS,
    NETLINK_RULE_CREATE_FLAGS, NLM_F_EXCL, RTA_DST, RTA_GATEWAY, RTA_METRICS, RTA_OIF,
    RTA_PRIORITY, RTA_TABLE, RTAX_INITCWND, RTAX_INITRWND, RTAX_MTU, RTM_DELROUTE, RTM_DELRULE,
    RTM_GETROUTE, RTM_GETRULE, RTM_NEWROUTE, RTM_NEWRULE, RTN_THROW, RTN_UNICAST,
    RTN_UNREACHABLE, RTPROT_STATIC, RT_SCOPE_LINK, RT_SCOPE_UNIVERSE, RT_TABLE_LOCAL,
    RT_TABLE_MAIN, RT_TABLE_UNSPEC, SOCK_CLOEXEC, SOCK_DGRAM,
};
use crate::route_table_cache::is_v4_local_prefix;
use crate::uid_ranges::{UidRange, INVALID_UID};

// ---------------------------------------------------------------------------
// FIB rule priorities (exact Android 17 RouteController.h values)
// ---------------------------------------------------------------------------

pub const RULE_PRIORITY_VPN_OVERRIDE_SYSTEM: i32 = 10000;
pub const RULE_PRIORITY_VPN_OVERRIDE_OIF: i32 = 11000;
pub const RULE_PRIORITY_VPN_OUTPUT_TO_LOCAL: i32 = 12000;
pub const RULE_PRIORITY_SECURE_VPN: i32 = 13000;
pub const RULE_PRIORITY_PROHIBIT_NON_VPN: i32 = 14000;
pub const RULE_PRIORITY_UID_EXPLICIT_NETWORK: i32 = 15000;
pub const RULE_PRIORITY_EXPLICIT_NETWORK: i32 = 16000;
pub const RULE_PRIORITY_OUTPUT_INTERFACE: i32 = 17000;
pub const RULE_PRIORITY_LOCAL_NETWORK: i32 = 20000;
pub const RULE_PRIORITY_TETHERING: i32 = 21000;
pub const RULE_PRIORITY_UID_IMPLICIT_NETWORK: i32 = 22000;
pub const RULE_PRIORITY_IMPLICIT_NETWORK: i32 = 23000;
pub const RULE_PRIORITY_BYPASSABLE_VPN_NO_LOCAL_EXCLUSION: i32 = 24000;
/// Alias for legacy/short-name callers referencing bypassable VPN priority.
pub const RULE_PRIORITY_BYPASSABLE_VPN: i32 = RULE_PRIORITY_BYPASSABLE_VPN_NO_LOCAL_EXCLUSION;
pub const RULE_PRIORITY_UID_LOCAL_ROUTES: i32 = 25000;
pub const RULE_PRIORITY_LOCAL_ROUTES: i32 = 26000;
pub const RULE_PRIORITY_BYPASSABLE_VPN_LOCAL_EXCLUSION: i32 = 27000;
pub const RULE_PRIORITY_VPN_FALLTHROUGH: i32 = 28000;
pub const RULE_PRIORITY_UID_DEFAULT_NETWORK: i32 = 29000;
pub const RULE_PRIORITY_UID_DEFAULT_UNREACHABLE: i32 = 30000;
pub const RULE_PRIORITY_DEFAULT_NETWORK: i32 = 31000;
pub const RULE_PRIORITY_UNREACHABLE: i32 = 32000;

// ---------------------------------------------------------------------------
// Routing table & network constants
// ---------------------------------------------------------------------------

pub const ROUTE_TABLE_LOCAL_NETWORK: u32 = 97;
pub const ROUTE_TABLE_OFFSET_FROM_INDEX: u32 = 1000;
pub const ROUTE_TABLE_OFFSET_FROM_INDEX_FOR_LOCAL: u32 = 1_000_000_000;

pub const ROUTE_TABLE_NAME_LOCAL_NETWORK: &str = "local_network";
pub const ROUTE_TABLE_NAME_LOCAL: &str = "local";
pub const ROUTE_TABLE_NAME_MAIN: &str = "main";
pub const INTERFACE_LOCAL_SUFFIX: &str = "_local";

pub const RT_TABLES_PATH: &str = "/data/misc/net/rt_tables";
pub const RT_TABLES_MODE: u32 = 0o644;
pub const AID_SYSTEM: u32 = 1000;
pub const AID_WIFI: u32 = 1010;

pub const LOCAL_NET_ID: u32 = 99;
pub const NETID_UNSET: u32 = 0;
pub const MARK_UNSET: u32 = 0;
pub const FWMARK_NET_ID_MASK: u16 = 0xFFFF;
pub const FWMARK_UID_BILLING_MASK: u32 = 1 << 20;
pub const FWMARK_INGRESS_CPU_WAKEUP_MASK: u32 = 1 << 31;

pub const LOCAL_MANGLE_INPUT: &str = "routectrl_mangle_INPUT";
pub const DUMMY_INTERFACE_NAME: &str = "dummy0";
pub const IIF_LOOPBACK: &str = "lo";
pub const UID_ROOT: u32 = 0;
pub const IFNAMSIZ: usize = 16;

// Yasvara OS TCP tuning applied to default unicast routes (RouteController.cpp)
pub const SARING_DEFAULT_INITCWND: u32 = 32;
pub const SARING_DEFAULT_INITRWND: u32 = 64;

// UidRanges sub-priority bounds (UidRanges.h)
pub const SUB_PRIORITY_HIGHEST: i32 = 0;
pub const SUB_PRIORITY_LOWEST: i32 = 998;
pub const SUB_PRIORITY_NO_DEFAULT: i32 = 999;

// Fixed IPv4 local multicast prefix (RFC 2365 / RFC 5771)
pub const V4_FIXED_LOCAL_PREFIXES: &[&str] = &["224.0.0.0/24"];

// Linux errno magnitudes
const ESRCH: i32 = 3;
const EFAULT: i32 = 14;
const EEXIST: i32 = 17;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const ERANGE: i32 = 34;
const ENOTUNIQ: i32 = 76;
const EUSERS: i32 = 87;
const EREMOTEIO: i32 = 121;

// ioctl constants for dummy0 interface bring-up
const SIOCGIFFLAGS: u32 = 0x8913;
const SIOCSIFFLAGS: u32 = 0x8914;
const IFF_UP: i16 = 0x1;

#[cfg(target_os = "android")]
type IoctlReq = c_int;
#[cfg(not(target_os = "android"))]
type IoctlReq = core::ffi::c_ulong;

#[allow(dead_code)]
#[repr(C)]
struct IfReqFlags {
    ifr_name: [u8; IFNAMSIZ],
    ifr_flags: i16,
    _pad: [u8; 22],
}

extern "C" {
    fn if_nametoindex(ifname: *const c_char) -> c_uint;
    fn chown(path: *const c_char, owner: u32, group: u32) -> c_int;
    fn socket(domain: c_int, sock_type: c_int, protocol: c_int) -> c_int;
    fn ioctl(fd: c_int, request: IoctlReq, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Network permission level matching `Permission.h`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Permission {
    #[default]
    None = 0x0,
    Network = 0x1,
    System = 0x3,
}

/// How the routing table number is determined for route modification requests.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableType {
    /// Compute the table number based on the interface index.
    Interface = 0,
    /// Fixed table (`97`) used for routes to directly-connected clients/peers.
    LocalNetwork = 1,
}

/// Map from UID sub-priority (`0..=999`) to inclusive [`UidRange`] lists.
pub type UidRangeMap = BTreeMap<i32, Vec<UidRange>>;

/// Callback signature for invoking iptables-restore on `mangle` table commands.
/// Parameters: `(table, command) -> i32` (0 on success).
pub type IptablesRestoreFn = fn(table: &str, command: &str) -> i32;

/// Trait-object executor for applying `routectrl_mangle_INPUT` rules via the
/// shared `IptablesRestoreController` on both IPv4 and IPv6 (`V4V6`).
pub trait RouteIptablesExecutor: Send + Sync {
    fn execute_mangle_v4v6(&self, command: &str) -> i32;
}

/// Callback signature for resolving an interface name to its kernel ifindex.
pub type IfNameToIndexFn = fn(interface: &str) -> u32;

fn default_if_name_to_index(interface: &str) -> u32 {
    let Ok(c_name) = CString::new(interface) else {
        return 0;
    };
    unsafe { if_nametoindex(c_name.as_ptr()) }
}

fn default_iptables_restore(_table: &str, _command: &str) -> i32 {
    0
}

// ---------------------------------------------------------------------------
// Pure helpers & RTNetlink message builders
// ---------------------------------------------------------------------------

#[inline]
const fn get_route_table_index_from_global(global_table: u32, local: bool) -> u32 {
    let local_delta = ROUTE_TABLE_OFFSET_FROM_INDEX_FOR_LOCAL - ROUTE_TABLE_OFFSET_FROM_INDEX;
    if local {
        global_table.saturating_add(local_delta)
    } else {
        global_table
    }
}

/// Returns `true` if `dst` is an IPv4 CIDR/address within any of the 5 local
/// ranges (`169.254.0.0/16`, `100.64.0.0/10`, `10.0.0.0/8`, `172.16.0.0/12`,
/// `192.168.0.0/16`).
pub fn is_within_ipv4_local_prefix(dst: &str) -> bool {
    let mut raw = [0u8; 16];
    if let Ok((family, _plen, len)) = parse_prefix_str(dst, &mut raw) {
        if family == AF_INET && len == 4 {
            let addr_be = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
            return is_v4_local_prefix(addr_be);
        }
        return false;
    }
    if let Ok(v4) = dst.parse::<Ipv4Addr>() {
        let addr_be = u32::from_ne_bytes(v4.octets());
        return is_v4_local_prefix(addr_be);
    }
    false
}

/// Builds a single-family FIB rule RTNetlink message (`RTM_NEWRULE` / `RTM_DELRULE`).
#[allow(clippy::too_many_arguments)]
pub fn build_ip_rule_msg(
    action: u16,
    family: u8,
    priority: i32,
    rule_type: u8,
    table: u32,
    fwmark: u32,
    mask: u32,
    iif: Option<&str>,
    oif: Option<&str>,
    uid_start: u32,
    uid_end: u32,
) -> Result<RtNetlinkMsg, i32> {
    if priority < 0 {
        return Err(-ERANGE);
    }
    if (fwmark & !mask) != 0 {
        return Err(-ERANGE);
    }
    if (uid_start == INVALID_UID) != (uid_end == INVALID_UID) {
        return Err(-EUSERS);
    }
    if table == RT_TABLE_UNSPEC && rule_type == FR_ACT_TO_TBL && action != RTM_DELRULE {
        return Err(-ENOTUNIQ);
    }

    let flags = if action == RTM_NEWRULE {
        NETLINK_RULE_CREATE_FLAGS
    } else {
        NETLINK_REQUEST_FLAGS
    };

    let hdr = FibRuleHdr {
        family,
        action: rule_type,
        ..FibRuleHdr::default()
    };

    let mut msg = RtNetlinkMsg::with_header(action, flags, &hdr);
    msg.put_attr_i32(FRA_PRIORITY, priority);
    if table != RT_TABLE_UNSPEC {
        msg.put_attr_u32(FRA_TABLE, table);
    }
    if mask != 0 {
        msg.put_attr_u32(FRA_FWMARK, fwmark);
        msg.put_attr_u32(FRA_FWMASK, mask);
    }
    if uid_start != INVALID_UID {
        msg.put_attr_uid_range(uid_start, uid_end);
    }
    if let Some(iif_name) = iif {
        msg.put_attr_cstr(FRA_IIFNAME, iif_name, IFNAMSIZ)?;
    }
    if let Some(oif_name) = oif {
        msg.put_attr_cstr(FRA_OIFNAME, oif_name, IFNAMSIZ)?;
    }

    msg.finalize();
    Ok(msg)
}

/// Sends a FIB rule add/delete across both `AF_INET` and `AF_INET6`.
#[allow(clippy::too_many_arguments)]
pub fn modify_ip_rule(
    action: u16,
    priority: i32,
    rule_type: u8,
    table: u32,
    fwmark: u32,
    mask: u32,
    iif: Option<&str>,
    oif: Option<&str>,
    uid_start: u32,
    uid_end: u32,
) -> i32 {
    for &family in &[AF_INET, AF_INET6] {
        let mut msg = match build_ip_rule_msg(
            action, family, priority, rule_type, table, fwmark, mask, iif, oif, uid_start, uid_end,
        ) {
            Ok(m) => m,
            Err(e) => return e,
        };
        let ret = send_netlink_msg(&mut msg, None);
        if ret != 0 {
            return ret;
        }
    }
    0
}

#[inline]
fn is_ipv6_link_local(addr: &[u8]) -> bool {
    addr.len() >= 2 && addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80
}

/// Builds an RTNetlink route message (`RTM_NEWROUTE` / `RTM_DELROUTE`),
/// including Yasvara OS `RTA_METRICS` (`RTAX_INITCWND=32`, `RTAX_INITRWND=64`)
/// on unicast default routes with a gateway.
#[allow(clippy::too_many_arguments)]
pub fn build_ip_route_msg(
    action: u16,
    mut flags: u16,
    table: u32,
    interface: Option<&str>,
    destination: &str,
    nexthop: Option<&str>,
    mtu: u32,
    priority: u32,
    if_name_to_index: IfNameToIndexFn,
) -> Result<RtNetlinkMsg, i32> {
    if destination.is_empty() {
        return Err(-EFAULT);
    }

    let mut raw_dst = [0u8; 16];
    let (family, prefix_len, raw_len) = parse_prefix_str(destination, &mut raw_dst)?;

    let mut rtm_type = RTN_UNICAST;
    let mut ifindex: u32 = 0;
    let mut has_oif = false;
    let mut raw_gw = [0u8; 16];
    let mut has_gw = false;

    match nexthop {
        Some("unreachable") => {
            rtm_type = RTN_UNREACHABLE;
        }
        Some("throw") => {
            rtm_type = RTN_THROW;
        }
        other => {
            if let Some(iface) = interface {
                ifindex = if_name_to_index(iface);
                if ifindex == 0 {
                    return Err(-ENODEV);
                }
                has_oif = true;
            }
            if let Some(gw_str) = other {
                if !gw_str.is_empty() {
                    match family {
                        AF_INET => {
                            let v4: Ipv4Addr = gw_str.parse().map_err(|_| -EINVAL)?;
                            raw_gw[..4].copy_from_slice(&v4.octets());
                        }
                        AF_INET6 => {
                            let v6: Ipv6Addr = gw_str.parse().map_err(|_| -EINVAL)?;
                            raw_gw.copy_from_slice(&v6.octets());
                        }
                        _ => return Err(-EINVAL),
                    }
                    has_gw = true;
                }
            }
        }
    }

    // Allow creating multiple link-local routes in the same table.
    if family == AF_INET6 && is_ipv6_link_local(&raw_dst[..raw_len]) {
        flags &= !NLM_F_EXCL;
    }

    let rt = RtMsg {
        rtm_family: family,
        rtm_dst_len: prefix_len,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: 0,
        rtm_protocol: RTPROT_STATIC,
        rtm_scope: if has_gw {
            RT_SCOPE_UNIVERSE
        } else {
            RT_SCOPE_LINK
        },
        rtm_type,
        rtm_flags: 0,
    };

    // Yasvara OS TCP tuning: raise initcwnd/initrwnd on unicast default routes.
    let set_init_win =
        action == RTM_NEWROUTE && rtm_type == RTN_UNICAST && prefix_len == 0 && has_gw;

    let mut msg = RtNetlinkMsg::with_header(action, flags, &rt);
    msg.put_attr_u32(RTA_TABLE, table);
    msg.put_attr(RTA_DST, &raw_dst[..raw_len]);
    if has_oif {
        msg.put_attr_u32(RTA_OIF, ifindex);
    }
    if has_gw {
        msg.put_attr(RTA_GATEWAY, &raw_gw[..raw_len]);
    }
    if mtu != 0 || set_init_win {
        msg.put_nested(RTA_METRICS, |m| {
            if mtu != 0 {
                m.put_attr_u32(RTAX_MTU, mtu);
            }
            if set_init_win {
                m.put_attr_u32(RTAX_INITCWND, SARING_DEFAULT_INITCWND);
                m.put_attr_u32(RTAX_INITRWND, SARING_DEFAULT_INITRWND);
            }
        });
    }
    if priority != 0 {
        msg.put_attr_u32(RTA_PRIORITY, priority);
    }

    msg.finalize();
    Ok(msg)
}

/// Sends a single IPv4/IPv6 route modification over `NETLINK_ROUTE`.
#[allow(clippy::too_many_arguments)]
pub fn modify_ip_route(
    action: u16,
    flags: u16,
    table: u32,
    interface: Option<&str>,
    destination: &str,
    nexthop: Option<&str>,
    mtu: u32,
    priority: u32,
    if_name_to_index: IfNameToIndexFn,
) -> i32 {
    let mut msg = match build_ip_route_msg(
        action,
        flags,
        table,
        interface,
        destination,
        nexthop,
        mtu,
        priority,
        if_name_to_index,
    ) {
        Ok(m) => m,
        Err(e) => return e,
    };
    send_netlink_msg(&mut msg, None)
}

/// Extracts `FRA_PRIORITY` from a dumped FIB rule netlink message.
#[inline]
pub fn get_rule_priority(nlmsg: &[u8]) -> u32 {
    get_rtm_u32_attribute(nlmsg, FRA_PRIORITY)
}

/// Extracts `RTA_TABLE` from a dumped route netlink message.
#[inline]
pub fn get_route_table(nlmsg: &[u8]) -> u32 {
    get_rtm_u32_attribute(nlmsg, RTA_TABLE)
}

/// Brings an interface `IFF_UP` via `AF_INET` ioctl (replaces C `ifc_up`).
fn bring_interface_up(interface: &str) -> i32 {
    let bytes = interface.as_bytes();
    if bytes.is_empty() || bytes.len() >= IFNAMSIZ {
        return -EINVAL;
    }
    let fd = unsafe { socket(c_int::from(AF_INET), SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return last_neg_errno();
    }

    let mut ifr: IfReqFlags = unsafe { zeroed() };
    ifr.ifr_name[..bytes.len()].copy_from_slice(bytes);

    let rc = unsafe { ioctl(fd, SIOCGIFFLAGS as IoctlReq, &mut ifr as *mut IfReqFlags) };
    if rc < 0 {
        let err = last_neg_errno();
        unsafe {
            close(fd);
        }
        return err;
    }

    ifr.ifr_flags |= IFF_UP;
    let rc2 = unsafe { ioctl(fd, SIOCSIFFLAGS as IoctlReq, &mut ifr as *mut IfReqFlags) };
    let err = if rc2 < 0 { last_neg_errno() } else { 0 };
    unsafe {
        close(fd);
    }
    err
}

/// Formats the `/data/misc/net/rt_tables` contents from the interface-to-table map.
pub fn format_rt_tables_contents(interface_to_table: &BTreeMap<String, u32>) -> String {
    let mut out = String::with_capacity(256 + interface_to_table.len() * 48);
    out.push_str(&format!("{RT_TABLE_LOCAL} {ROUTE_TABLE_NAME_LOCAL}\n"));
    out.push_str(&format!("{RT_TABLE_MAIN} {ROUTE_TABLE_NAME_MAIN}\n"));
    out.push_str(&format!(
        "{ROUTE_TABLE_LOCAL_NETWORK} {ROUTE_TABLE_NAME_LOCAL_NETWORK}\n"
    ));

    let local_delta = ROUTE_TABLE_OFFSET_FROM_INDEX_FOR_LOCAL - ROUTE_TABLE_OFFSET_FROM_INDEX;
    for (if_name, &table) in interface_to_table {
        if table <= ROUTE_TABLE_OFFSET_FROM_INDEX {
            continue;
        }
        out.push_str(&format!("{table} {if_name}\n"));
        out.push_str(&format!(
            "{} {if_name}{INTERFACE_LOCAL_SUFFIX}\n",
            table.saturating_add(local_delta)
        ));
    }
    out
}

/// Builds the `mangle` iptables-restore rule for marking incoming packets on a network.
pub fn format_incoming_packet_mark_cmd(
    net_id: u32,
    interface: &str,
    permission: Permission,
    add: bool,
) -> String {
    let mark = fwmark_encode(FwmarkFields {
        net_id: net_id as u16,
        explicitly_selected: 1,
        protected_from_vpn: 1,
        permission: permission as u8,
        uid_billing_done: 0,
        _pad: 0,
    });
    let preserve_mask = FWMARK_UID_BILLING_MASK | FWMARK_INGRESS_CPU_WAKEUP_MASK;
    let op = if add { "-A" } else { "-D" };
    format!(
        "{op} {LOCAL_MANGLE_INPUT} -i {interface} -j MARK --set-mark 0x{mark:x}/0x{:x}",
        !preserve_mask
    )
}

// ---------------------------------------------------------------------------
// RouteController
// ---------------------------------------------------------------------------

/// Pure-Rust `RouteController` owning the synchronized interface-to-table map
/// and pluggable `if_nametoindex` / `iptables-restore` hooks.
pub struct RouteController {
    interface_to_table: Mutex<BTreeMap<String, u32>>,
    if_name_to_index: IfNameToIndexFn,
    iptables_restore: IptablesRestoreFn,
    iptables_executor: Option<std::sync::Arc<dyn RouteIptablesExecutor>>,
    rt_tables_path: String,
}

impl Default for RouteController {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteController {
    /// Creates a new `RouteController` using real system syscalls and
    /// `/data/misc/net/rt_tables`.
    pub fn new() -> Self {
        Self {
            interface_to_table: Mutex::new(BTreeMap::new()),
            if_name_to_index: default_if_name_to_index,
            iptables_restore: default_iptables_restore,
            iptables_executor: None,
            rt_tables_path: RT_TABLES_PATH.to_string(),
        }
    }

    /// Creates a `RouteController` wired to the shared `IptablesRestoreController`
    /// so `routectrl_mangle_INPUT` rules are applied on both IPv4 and IPv6.
    pub fn with_iptables_executor(
        iptables_executor: std::sync::Arc<dyn RouteIptablesExecutor>,
    ) -> Self {
        Self {
            interface_to_table: Mutex::new(BTreeMap::new()),
            if_name_to_index: default_if_name_to_index,
            iptables_restore: default_iptables_restore,
            iptables_executor: Some(iptables_executor),
            rt_tables_path: RT_TABLES_PATH.to_string(),
        }
    }

    /// Creates a `RouteController` with custom hooks (for integration or tests).
    pub fn with_hooks(
        if_name_to_index: IfNameToIndexFn,
        iptables_restore: IptablesRestoreFn,
        rt_tables_path: impl Into<String>,
    ) -> Self {
        Self {
            interface_to_table: Mutex::new(BTreeMap::new()),
            if_name_to_index,
            iptables_restore,
            iptables_executor: None,
            rt_tables_path: rt_tables_path.into(),
        }
    }

    /// Initializes the routing rules table: flushes non-zero priority rules,
    /// installs local network and unreachable fallback rules, configures
    /// `dummy0` (best-effort), and writes `/data/misc/net/rt_tables`.
    pub fn init(&self, local_net_id: u32) -> i32 {
        let ret = Self::flush_rules();
        if ret != 0 {
            return ret;
        }
        let ret = Self::add_local_network_rules(local_net_id);
        if ret != 0 {
            return ret;
        }
        let ret = Self::add_unreachable_rule();
        if ret != 0 {
            return ret;
        }
        // Best-effort dummy network setup (not all devices expose dummy0).
        let _ = self.configure_dummy_network();
        self.update_table_names_file();
        0
    }

    /// Returns the cached interface index for `interface`, or `0` if absent or
    /// belonging to the local network (`table == 97`).
    pub fn get_if_index(&self, interface: &str) -> u32 {
        let map = self.interface_to_table.lock().unwrap();
        match map.get(interface).copied() {
            Some(ROUTE_TABLE_LOCAL_NETWORK) | None => 0,
            Some(table) => table.saturating_sub(ROUTE_TABLE_OFFSET_FROM_INDEX),
        }
    }

    fn get_route_table_locked(
        &self,
        map: &mut BTreeMap<String, u32>,
        interface: &str,
        local: bool,
    ) -> u32 {
        if let Some(&global_table) = map.get(interface) {
            return get_route_table_index_from_global(global_table, local);
        }
        let idx = (self.if_name_to_index)(interface);
        if idx == 0 {
            return RT_TABLE_UNSPEC;
        }
        let global_table = idx.saturating_add(ROUTE_TABLE_OFFSET_FROM_INDEX);
        map.insert(interface.to_string(), global_table);
        get_route_table_index_from_global(global_table, local)
    }

    pub fn get_route_table_for_interface(&self, interface: &str, local: bool) -> u32 {
        let mut map = self.interface_to_table.lock().unwrap();
        self.get_route_table_locked(&mut map, interface, local)
    }

    /// Writes `/data/misc/net/rt_tables` with mode `0644` and `AID_SYSTEM:AID_WIFI`.
    pub fn update_table_names_file(&self) {
        let contents = {
            let map = self.interface_to_table.lock().unwrap();
            format_rt_tables_contents(&map)
        };
        if let Some(parent) = std::path::Path::new(&self.rt_tables_path).parent() {
            let _ = fs::create_dir_all(parent);
        }
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(RT_TABLES_MODE)
            .open(&self.rt_tables_path);
        if let Ok(mut f) = file {
            let _ = f.write_all(contents.as_bytes());
            if let Ok(c_path) = CString::new(self.rt_tables_path.as_str()) {
                unsafe {
                    let _ = chown(c_path.as_ptr(), AID_SYSTEM, AID_WIFI);
                }
            }
        }
    }

    fn modify_incoming_packet_mark(
        &self,
        net_id: u32,
        interface: &str,
        permission: Permission,
        add: bool,
    ) -> i32 {
        let cmd = format_incoming_packet_mark_cmd(net_id, interface, permission, add);
        let rc = if let Some(ref exec) = self.iptables_executor {
            exec.execute_mangle_v4v6(&cmd)
        } else {
            (self.iptables_restore)("mangle", &cmd)
        };
        if rc != 0 {
            return -EREMOTEIO;
        }
        0
    }

    // --- Local network ---

    pub fn add_interface_to_local_network(&self, net_id: u32, interface: &str) -> i32 {
        let ret = self.modify_local_network(net_id, interface, true);
        if ret != 0 {
            return ret;
        }
        let mut map = self.interface_to_table.lock().unwrap();
        map.insert(interface.to_string(), ROUTE_TABLE_LOCAL_NETWORK);
        0
    }

    pub fn remove_interface_from_local_network(&self, net_id: u32, interface: &str) -> i32 {
        let ret = self.modify_local_network(net_id, interface, false);
        if ret != 0 {
            return ret;
        }
        let mut map = self.interface_to_table.lock().unwrap();
        map.remove(interface);
        0
    }

    fn modify_local_network(&self, net_id: u32, interface: &str, add: bool) -> i32 {
        let ret = self.modify_incoming_packet_mark(net_id, interface, Permission::None, add);
        if ret != 0 {
            return ret;
        }
        Self::modify_output_interface_rules(
            interface,
            ROUTE_TABLE_LOCAL_NETWORK,
            Permission::None,
            INVALID_UID,
            INVALID_UID,
            SUB_PRIORITY_HIGHEST,
            add,
        )
    }

    // --- Physical network ---

    pub fn add_interface_to_physical_network(
        &self,
        net_id: u32,
        interface: &str,
        permission: Permission,
        uid_range_map: &UidRangeMap,
        local: bool,
    ) -> i32 {
        let ret = self.modify_physical_network(
            net_id,
            interface,
            uid_range_map,
            permission,
            true,
            true,
            local,
        );
        if ret != 0 {
            return ret;
        }
        self.update_table_names_file();

        let ret = self.add_fixed_local_routes(interface);
        if ret != 0 {
            let _ = self.remove_interface_from_physical_network(
                net_id,
                interface,
                permission,
                uid_range_map,
                local,
            );
            return ret;
        }
        0
    }

    pub fn remove_interface_from_physical_network(
        &self,
        net_id: u32,
        interface: &str,
        permission: Permission,
        uid_range_map: &UidRangeMap,
        local: bool,
    ) -> i32 {
        let ret = self.modify_physical_network(
            net_id,
            interface,
            uid_range_map,
            permission,
            false,
            true,
            local,
        );
        if ret != 0 {
            return ret;
        }
        let ret = self.flush_routes(interface);
        if ret != 0 {
            return ret;
        }
        let ret = Self::clear_tethering_rules(interface);
        if ret != 0 {
            return ret;
        }
        self.update_table_names_file();
        0
    }

    pub fn modify_physical_network_permission(
        &self,
        net_id: u32,
        interface: &str,
        old_permission: Permission,
        new_permission: Permission,
        local: bool,
    ) -> i32 {
        let empty = UidRangeMap::new();
        // Make-before-break: add new permission rules before deleting old ones.
        let ret = self.modify_physical_network(
            net_id,
            interface,
            &empty,
            new_permission,
            true,
            true,
            local,
        );
        if ret != 0 {
            return ret;
        }
        self.modify_physical_network(
            net_id,
            interface,
            &empty,
            old_permission,
            false,
            true,
            local,
        )
    }

    pub fn add_users_to_physical_network(
        &self,
        net_id: u32,
        interface: &str,
        uid_range_map: &UidRangeMap,
        local: bool,
    ) -> i32 {
        self.modify_physical_network(
            net_id,
            interface,
            uid_range_map,
            Permission::None,
            true,
            false,
            local,
        )
    }

    pub fn remove_users_from_physical_network(
        &self,
        net_id: u32,
        interface: &str,
        uid_range_map: &UidRangeMap,
        local: bool,
    ) -> i32 {
        self.modify_physical_network(
            net_id,
            interface,
            uid_range_map,
            Permission::None,
            false,
            false,
            local,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn modify_physical_network(
        &self,
        net_id: u32,
        interface: &str,
        uid_range_map: &UidRangeMap,
        permission: Permission,
        add: bool,
        modify_non_uid_based_rules: bool,
        local: bool,
    ) -> i32 {
        let table = self.get_route_table_for_interface(interface, false);
        if table == RT_TABLE_UNSPEC {
            return -ESRCH;
        }

        for (&sub_priority, ranges) in uid_range_map {
            for r in ranges {
                let start = r.start as u32;
                let stop = r.stop as u32;
                let ret = Self::modify_uid_network_rule(
                    net_id,
                    table,
                    start,
                    stop,
                    sub_priority,
                    add,
                    true,
                );
                if ret != 0 {
                    return ret;
                }
                let ret = Self::modify_uid_network_rule(
                    net_id,
                    table,
                    start,
                    stop,
                    sub_priority,
                    add,
                    false,
                );
                if ret != 0 {
                    return ret;
                }
                if sub_priority != SUB_PRIORITY_NO_DEFAULT {
                    let ret = Self::modify_uid_default_network_rule(
                        table,
                        start,
                        stop,
                        sub_priority,
                        add,
                    );
                    if ret != 0 {
                        return ret;
                    }
                    let ret = self.modify_uid_local_network_rule(interface, start, stop, add);
                    if ret != 0 {
                        return ret;
                    }
                }
            }
        }

        if !modify_non_uid_based_rules {
            return 0;
        }

        let ret = self.modify_incoming_packet_mark(net_id, interface, permission, add);
        if ret != 0 {
            return ret;
        }
        let ret = Self::modify_explicit_network_rule(
            net_id,
            table,
            permission,
            INVALID_UID,
            INVALID_UID,
            SUB_PRIORITY_HIGHEST,
            add,
        );
        if ret != 0 {
            return ret;
        }
        if local {
            let ret = Self::modify_local_network_rule(table, add);
            if ret != 0 {
                return ret;
            }
        }
        Self::modify_output_interface_rules(
            interface,
            table,
            Permission::System,
            INVALID_UID,
            INVALID_UID,
            SUB_PRIORITY_HIGHEST,
            add,
        )
    }

    // --- Virtual (VPN) network ---

    pub fn add_interface_to_virtual_network(
        &self,
        net_id: u32,
        interface: &str,
        secure: bool,
        uid_range_map: &UidRangeMap,
        exclude_local_routes: bool,
    ) -> i32 {
        let ret = self.modify_virtual_network(
            net_id,
            interface,
            uid_range_map,
            secure,
            true,
            true,
            exclude_local_routes,
        );
        if ret != 0 {
            return ret;
        }
        self.update_table_names_file();
        0
    }

    pub fn remove_interface_from_virtual_network(
        &self,
        net_id: u32,
        interface: &str,
        secure: bool,
        uid_range_map: &UidRangeMap,
        exclude_local_routes: bool,
    ) -> i32 {
        let ret = self.modify_virtual_network(
            net_id,
            interface,
            uid_range_map,
            secure,
            false,
            true,
            exclude_local_routes,
        );
        if ret != 0 {
            return ret;
        }
        let ret = self.flush_routes(interface);
        if ret != 0 {
            return ret;
        }
        self.update_table_names_file();
        0
    }

    pub fn add_users_to_virtual_network(
        &self,
        net_id: u32,
        interface: &str,
        secure: bool,
        uid_range_map: &UidRangeMap,
        exclude_local_routes: bool,
    ) -> i32 {
        self.modify_virtual_network(
            net_id,
            interface,
            uid_range_map,
            secure,
            true,
            false,
            exclude_local_routes,
        )
    }

    pub fn remove_users_from_virtual_network(
        &self,
        net_id: u32,
        interface: &str,
        secure: bool,
        uid_range_map: &UidRangeMap,
        exclude_local_routes: bool,
    ) -> i32 {
        self.modify_virtual_network(
            net_id,
            interface,
            uid_range_map,
            secure,
            false,
            false,
            exclude_local_routes,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn modify_virtual_network(
        &self,
        net_id: u32,
        interface: &str,
        uid_range_map: &UidRangeMap,
        secure: bool,
        add: bool,
        modify_non_uid_based_rules: bool,
        exclude_local_routes: bool,
    ) -> i32 {
        let table = self.get_route_table_for_interface(interface, false);
        if table == RT_TABLE_UNSPEC {
            return -ESRCH;
        }

        for (&sub_priority, ranges) in uid_range_map {
            for r in ranges {
                let start = r.start as u32;
                let stop = r.stop as u32;
                let ret = Self::modify_vpn_uid_range_rule(
                    table,
                    start,
                    stop,
                    sub_priority,
                    secure,
                    add,
                    exclude_local_routes,
                );
                if ret != 0 {
                    return ret;
                }
                let ret = Self::modify_explicit_network_rule(
                    net_id,
                    table,
                    Permission::None,
                    start,
                    stop,
                    sub_priority,
                    add,
                );
                if ret != 0 {
                    return ret;
                }
                let ret = Self::modify_output_interface_rules(
                    interface,
                    table,
                    Permission::None,
                    start,
                    stop,
                    sub_priority,
                    add,
                );
                if ret != 0 {
                    return ret;
                }
            }
        }

        if modify_non_uid_based_rules {
            let ret = self.modify_incoming_packet_mark(net_id, interface, Permission::None, add);
            if ret != 0 {
                return ret;
            }
            let ret = Self::modify_vpn_output_to_local_rule(interface, add);
            if ret != 0 {
                return ret;
            }
            let ret = Self::modify_vpn_system_permission_rule(
                net_id,
                table,
                secure,
                add,
                exclude_local_routes,
            );
            if ret != 0 {
                return ret;
            }
            return Self::modify_explicit_network_rule(
                net_id,
                table,
                Permission::None,
                UID_ROOT,
                UID_ROOT,
                SUB_PRIORITY_HIGHEST,
                add,
            );
        }

        0
    }

    // --- Non-secure network rejection (lockdown VPN) ---

    pub fn add_users_to_reject_non_secure_network_rule(&self, uid_ranges: &[UidRange]) -> i32 {
        Self::modify_reject_non_secure_network_rule(uid_ranges, true)
    }

    pub fn remove_users_from_reject_non_secure_network_rule(&self, uid_ranges: &[UidRange]) -> i32 {
        Self::modify_reject_non_secure_network_rule(uid_ranges, false)
    }

    fn modify_reject_non_secure_network_rule(uid_ranges: &[UidRange], add: bool) -> i32 {
        let fwmark = fwmark_encode(FwmarkFields {
            protected_from_vpn: 0,
            ..FwmarkFields::default()
        });
        let mask = fwmark_encode(FwmarkFields {
            protected_from_vpn: 1,
            ..FwmarkFields::default()
        });
        let action = if add { RTM_NEWRULE } else { RTM_DELRULE };

        for r in uid_ranges {
            let ret = modify_ip_rule(
                action,
                RULE_PRIORITY_PROHIBIT_NON_VPN,
                FR_ACT_PROHIBIT,
                RT_TABLE_UNSPEC,
                fwmark,
                mask,
                Some(IIF_LOOPBACK),
                None,
                r.start as u32,
                r.stop as u32,
            );
            if ret != 0 {
                return ret;
            }
        }
        0
    }

    // --- Unreachable network ---

    pub fn add_users_to_unreachable_network(
        &self,
        net_id: u32,
        uid_range_map: &UidRangeMap,
    ) -> i32 {
        Self::modify_unreachable_network(net_id, uid_range_map, true)
    }

    pub fn remove_users_from_unreachable_network(
        &self,
        net_id: u32,
        uid_range_map: &UidRangeMap,
    ) -> i32 {
        Self::modify_unreachable_network(net_id, uid_range_map, false)
    }

    fn modify_unreachable_network(net_id: u32, uid_range_map: &UidRangeMap, add: bool) -> i32 {
        for (&sub_priority, ranges) in uid_range_map {
            for r in ranges {
                let start = r.start as u32;
                let stop = r.stop as u32;
                let ret = Self::modify_uid_unreachable_rule(
                    net_id,
                    start,
                    stop,
                    sub_priority,
                    add,
                    true,
                );
                if ret != 0 {
                    return ret;
                }
                let ret = Self::modify_uid_unreachable_rule(
                    net_id,
                    start,
                    stop,
                    sub_priority,
                    add,
                    false,
                );
                if ret != 0 {
                    return ret;
                }
                let ret =
                    Self::modify_uid_default_unreachable_rule(start, stop, sub_priority, add);
                if ret != 0 {
                    return ret;
                }
            }
        }
        0
    }

    // --- Default network & VPN fallthrough / local exclusion ---

    pub fn add_interface_to_default_network(&self, interface: &str, permission: Permission) -> i32 {
        self.modify_default_network(RTM_NEWRULE, interface, permission)
    }

    pub fn remove_interface_from_default_network(
        &self,
        interface: &str,
        permission: Permission,
    ) -> i32 {
        self.modify_default_network(RTM_DELRULE, interface, permission)
    }

    fn modify_default_network(
        &self,
        action: u16,
        interface: &str,
        _permission: Permission,
    ) -> i32 {
        let table = self.get_route_table_for_interface(interface, false);
        if table == RT_TABLE_UNSPEC {
            return -ESRCH;
        }
        // Matches RouteController.cpp: default network rule is limited to PERMISSION_SYSTEM.
        let perm = Permission::System as u8;
        let fwmark = fwmark_encode(FwmarkFields {
            net_id: NETID_UNSET as u16,
            permission: perm,
            ..FwmarkFields::default()
        });
        let mask = fwmark_encode(FwmarkFields {
            net_id: FWMARK_NET_ID_MASK,
            permission: perm,
            ..FwmarkFields::default()
        });
        modify_ip_rule(
            action,
            RULE_PRIORITY_DEFAULT_NETWORK,
            FR_ACT_TO_TBL,
            table,
            fwmark,
            mask,
            Some(IIF_LOOPBACK),
            None,
            INVALID_UID,
            INVALID_UID,
        )
    }

    pub fn add_virtual_network_fallthrough(
        &self,
        vpn_net_id: u32,
        physical_interface: &str,
        permission: Permission,
    ) -> i32 {
        self.modify_vpn_fallthrough_rule(RTM_NEWRULE, vpn_net_id, physical_interface, permission)
    }

    pub fn remove_virtual_network_fallthrough(
        &self,
        vpn_net_id: u32,
        physical_interface: &str,
        permission: Permission,
    ) -> i32 {
        self.modify_vpn_fallthrough_rule(RTM_DELRULE, vpn_net_id, physical_interface, permission)
    }

    fn modify_vpn_fallthrough_rule(
        &self,
        action: u16,
        vpn_net_id: u32,
        physical_interface: &str,
        _permission: Permission,
    ) -> i32 {
        let table = self.get_route_table_for_interface(physical_interface, false);
        if table == RT_TABLE_UNSPEC {
            return -ESRCH;
        }
        let perm = Permission::System as u8;
        let fwmark = fwmark_encode(FwmarkFields {
            net_id: vpn_net_id as u16,
            explicitly_selected: 0,
            permission: perm,
            ..FwmarkFields::default()
        });
        let mask = fwmark_encode(FwmarkFields {
            net_id: FWMARK_NET_ID_MASK,
            explicitly_selected: 1,
            permission: perm,
            ..FwmarkFields::default()
        });
        modify_ip_rule(
            action,
            RULE_PRIORITY_VPN_FALLTHROUGH,
            FR_ACT_TO_TBL,
            table,
            fwmark,
            mask,
            None,
            None,
            INVALID_UID,
            INVALID_UID,
        )
    }

    pub fn modify_vpn_local_exclusion_rule(&self, add: bool, physical_interface: &str) -> i32 {
        let table = self.get_route_table_for_interface(physical_interface, true);
        if table == RT_TABLE_UNSPEC {
            return -ESRCH;
        }
        let fwmark = fwmark_encode(FwmarkFields {
            explicitly_selected: 0,
            permission: Permission::None as u8,
            ..FwmarkFields::default()
        });
        let mask = fwmark_encode(FwmarkFields {
            explicitly_selected: 1,
            permission: Permission::None as u8,
            ..FwmarkFields::default()
        });
        modify_ip_rule(
            if add { RTM_NEWRULE } else { RTM_DELRULE },
            RULE_PRIORITY_LOCAL_ROUTES,
            FR_ACT_TO_TBL,
            table,
            fwmark,
            mask,
            Some(IIF_LOOPBACK),
            None,
            INVALID_UID,
            INVALID_UID,
        )
    }

    // --- Tethering ---

    pub fn enable_tethering(&self, input_interface: &str, output_interface: &str) -> i32 {
        self.modify_tethered_network(RTM_NEWRULE, input_interface, output_interface)
    }

    pub fn disable_tethering(&self, input_interface: &str, output_interface: &str) -> i32 {
        self.modify_tethered_network(RTM_DELRULE, input_interface, output_interface)
    }

    fn modify_tethered_network(
        &self,
        action: u16,
        input_interface: &str,
        output_interface: &str,
    ) -> i32 {
        let table = self.get_route_table_for_interface(output_interface, false);
        if table == RT_TABLE_UNSPEC {
            return -ESRCH;
        }
        modify_ip_rule(
            action,
            RULE_PRIORITY_TETHERING,
            FR_ACT_TO_TBL,
            table,
            MARK_UNSET,
            MARK_UNSET,
            Some(input_interface),
            None,
            INVALID_UID,
            INVALID_UID,
        )
    }

    fn clear_tethering_rules(input_interface: &str) -> i32 {
        loop {
            let ret = modify_ip_rule(
                RTM_DELRULE,
                RULE_PRIORITY_TETHERING,
                FR_ACT_TO_TBL,
                RT_TABLE_UNSPEC,
                MARK_UNSET,
                MARK_UNSET,
                Some(input_interface),
                None,
                INVALID_UID,
                INVALID_UID,
            );
            if ret == -ENOENT {
                return 0;
            }
            if ret != 0 {
                return ret;
            }
        }
    }

    // --- Routes ---

    #[allow(clippy::too_many_arguments)]
    pub fn add_route(
        &self,
        interface: &str,
        destination: &str,
        nexthop: Option<&str>,
        table_type: TableType,
        mtu: u32,
        priority: u32,
        is_local_route: bool,
    ) -> i32 {
        let ret = self.modify_route(
            RTM_NEWROUTE,
            NETLINK_ROUTE_CREATE_FLAGS,
            interface,
            destination,
            nexthop,
            table_type,
            mtu,
            priority,
            false,
        );
        if ret != 0 {
            return ret;
        }
        if is_local_route {
            return self.modify_route(
                RTM_NEWROUTE,
                NETLINK_ROUTE_CREATE_FLAGS,
                interface,
                destination,
                nexthop,
                table_type,
                mtu,
                priority,
                true,
            );
        }
        0
    }

    #[allow(clippy::too_many_arguments)]
    pub fn remove_route(
        &self,
        interface: &str,
        destination: &str,
        nexthop: Option<&str>,
        table_type: TableType,
        priority: u32,
        is_local_route: bool,
    ) -> i32 {
        let ret = self.modify_route(
            RTM_DELROUTE,
            NETLINK_REQUEST_FLAGS,
            interface,
            destination,
            nexthop,
            table_type,
            0,
            priority,
            false,
        );
        if ret != 0 {
            return ret;
        }
        if is_local_route {
            return self.modify_route(
                RTM_DELROUTE,
                NETLINK_REQUEST_FLAGS,
                interface,
                destination,
                nexthop,
                table_type,
                0,
                priority,
                true,
            );
        }
        0
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_route(
        &self,
        interface: &str,
        destination: &str,
        nexthop: Option<&str>,
        table_type: TableType,
        mtu: u32,
        is_local_route: bool,
    ) -> i32 {
        let ret = self.modify_route(
            RTM_NEWROUTE,
            NETLINK_ROUTE_REPLACE_FLAGS,
            interface,
            destination,
            nexthop,
            table_type,
            mtu,
            0,
            false,
        );
        if ret != 0 {
            return ret;
        }
        if is_local_route {
            return self.modify_route(
                RTM_NEWROUTE,
                NETLINK_ROUTE_REPLACE_FLAGS,
                interface,
                destination,
                nexthop,
                table_type,
                mtu,
                0,
                true,
            );
        }
        0
    }

    #[allow(clippy::too_many_arguments)]
    fn modify_route(
        &self,
        action: u16,
        flags: u16,
        interface: &str,
        destination: &str,
        nexthop: Option<&str>,
        table_type: TableType,
        mtu: u32,
        priority: u32,
        is_local: bool,
    ) -> i32 {
        let table = match table_type {
            TableType::Interface => {
                let t = self.get_route_table_for_interface(interface, is_local);
                if t == RT_TABLE_UNSPEC {
                    return -ESRCH;
                }
                t
            }
            TableType::LocalNetwork => ROUTE_TABLE_LOCAL_NETWORK,
        };

        let ret = modify_ip_route(
            action,
            flags,
            table,
            Some(interface),
            destination,
            nexthop,
            mtu,
            priority,
            self.if_name_to_index,
        );
        if ret != 0 && !(action == RTM_NEWROUTE && ret == -EEXIST) {
            return ret;
        }
        0
    }

    fn add_fixed_local_routes(&self, interface: &str) -> i32 {
        for &prefix in V4_FIXED_LOCAL_PREFIXES {
            let ret = self.modify_route(
                RTM_NEWROUTE,
                NETLINK_ROUTE_CREATE_FLAGS,
                interface,
                prefix,
                None,
                TableType::Interface,
                0,
                0,
                true,
            );
            if ret != 0 {
                return ret;
            }
        }
        0
    }

    // --- Dummy network & flushing ---

    /// Brings up `dummy0`, installs output interface rules, and adds IPv4/IPv6
    /// default blackhole routes into its table.
    pub fn configure_dummy_network(&self) -> i32 {
        let iface = DUMMY_INTERFACE_NAME;
        let table = self.get_route_table_for_interface(iface, false);
        if table == RT_TABLE_UNSPEC {
            return -ESRCH;
        }

        let ret = bring_interface_up(iface);
        if ret != 0 {
            return ret;
        }

        let ret = Self::modify_output_interface_rules(
            iface,
            table,
            Permission::None,
            INVALID_UID,
            INVALID_UID,
            SUB_PRIORITY_HIGHEST,
            true,
        );
        if ret != 0 {
            return ret;
        }

        let ret = modify_ip_route(
            RTM_NEWROUTE,
            NETLINK_ROUTE_CREATE_FLAGS,
            table,
            Some(iface),
            "0.0.0.0/0",
            None,
            0,
            0,
            self.if_name_to_index,
        );
        if ret != 0 {
            return ret;
        }

        modify_ip_route(
            RTM_NEWROUTE,
            NETLINK_ROUTE_CREATE_FLAGS,
            table,
            Some(iface),
            "::/0",
            None,
            0,
            0,
            self.if_name_to_index,
        )
    }

    /// Flushes both local and global routing tables for `interface`.
    pub fn flush_routes(&self, interface: &str) -> i32 {
        // Flush local first because flushing global removes the map entry.
        let r1 = self.flush_routes_local(interface, true);
        let r2 = self.flush_routes_local(interface, false);
        r1 | r2
    }

    /// Flushes either the local (`local = true`) or global (`local = false`)
    /// routing table for `interface`, removing the cached map entry on global flush.
    pub fn flush_routes_local(&self, interface: &str, local: bool) -> i32 {
        let mut map = self.interface_to_table.lock().unwrap();
        let table = self.get_route_table_locked(&mut map, interface, local);
        if table == RT_TABLE_UNSPEC {
            return -ESRCH;
        }
        let ret = Self::flush_routes_table(table);
        if ret == 0 && !local {
            map.remove(interface);
        }
        ret
    }

    /// Flushes all routes in a specific routing `table`.
    pub fn flush_routes_table(table: u32) -> i32 {
        rt_netlink_flush(RTM_GETROUTE, RTM_DELROUTE, |nlmsg| {
            get_route_table(nlmsg) == table
        })
    }

    fn flush_rules() -> i32 {
        // Keep priority 0 (kernel default local input lookup).
        rt_netlink_flush(RTM_GETRULE, RTM_DELRULE, |nlmsg| {
            get_rule_priority(nlmsg) != 0
        })
    }

    // --- Internal rule builders ---

    fn add_local_network_rules(local_net_id: u32) -> i32 {
        let ret = Self::modify_explicit_network_rule(
            local_net_id,
            ROUTE_TABLE_LOCAL_NETWORK,
            Permission::None,
            INVALID_UID,
            INVALID_UID,
            SUB_PRIORITY_HIGHEST,
            true,
        );
        if ret != 0 {
            return ret;
        }
        let fwmark = fwmark_encode(FwmarkFields {
            explicitly_selected: 0,
            ..FwmarkFields::default()
        });
        let mask = fwmark_encode(FwmarkFields {
            explicitly_selected: 1,
            ..FwmarkFields::default()
        });
        modify_ip_rule(
            RTM_NEWRULE,
            RULE_PRIORITY_LOCAL_NETWORK,
            FR_ACT_TO_TBL,
            ROUTE_TABLE_LOCAL_NETWORK,
            fwmark,
            mask,
            None,
            None,
            INVALID_UID,
            INVALID_UID,
        )
    }

    fn add_unreachable_rule() -> i32 {
        modify_ip_rule(
            RTM_NEWRULE,
            RULE_PRIORITY_UNREACHABLE,
            FR_ACT_UNREACHABLE,
            RT_TABLE_UNSPEC,
            MARK_UNSET,
            MARK_UNSET,
            None,
            None,
            INVALID_UID,
            INVALID_UID,
        )
    }

    fn modify_vpn_output_to_local_rule(vpn_interface: &str, add: bool) -> i32 {
        modify_ip_rule(
            if add { RTM_NEWRULE } else { RTM_DELRULE },
            RULE_PRIORITY_VPN_OUTPUT_TO_LOCAL,
            FR_ACT_TO_TBL,
            ROUTE_TABLE_LOCAL_NETWORK,
            MARK_UNSET,
            MARK_UNSET,
            Some(vpn_interface),
            None,
            INVALID_UID,
            INVALID_UID,
        )
    }

    fn modify_vpn_uid_range_rule(
        table: u32,
        uid_start: u32,
        uid_end: u32,
        sub_priority: i32,
        secure: bool,
        add: bool,
        exclude_local_routes: bool,
    ) -> i32 {
        let mut fw = FwmarkFields::default();
        let mut mk = FwmarkFields {
            protected_from_vpn: 1,
            ..FwmarkFields::default()
        };

        let priority = if secure {
            RULE_PRIORITY_SECURE_VPN
        } else {
            fw.explicitly_selected = 0;
            mk.explicitly_selected = 1;
            if exclude_local_routes {
                RULE_PRIORITY_BYPASSABLE_VPN_LOCAL_EXCLUSION
            } else {
                RULE_PRIORITY_BYPASSABLE_VPN_NO_LOCAL_EXCLUSION
            }
        };

        modify_ip_rule(
            if add { RTM_NEWRULE } else { RTM_DELRULE },
            priority + sub_priority,
            FR_ACT_TO_TBL,
            table,
            fwmark_encode(fw),
            fwmark_encode(mk),
            Some(IIF_LOOPBACK),
            None,
            uid_start,
            uid_end,
        )
    }

    fn modify_vpn_system_permission_rule(
        net_id: u32,
        table: u32,
        secure: bool,
        add: bool,
        exclude_local_routes: bool,
    ) -> i32 {
        let fwmark = fwmark_encode(FwmarkFields {
            net_id: net_id as u16,
            permission: Permission::System as u8,
            ..FwmarkFields::default()
        });
        let mask = fwmark_encode(FwmarkFields {
            net_id: FWMARK_NET_ID_MASK,
            permission: Permission::System as u8,
            ..FwmarkFields::default()
        });
        let priority = if secure {
            RULE_PRIORITY_SECURE_VPN
        } else if exclude_local_routes {
            RULE_PRIORITY_BYPASSABLE_VPN_LOCAL_EXCLUSION
        } else {
            RULE_PRIORITY_BYPASSABLE_VPN_NO_LOCAL_EXCLUSION
        };

        modify_ip_rule(
            if add { RTM_NEWRULE } else { RTM_DELRULE },
            priority,
            FR_ACT_TO_TBL,
            table,
            fwmark,
            mask,
            None,
            None,
            INVALID_UID,
            INVALID_UID,
        )
    }

    fn modify_explicit_network_rule(
        net_id: u32,
        table: u32,
        permission: Permission,
        uid_start: u32,
        uid_end: u32,
        sub_priority: i32,
        add: bool,
    ) -> i32 {
        let fwmark = fwmark_encode(FwmarkFields {
            net_id: net_id as u16,
            explicitly_selected: 1,
            permission: permission as u8,
            ..FwmarkFields::default()
        });
        let mask = fwmark_encode(FwmarkFields {
            net_id: FWMARK_NET_ID_MASK,
            explicitly_selected: 1,
            permission: permission as u8,
            ..FwmarkFields::default()
        });
        modify_ip_rule(
            if add { RTM_NEWRULE } else { RTM_DELRULE },
            RULE_PRIORITY_EXPLICIT_NETWORK + sub_priority,
            FR_ACT_TO_TBL,
            table,
            fwmark,
            mask,
            Some(IIF_LOOPBACK),
            None,
            uid_start,
            uid_end,
        )
    }

    fn modify_local_network_rule(table: u32, add: bool) -> i32 {
        let action = if add { RTM_NEWRULE } else { RTM_DELRULE };
        let fw1 = fwmark_encode(FwmarkFields {
            explicitly_selected: 0,
            ..FwmarkFields::default()
        });
        let mk1 = fwmark_encode(FwmarkFields {
            explicitly_selected: 1,
            ..FwmarkFields::default()
        });
        let ret = modify_ip_rule(
            action,
            RULE_PRIORITY_LOCAL_NETWORK,
            FR_ACT_TO_TBL,
            table,
            fw1,
            mk1,
            None,
            None,
            INVALID_UID,
            INVALID_UID,
        );
        if ret != 0 {
            return ret;
        }

        let fw2 = fwmark_encode(FwmarkFields {
            net_id: LOCAL_NET_ID as u16,
            explicitly_selected: 1,
            ..FwmarkFields::default()
        });
        let mk2 = fwmark_encode(FwmarkFields {
            net_id: FWMARK_NET_ID_MASK,
            explicitly_selected: 1,
            ..FwmarkFields::default()
        });
        modify_ip_rule(
            action,
            RULE_PRIORITY_EXPLICIT_NETWORK,
            FR_ACT_TO_TBL,
            table,
            fw2,
            mk2,
            Some(IIF_LOOPBACK),
            None,
            INVALID_UID,
            INVALID_UID,
        )
    }

    fn modify_output_interface_rules(
        interface: &str,
        table: u32,
        permission: Permission,
        uid_start: u32,
        uid_end: u32,
        sub_priority: i32,
        add: bool,
    ) -> i32 {
        let action = if add { RTM_NEWRULE } else { RTM_DELRULE };
        if uid_start == INVALID_UID && uid_end == INVALID_UID {
            let ret = modify_ip_rule(
                action,
                RULE_PRIORITY_VPN_OVERRIDE_OIF,
                FR_ACT_TO_TBL,
                table,
                0,
                0,
                Some(IIF_LOOPBACK),
                Some(interface),
                UID_ROOT,
                UID_ROOT,
            );
            if ret != 0 {
                return ret;
            }
        }

        let fwmark = fwmark_encode(FwmarkFields {
            permission: permission as u8,
            ..FwmarkFields::default()
        });
        let mask = fwmark_encode(FwmarkFields {
            permission: permission as u8,
            ..FwmarkFields::default()
        });
        modify_ip_rule(
            action,
            RULE_PRIORITY_OUTPUT_INTERFACE + sub_priority,
            FR_ACT_TO_TBL,
            table,
            fwmark,
            mask,
            Some(IIF_LOOPBACK),
            Some(interface),
            uid_start,
            uid_end,
        )
    }

    fn modify_uid_network_rule(
        net_id: u32,
        table: u32,
        uid_start: u32,
        uid_end: u32,
        sub_priority: i32,
        add: bool,
        explicit_select: bool,
    ) -> i32 {
        if uid_start == INVALID_UID || uid_end == INVALID_UID {
            return -EUSERS;
        }
        let fwmark = fwmark_encode(FwmarkFields {
            net_id: net_id as u16,
            explicitly_selected: u8::from(explicit_select),
            ..FwmarkFields::default()
        });
        let mask = fwmark_encode(FwmarkFields {
            net_id: FWMARK_NET_ID_MASK,
            explicitly_selected: 1,
            ..FwmarkFields::default()
        });
        let priority = if explicit_select {
            RULE_PRIORITY_UID_EXPLICIT_NETWORK + sub_priority
        } else {
            RULE_PRIORITY_UID_IMPLICIT_NETWORK + sub_priority
        };
        modify_ip_rule(
            if add { RTM_NEWRULE } else { RTM_DELRULE },
            priority,
            FR_ACT_TO_TBL,
            table,
            fwmark,
            mask,
            Some(IIF_LOOPBACK),
            None,
            uid_start,
            uid_end,
        )
    }

    fn modify_uid_default_network_rule(
        table: u32,
        uid_start: u32,
        uid_end: u32,
        sub_priority: i32,
        add: bool,
    ) -> i32 {
        if uid_start == INVALID_UID || uid_end == INVALID_UID {
            return -EUSERS;
        }
        let fwmark = fwmark_encode(FwmarkFields {
            net_id: NETID_UNSET as u16,
            ..FwmarkFields::default()
        });
        let mask = fwmark_encode(FwmarkFields {
            net_id: FWMARK_NET_ID_MASK,
            ..FwmarkFields::default()
        });
        modify_ip_rule(
            if add { RTM_NEWRULE } else { RTM_DELRULE },
            RULE_PRIORITY_UID_DEFAULT_NETWORK + sub_priority,
            FR_ACT_TO_TBL,
            table,
            fwmark,
            mask,
            Some(IIF_LOOPBACK),
            None,
            uid_start,
            uid_end,
        )
    }

    fn modify_uid_local_network_rule(
        &self,
        interface: &str,
        uid_start: u32,
        uid_end: u32,
        add: bool,
    ) -> i32 {
        let table = self.get_route_table_for_interface(interface, true);
        if table == RT_TABLE_UNSPEC {
            return -ESRCH;
        }
        if uid_start == INVALID_UID || uid_end == INVALID_UID {
            return -EUSERS;
        }
        let fwmark = fwmark_encode(FwmarkFields {
            explicitly_selected: 0,
            ..FwmarkFields::default()
        });
        let mask = fwmark_encode(FwmarkFields {
            explicitly_selected: 1,
            ..FwmarkFields::default()
        });
        modify_ip_rule(
            if add { RTM_NEWRULE } else { RTM_DELRULE },
            RULE_PRIORITY_UID_LOCAL_ROUTES,
            FR_ACT_TO_TBL,
            table,
            fwmark,
            mask,
            Some(IIF_LOOPBACK),
            None,
            uid_start,
            uid_end,
        )
    }

    fn modify_uid_unreachable_rule(
        net_id: u32,
        uid_start: u32,
        uid_end: u32,
        sub_priority: i32,
        add: bool,
        explicit_select: bool,
    ) -> i32 {
        if uid_start == INVALID_UID || uid_end == INVALID_UID {
            return -EUSERS;
        }
        let fwmark = fwmark_encode(FwmarkFields {
            net_id: net_id as u16,
            explicitly_selected: u8::from(explicit_select),
            ..FwmarkFields::default()
        });
        let mask = fwmark_encode(FwmarkFields {
            net_id: FWMARK_NET_ID_MASK,
            explicitly_selected: 1,
            ..FwmarkFields::default()
        });
        let priority = if explicit_select {
            RULE_PRIORITY_UID_EXPLICIT_NETWORK + sub_priority
        } else {
            RULE_PRIORITY_UID_IMPLICIT_NETWORK + sub_priority
        };
        modify_ip_rule(
            if add { RTM_NEWRULE } else { RTM_DELRULE },
            priority,
            FR_ACT_UNREACHABLE,
            RT_TABLE_UNSPEC,
            fwmark,
            mask,
            Some(IIF_LOOPBACK),
            None,
            uid_start,
            uid_end,
        )
    }

    fn modify_uid_default_unreachable_rule(
        uid_start: u32,
        uid_end: u32,
        sub_priority: i32,
        add: bool,
    ) -> i32 {
        if uid_start == INVALID_UID || uid_end == INVALID_UID {
            return -EUSERS;
        }
        let fwmark = fwmark_encode(FwmarkFields {
            net_id: NETID_UNSET as u16,
            ..FwmarkFields::default()
        });
        let mask = fwmark_encode(FwmarkFields {
            net_id: FWMARK_NET_ID_MASK,
            ..FwmarkFields::default()
        });
        modify_ip_rule(
            if add { RTM_NEWRULE } else { RTM_DELRULE },
            RULE_PRIORITY_UID_DEFAULT_UNREACHABLE + sub_priority,
            FR_ACT_UNREACHABLE,
            RT_TABLE_UNSPEC,
            fwmark,
            mask,
            Some(IIF_LOOPBACK),
            None,
            uid_start,
            uid_end,
        )
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink_cmd::{read_struct, NlMsgHdr, RtAttrIter};
    use core::mem::size_of;

    fn mock_if_index(iface: &str) -> u32 {
        match iface {
            "wlan0" => 12,
            "rmnet_data0" => 5,
            "tun0" => 20,
            _ => 0,
        }
    }

    #[test]
    fn route_table_ids_and_rt_tables_format() {
        let rc = RouteController::with_hooks(mock_if_index, default_iptables_restore, "/tmp/unused");
        assert_eq!(rc.get_route_table_for_interface("wlan0", false), 1012);
        assert_eq!(
            rc.get_route_table_for_interface("wlan0", true),
            1_000_000_012
        );
        assert_eq!(rc.get_if_index("wlan0"), 12);

        let map = rc.interface_to_table.lock().unwrap();
        let text = format_rt_tables_contents(&map);
        assert!(text.contains("255 local\n"));
        assert!(text.contains("254 main\n"));
        assert!(text.contains("97 local_network\n"));
        assert!(text.contains("1012 wlan0\n"));
        assert!(text.contains("1000000012 wlan0_local\n"));
    }

    #[test]
    fn yasvara_default_route_injects_initcwnd_and_initrwnd() {
        let msg = build_ip_route_msg(
            RTM_NEWROUTE,
            NETLINK_ROUTE_CREATE_FLAGS,
            1012,
            Some("wlan0"),
            "0.0.0.0/0",
            Some("192.168.1.1"),
            1480,
            0,
            mock_if_index,
        )
        .unwrap();

        let bytes = msg.as_bytes();
        let mut found_metrics = Vec::new();
        for (attr_type, payload) in RtAttrIter::from_nlmsg(bytes, size_of::<RtMsg>()) {
            if attr_type == RTA_METRICS {
                for (mt, mv) in RtAttrIter::new(payload) {
                    found_metrics.push((mt, u32::from_ne_bytes([mv[0], mv[1], mv[2], mv[3]])));
                }
            }
        }
        assert_eq!(
            found_metrics,
            vec![
                (RTAX_MTU, 1480),
                (RTAX_INITCWND, SARING_DEFAULT_INITCWND),
                (RTAX_INITRWND, SARING_DEFAULT_INITRWND),
            ]
        );
    }

    #[test]
    fn non_default_route_omits_init_window_metrics() {
        let msg = build_ip_route_msg(
            RTM_NEWROUTE,
            NETLINK_ROUTE_CREATE_FLAGS,
            1012,
            Some("wlan0"),
            "10.0.0.0/8",
            Some("192.168.1.1"),
            0,
            0,
            mock_if_index,
        )
        .unwrap();

        let has_metrics = RtAttrIter::from_nlmsg(msg.as_bytes(), size_of::<RtMsg>())
            .any(|(t, _)| t == RTA_METRICS);
        assert!(!has_metrics);
    }

    #[test]
    fn ipv6_link_local_clears_nlm_f_excl() {
        let msg = build_ip_route_msg(
            RTM_NEWROUTE,
            NETLINK_ROUTE_CREATE_FLAGS,
            ROUTE_TABLE_LOCAL_NETWORK,
            Some("wlan0"),
            "fe80::/64",
            None,
            0,
            0,
            mock_if_index,
        )
        .unwrap();

        let hdr = read_struct::<NlMsgHdr>(msg.as_bytes()).unwrap();
        assert_eq!(hdr.nlmsg_flags & NLM_F_EXCL, 0);
    }

    #[test]
    fn unreachable_and_throw_routes_clear_oif_and_gateway() {
        let msg = build_ip_route_msg(
            RTM_NEWROUTE,
            NETLINK_ROUTE_CREATE_FLAGS,
            1012,
            Some("wlan0"),
            "203.0.113.0/24",
            Some("unreachable"),
            0,
            0,
            mock_if_index,
        )
        .unwrap();

        let rt = read_struct::<RtMsg>(&msg.as_bytes()[size_of::<NlMsgHdr>()..]).unwrap();
        assert_eq!(rt.rtm_type, RTN_UNREACHABLE);
        let attrs: Vec<u16> = RtAttrIter::from_nlmsg(msg.as_bytes(), size_of::<RtMsg>())
            .map(|(t, _)| t)
            .collect();
        assert!(!attrs.contains(&RTA_OIF));
        assert!(!attrs.contains(&RTA_GATEWAY));
    }

    #[test]
    fn fib_rule_validation_errors() {
        assert_eq!(
            build_ip_rule_msg(
                RTM_NEWRULE,
                AF_INET,
                -1,
                FR_ACT_TO_TBL,
                1000,
                0,
                0,
                None,
                None,
                INVALID_UID,
                INVALID_UID
            )
            .unwrap_err(),
            -ERANGE
        );
        assert_eq!(
            build_ip_rule_msg(
                RTM_NEWRULE,
                AF_INET,
                16000,
                FR_ACT_TO_TBL,
                RT_TABLE_UNSPEC,
                0,
                0,
                None,
                None,
                INVALID_UID,
                INVALID_UID
            )
            .unwrap_err(),
            -ENOTUNIQ
        );
        assert_eq!(
            build_ip_rule_msg(
                RTM_NEWRULE,
                AF_INET,
                16000,
                FR_ACT_TO_TBL,
                1005,
                0x10,
                0x01,
                None,
                None,
                INVALID_UID,
                INVALID_UID
            )
            .unwrap_err(),
            -ERANGE
        );
        assert_eq!(
            build_ip_rule_msg(
                RTM_NEWRULE,
                AF_INET,
                16000,
                FR_ACT_TO_TBL,
                1005,
                0,
                0,
                None,
                None,
                10000,
                INVALID_UID
            )
            .unwrap_err(),
            -EUSERS
        );
    }

    #[test]
    fn ipv4_local_prefix_detection() {
        assert!(is_within_ipv4_local_prefix("192.168.1.0/24"));
        assert!(is_within_ipv4_local_prefix("10.42.0.1/32"));
        assert!(is_within_ipv4_local_prefix("100.64.1.1"));
        assert!(is_within_ipv4_local_prefix("169.254.10.20"));
        assert!(is_within_ipv4_local_prefix("172.16.5.0/24"));
        assert!(!is_within_ipv4_local_prefix("8.8.8.8/32"));
        assert!(!is_within_ipv4_local_prefix("2001:db8::/32"));
    }

    #[test]
    fn incoming_packet_mark_cmd_matches_cpp() {
        let cmd = format_incoming_packet_mark_cmd(100, "wlan0", Permission::Network, true);
        // netId=100 (0x64), explicitlySelected=1 (0x10000), protectedFromVpn=1 (0x20000),
        // permission=1 (0x40000) => 0x70064; ~(1<<20 | 1<<31) => 0x7fefffff.
        assert_eq!(
            cmd,
            "-A routectrl_mangle_INPUT -i wlan0 -j MARK --set-mark 0x70064/0x7fefffff"
        );
    }
}
