// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Android 17 `InterfaceController`.
//!
//! Direct zero-dependency replacement for `InterfaceController.h/.cpp` using
//! only `std` and raw POSIX/Linux/Bionic `extern "C"` syscalls (no `libc` crate).
//! Implements sysctl initialization, RFC 7217 `persist.netd.stable_secret`,
//! `AF_INET` `SIOC*` ioctls, `/proc/sys/net` parameter accessors, and
//! RTNetlink `RTM_NEWADDR`/`RTM_DELADDR` address management.

use core::ffi::{c_char, c_int, c_uint};
use core::mem::{size_of, zeroed};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use crate::cidr_parse::format_ipv6;
use crate::iface_simd::is_iface_name;
use crate::netlink_cmd::{
    last_neg_errno, open_netlink_socket, read_struct, send_netlink_msg, send_netlink_request,
    struct_as_bytes, IfAddrMsg, RtNetlinkMsg, AF_INET, AF_INET6, IFA_ADDRESS, IFA_LOCAL,
    NETLINK_DUMP_FLAGS, NETLINK_REQUEST_FLAGS, NETLINK_ROUTE, NLMSG_HDRLEN, NLM_F_CREATE,
    NLM_F_REPLACE, RTM_DELADDR, RTM_GETADDR, RTM_NEWADDR, SOCK_CLOEXEC, SOCK_DGRAM,
};
use crate::route_ctrl::ROUTE_TABLE_OFFSET_FROM_INDEX;

// ---------------------------------------------------------------------------
// Sysctl & property constants (exact InterfaceController.cpp values)
// ---------------------------------------------------------------------------

pub const IPV4_PROC_PATH: &str = "/proc/sys/net/ipv4/conf";
pub const IPV6_PROC_PATH: &str = "/proc/sys/net/ipv6/conf";
pub const IPV4_NEIGH_CONF_DIR: &str = "/proc/sys/net/ipv4/neigh";
pub const IPV6_NEIGH_CONF_DIR: &str = "/proc/sys/net/ipv6/neigh";
pub const PROC_NET_PATH: &str = "/proc/sys/net";
pub const SYS_NET_PATH: &str = "/sys/class/net";

pub const ROUTE_INFO_MIN_PREFIX_LEN: i32 = 48;
pub const ROUTE_INFO_MAX_PREFIX_LEN: i32 = 64;
pub const DEFAULT_BASE_REACHABLE_TIME_MS: u32 = 15_000;

pub const STABLE_SECRET_PROPERTY: &str = "persist.netd.stable_secret";
const UNINITIALIZED_SECRET: &str = "uninitialized";
const PROP_VALUE_MAX: usize = 92;

// INetd::IPV6_ADDR_GEN_MODE_* constants
pub const IPV6_ADDR_GEN_MODE_EUI64: i32 = 0;
pub const IPV6_ADDR_GEN_MODE_NONE: i32 = 1;
pub const IPV6_ADDR_GEN_MODE_STABLE_PRIVACY: i32 = 2;
pub const IPV6_ADDR_GEN_MODE_RANDOM: i32 = 3;

// Interface configuration flag strings (INetd.aidl)
pub const IF_STATE_UP: &str = "up";
pub const IF_STATE_DOWN: &str = "down";
pub const IF_FLAG_BROADCAST: &str = "broadcast";
pub const IF_FLAG_LOOPBACK: &str = "loopback";
pub const IF_FLAG_POINTOPOINT: &str = "point-to-point";
pub const IF_FLAG_RUNNING: &str = "running";
pub const IF_FLAG_MULTICAST: &str = "multicast";

// Linux AF_INET ioctl constants (<linux/sockios.h>, identical on aarch64 & x86_64)
pub const SIOCGIFFLAGS: u32 = 0x8913;
pub const SIOCSIFFLAGS: u32 = 0x8914;
pub const SIOCGIFADDR: u32 = 0x8915;
pub const SIOCSIFADDR: u32 = 0x8916;
pub const SIOCGIFNETMASK: u32 = 0x891B;
pub const SIOCSIFNETMASK: u32 = 0x891C;
pub const SIOCGIFMTU: u32 = 0x8921;
pub const SIOCSIFMTU: u32 = 0x8922;
pub const SIOCGIFHWADDR: u32 = 0x8927;

// Linux interface flags (<linux/if.h>)
pub const IFF_UP: u16 = 0x0001;
pub const IFF_BROADCAST: u16 = 0x0002;
pub const IFF_LOOPBACK: u16 = 0x0008;
pub const IFF_POINTOPOINT: u16 = 0x0010;
pub const IFF_RUNNING: u16 = 0x0040;
pub const IFF_MULTICAST: u16 = 0x1000;

pub const IFNAMSIZ: usize = 16;
const ETH_ALEN: usize = 6;

// Linux errno magnitudes
const ENOENT: i32 = 2;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;
const EAFNOSUPPORT: i32 = 97;
const EREMOTEIO: i32 = 121;

// ---------------------------------------------------------------------------
// Raw libc / POSIX / Bionic FFI declarations
// ---------------------------------------------------------------------------

#[cfg(target_os = "android")]
type IoctlReq = c_int;
#[cfg(not(target_os = "android"))]
type IoctlReq = core::ffi::c_ulong;

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddr {
    sa_family: u16,
    sa_data: [u8; 14],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
union IfReqIfru {
    ifr_addr: SockAddr,
    ifr_hwaddr: SockAddr,
    ifr_flags: i16,
    ifr_mtu: c_int,
    _pad: [u8; 24],
}

/// Linux `struct ifreq` (40 bytes on 64-bit Linux).
#[repr(C)]
#[derive(Clone, Copy)]
struct IfReq {
    ifr_name: [u8; IFNAMSIZ],
    ifr_ifru: IfReqIfru,
}

extern "C" {
    fn socket(domain: c_int, sock_type: c_int, protocol: c_int) -> c_int;
    fn ioctl(fd: c_int, request: IoctlReq, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn if_nametoindex(ifname: *const c_char) -> c_uint;
}

#[cfg(target_os = "android")]
extern "C" {
    fn __system_property_get(name: *const c_char, value: *mut c_char) -> c_int;
    fn __system_property_set(key: *const c_char, value: *const c_char) -> c_int;
}

/// RAII wrapper for an `AF_INET` datagram ioctl socket.
struct IoctlSocket {
    fd: c_int,
}

impl IoctlSocket {
    fn open() -> Result<Self, i32> {
        let fd = unsafe { socket(c_int::from(AF_INET), SOCK_DGRAM | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(last_neg_errno());
        }
        Ok(Self { fd })
    }

    fn ioctl_ifreq(&self, req: u32, ifr: &mut IfReq) -> i32 {
        let rc = unsafe { ioctl(self.fd, req as IoctlReq, ifr as *mut IfReq) };
        if rc < 0 {
            last_neg_errno()
        } else {
            0
        }
    }
}

impl Drop for IoctlSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                close(self.fd);
            }
            self.fd = -1;
        }
    }
}

// ---------------------------------------------------------------------------
// Public configuration types
// ---------------------------------------------------------------------------

/// Pure-Rust equivalent of `android::net::InterfaceConfigurationParcel`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InterfaceConfig {
    pub if_name: String,
    pub hw_addr: String,
    pub ipv4_addr: String,
    pub prefix_length: i32,
    pub flags: Vec<String>,
}

// ---------------------------------------------------------------------------
// System property helpers (Android bionic + host test fallback)
// ---------------------------------------------------------------------------

/// Reads a system property via bionic `__system_property_get` (or returns `dflt`
/// if unset). On non-Android hosts, returns `dflt`.
pub fn get_system_property(key: &str, dflt: &str) -> String {
    #[cfg(target_os = "android")]
    {
        let Ok(c_key) = CString::new(key) else {
            return dflt.to_string();
        };
        let mut buf = [0u8; PROP_VALUE_MAX];
        let len = unsafe {
            __system_property_get(c_key.as_ptr(), buf.as_mut_ptr().cast::<c_char>())
        };
        if len <= 0 {
            return dflt.to_string();
        }
        let slice = &buf[..(len as usize).min(PROP_VALUE_MAX)];
        String::from_utf8_lossy(slice).into_owned()
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = key;
        dflt.to_string()
    }
}

/// Sets a system property via bionic `__system_property_set`.
/// Returns `0` on success or `-EREMOTEIO` on failure.
pub fn set_system_property(key: &str, val: &str) -> i32 {
    #[cfg(target_os = "android")]
    {
        let (Ok(c_key), Ok(c_val)) = (CString::new(key), CString::new(val)) else {
            return -EINVAL;
        };
        let rc = unsafe { __system_property_set(c_key.as_ptr(), c_val.as_ptr()) };
        if rc == 0 {
            0
        } else {
            -EREMOTEIO
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (key, val);
        0
    }
}

// ---------------------------------------------------------------------------
// Path validation & sysctl helpers
// ---------------------------------------------------------------------------

#[inline]
fn is_normal_path_component(component: &str) -> bool {
    !component.is_empty()
        && component != "."
        && component != ".."
        && !component.contains('/')
        && !component.contains('\0')
}

#[inline]
fn is_address_family_component(family: &str) -> bool {
    family == "ipv4" || family == "ipv6"
}

#[inline]
fn is_sysctl_iface_component(name: &str) -> bool {
    is_normal_path_component(name) && name != "default" && name != "all"
}

fn build_parameter_pathname(
    family: &str,
    which: &str,
    if_name: &str,
    parameter: &str,
) -> Result<String, i32> {
    if !is_address_family_component(family) {
        return Err(-EAFNOSUPPORT);
    }
    if !is_normal_path_component(which)
        || !is_sysctl_iface_component(if_name)
        || !is_normal_path_component(parameter)
    {
        return Err(-EINVAL);
    }
    Ok(format!(
        "{PROC_NET_PATH}/{family}/{which}/{if_name}/{parameter}"
    ))
}

fn write_value_to_path(dirname: &str, subdirname: &str, basename: &str, value: &str) -> i32 {
    let path = format!("{dirname}/{subdirname}/{basename}");
    match fs::write(&path, value.as_bytes()) {
        Ok(()) => 0,
        Err(_) => -EREMOTEIO,
    }
}

fn for_each_interface<F>(dirname: &str, mut f: F)
where
    F: FnMut(&str, &str),
{
    // Always configure "default" first so future interfaces inherit the setting.
    f(dirname, "default");

    let Ok(entries) = fs::read_dir(dirname) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !is_sysctl_iface_component(name_str) {
            continue;
        }
        f(dirname, name_str);
    }
}

fn set_on_all_interfaces(dirname: &str, basename: &str, value: &str) {
    for_each_interface(dirname, |dir, iface| {
        let _ = write_value_to_path(dir, iface, basename, value);
    });
}

fn make_ifreq(if_name: &str) -> Result<IfReq, i32> {
    let bytes = if_name.as_bytes();
    if bytes.is_empty() || bytes.len() >= IFNAMSIZ || bytes.contains(&0) {
        return Err(-EINVAL);
    }
    let mut ifr: IfReq = unsafe { zeroed() };
    ifr.ifr_name[..bytes.len()].copy_from_slice(bytes);
    Ok(ifr)
}

#[inline]
fn ipv4_netmask_to_prefix_len(mask_be: u32) -> i32 {
    let m = u32::from_be(mask_be);
    m.leading_ones() as i32
}

#[inline]
fn prefix_len_to_ipv4_netmask_be(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        (!0u32 << (32 - prefix_len)).to_be()
    }
}

#[inline]
fn format_hw_addr(hw: &[u8; ETH_ALEN]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        hw[0], hw[1], hw[2], hw[3], hw[4], hw[5]
    )
}

/// Generates a 128-bit RFC 7217 stable secret formatted as an RFC 5952 IPv6 string.
pub fn generate_random_ipv6_secret() -> Result<String, i32> {
    let mut entropy = [0u8; 16];
    let mut f = File::open("/dev/urandom").map_err(|e| -e.raw_os_error().unwrap_or(ENOENT))?;
    f.read_exact(&mut entropy)
        .map_err(|e| -e.raw_os_error().unwrap_or(EREMOTEIO))?;
    let mut out = [0u8; 46];
    let len = format_ipv6(entropy, &mut out);
    if len == 0 {
        return Err(-EINVAL);
    }
    Ok(String::from_utf8_lossy(&out[..len]).into_owned())
}

/// Builds an RTNetlink `RTM_NEWADDR` or `RTM_DELADDR` message for `ifindex`.
pub fn build_addr_msg(
    action: u16,
    ifindex: u32,
    addr_str: &str,
    prefix_len: u8,
) -> Result<RtNetlinkMsg, i32> {
    if ifindex == 0 {
        return Err(-ENODEV);
    }
    let flags = if action == RTM_NEWADDR {
        NETLINK_REQUEST_FLAGS | NLM_F_CREATE | NLM_F_REPLACE
    } else {
        NETLINK_REQUEST_FLAGS
    };

    if let Ok(v4) = addr_str.parse::<Ipv4Addr>() {
        if prefix_len > 32 {
            return Err(-EINVAL);
        }
        let ifa = IfAddrMsg {
            ifa_family: AF_INET,
            ifa_prefixlen: prefix_len,
            ifa_flags: 0,
            ifa_scope: 0,
            ifa_index: ifindex,
        };
        let octets = v4.octets();
        let mut msg = RtNetlinkMsg::with_header(action, flags, &ifa);
        msg.put_attr(IFA_LOCAL, &octets)
            .put_attr(IFA_ADDRESS, &octets);
        msg.finalize();
        return Ok(msg);
    }

    if let Ok(v6) = addr_str.parse::<Ipv6Addr>() {
        if prefix_len > 128 {
            return Err(-EINVAL);
        }
        let ifa = IfAddrMsg {
            ifa_family: AF_INET6,
            ifa_prefixlen: prefix_len,
            ifa_flags: 0,
            ifa_scope: 0,
            ifa_index: ifindex,
        };
        let octets = v6.octets();
        let mut msg = RtNetlinkMsg::with_header(action, flags, &ifa);
        msg.put_attr(IFA_LOCAL, &octets);
        msg.finalize();
        return Ok(msg);
    }

    Err(-EINVAL)
}

fn resolve_ifindex(if_name: &str) -> u32 {
    let Ok(c_name) = CString::new(if_name) else {
        return 0;
    };
    unsafe { if_nametoindex(c_name.as_ptr()) }
}

// ---------------------------------------------------------------------------
// InterfaceController
// ---------------------------------------------------------------------------

/// Pure-Rust `InterfaceController` matching Android 17 `InterfaceController.h/.cpp`.
pub struct InterfaceController {
    _lock: Mutex<()>,
}

impl Default for InterfaceController {
    fn default() -> Self {
        Self::new()
    }
}

impl InterfaceController {
    pub const fn new() -> Self {
        Self {
            _lock: Mutex::new(()),
        }
    }

    /// Initializes all boot-time IPv4/IPv6 interface and neighbor sysctls,
    /// matching `InterfaceController::initializeAll()` verbatim:
    /// - `accept_ra = 2`
    /// - `accept_ra_rt_info_min_plen = 48`, `accept_ra_rt_info_max_plen = 64`
    /// - `accept_ra_rt_table = -1000`
    /// - `optimistic_dad = 1`, `use_optimistic = 1`
    /// - `base_reachable_time_ms = 15000` (IPv4 & IPv6 neigh)
    /// - `use_oif_addrs_only = 1`
    /// - `accept_redirects = 0` (IPv4 & IPv6 all/default/per-iface)
    pub fn initialize_all() {
        Self::set_accept_ra("2");
        Self::set_accept_ipv6_rio(ROUTE_INFO_MIN_PREFIX_LEN, ROUTE_INFO_MAX_PREFIX_LEN);
        Self::set_accept_ra_route_table(-(ROUTE_TABLE_OFFSET_FROM_INDEX as i32));
        Self::set_ipv6_optimistic_mode("1");
        Self::set_base_reachable_time_ms(DEFAULT_BASE_REACHABLE_TIME_MS);
        Self::set_ipv6_use_outgoing_interface_addrs_only("1");
        let _ = Self::disable_icmp_redirects();
    }

    /// Returns all interface names listed under `/sys/class/net`.
    pub fn get_if_names() -> Result<Vec<String>, i32> {
        let entries = fs::read_dir(SYS_NET_PATH)
            .map_err(|e| -e.raw_os_error().unwrap_or(ENOENT))?;
        let mut names = Vec::new();
        for entry in entries.flatten() {
            if let Some(s) = entry.file_name().to_str() {
                if is_normal_path_component(s) {
                    names.push(s.to_string());
                }
            }
        }
        names.sort();
        Ok(names)
    }

    /// Retrieves interface IPv4 address, netmask prefix length, flags, and MAC
    /// via `AF_INET` ioctls (`SIOCGIFADDR`, `SIOCGIFNETMASK`, `SIOCGIFFLAGS`,
    /// `SIOCGIFHWADDR`).
    pub fn get_cfg(if_name: &str) -> Result<InterfaceConfig, i32> {
        let sock = IoctlSocket::open()?;
        let mut ifr = make_ifreq(if_name)?;

        let mut addr_be: u32 = 0;
        if sock.ioctl_ifreq(SIOCGIFADDR, &mut ifr) == 0 {
            let sin = unsafe {
                *(&ifr.ifr_ifru.ifr_addr as *const SockAddr).cast::<SockAddrIn>()
            };
            addr_be = sin.sin_addr;
        }

        let mut prefix_length: i32 = 0;
        if sock.ioctl_ifreq(SIOCGIFNETMASK, &mut ifr) == 0 {
            let sin = unsafe {
                *(&ifr.ifr_ifru.ifr_addr as *const SockAddr).cast::<SockAddrIn>()
            };
            prefix_length = ipv4_netmask_to_prefix_len(sin.sin_addr);
        }

        let mut raw_flags: u16 = 0;
        if sock.ioctl_ifreq(SIOCGIFFLAGS, &mut ifr) == 0 {
            raw_flags = unsafe { ifr.ifr_ifru.ifr_flags } as u16;
        }

        let mut hw = [0u8; ETH_ALEN];
        if sock.ioctl_ifreq(SIOCGIFHWADDR, &mut ifr) == 0 {
            let sa = unsafe { ifr.ifr_ifru.ifr_hwaddr };
            hw.copy_from_slice(&sa.sa_data[..ETH_ALEN]);
        }

        let mut flags = Vec::with_capacity(6);
        flags.push(if (raw_flags & IFF_UP) != 0 {
            IF_STATE_UP.to_string()
        } else {
            IF_STATE_DOWN.to_string()
        });
        if (raw_flags & IFF_BROADCAST) != 0 {
            flags.push(IF_FLAG_BROADCAST.to_string());
        }
        if (raw_flags & IFF_LOOPBACK) != 0 {
            flags.push(IF_FLAG_LOOPBACK.to_string());
        }
        if (raw_flags & IFF_POINTOPOINT) != 0 {
            flags.push(IF_FLAG_POINTOPOINT.to_string());
        }
        if (raw_flags & IFF_RUNNING) != 0 {
            flags.push(IF_FLAG_RUNNING.to_string());
        }
        if (raw_flags & IFF_MULTICAST) != 0 {
            flags.push(IF_FLAG_MULTICAST.to_string());
        }

        let ipv4_addr = Ipv4Addr::from(addr_be.to_ne_bytes()).to_string();

        Ok(InterfaceConfig {
            if_name: if_name.to_string(),
            hw_addr: format_hw_addr(&hw),
            ipv4_addr,
            prefix_length,
            flags,
        })
    }

    /// Applies an [`InterfaceConfig`]: clears IPv4 address via `SIOCSIFADDR`,
    /// updates `IFF_UP` via `SIOCGIFFLAGS`/`SIOCSIFFLAGS`, and configures the
    /// requested IPv4 address + prefix length.
    pub fn set_cfg(cfg: &InterfaceConfig) -> Result<(), i32> {
        let sock = IoctlSocket::open()?;
        let mut ifr = make_ifreq(&cfg.if_name)?;

        // Clear IPv4 address first (matching InterfaceController.cpp).
        ifr.ifr_ifru.ifr_addr.sa_family = u16::from(AF_INET);
        let rc = sock.ioctl_ifreq(SIOCSIFADDR, &mut ifr);
        if rc != 0 {
            return Err(rc);
        }

        if !cfg.flags.is_empty() {
            let rc = sock.ioctl_ifreq(SIOCGIFFLAGS, &mut ifr);
            if rc != 0 {
                return Err(rc);
            }
            let old_flags = unsafe { ifr.ifr_ifru.ifr_flags };
            let mut new_flags = old_flags;
            for flag in &cfg.flags {
                if flag == IF_STATE_UP {
                    new_flags |= IFF_UP as i16;
                } else if flag == IF_STATE_DOWN {
                    new_flags &= !(IFF_UP as i16);
                }
            }
            if new_flags != old_flags {
                ifr.ifr_ifru.ifr_flags = new_flags;
                let rc = sock.ioctl_ifreq(SIOCSIFFLAGS, &mut ifr);
                if rc != 0 {
                    return Err(rc);
                }
            }
        }

        if !cfg.ipv4_addr.is_empty() {
            let plen = u8::try_from(cfg.prefix_length).map_err(|_| -EINVAL)?;
            let rc = Self::add_address(&cfg.if_name, &cfg.ipv4_addr, plen);
            if rc != 0 {
                return Err(rc);
            }
        }

        Ok(())
    }

    /// Sets IPv4 netmask directly via `SIOCSIFNETMASK` ioctl.
    pub fn set_ipv4_netmask(if_name: &str, prefix_len: u8) -> i32 {
        if prefix_len > 32 {
            return -EINVAL;
        }
        let sock = match IoctlSocket::open() {
            Ok(s) => s,
            Err(e) => return e,
        };
        let mut ifr = match make_ifreq(if_name) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let sin = SockAddrIn {
            sin_family: u16::from(AF_INET),
            sin_port: 0,
            sin_addr: prefix_len_to_ipv4_netmask_be(prefix_len),
            sin_zero: [0; 8],
        };
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&sin as *const SockAddrIn).cast::<u8>(),
                (&mut ifr.ifr_ifru.ifr_addr as *mut SockAddr).cast::<u8>(),
                size_of::<SockAddrIn>(),
            );
        }
        sock.ioctl_ifreq(SIOCSIFNETMASK, &mut ifr)
    }

    /// Reads the interface MTU via `SIOCGIFMTU` ioctl.
    pub fn get_mtu(if_name: &str) -> Result<u32, i32> {
        let sock = IoctlSocket::open()?;
        let mut ifr = make_ifreq(if_name)?;
        let rc = sock.ioctl_ifreq(SIOCGIFMTU, &mut ifr);
        if rc != 0 {
            return Err(rc);
        }
        let mtu = unsafe { ifr.ifr_ifru.ifr_mtu };
        if mtu < 0 {
            return Err(-EINVAL);
        }
        Ok(mtu as u32)
    }

    /// Sets interface MTU via `SIOCSIFMTU` ioctl.
    pub fn set_mtu_ioctl(if_name: &str, mtu: u32) -> i32 {
        if !is_iface_name(if_name.as_bytes()) {
            return -ENOENT;
        }
        let Ok(mtu_i32) = c_int::try_from(mtu) else {
            return -EINVAL;
        };
        let sock = match IoctlSocket::open() {
            Ok(s) => s,
            Err(e) => return e,
        };
        let mut ifr = match make_ifreq(if_name) {
            Ok(r) => r,
            Err(e) => return e,
        };
        ifr.ifr_ifru.ifr_mtu = mtu_i32;
        sock.ioctl_ifreq(SIOCSIFMTU, &mut ifr)
    }

    /// Sets interface MTU via `/sys/class/net/<iface>/mtu` (matching C++ `setMtu`).
    pub fn set_mtu(if_name: &str, mtu: &str) -> i32 {
        if !is_iface_name(if_name.as_bytes()) {
            return -ENOENT;
        }
        write_value_to_path(SYS_NET_PATH, if_name, "mtu", mtu)
    }

    /// Brings an interface up (`IFF_UP`) via `SIOCGIFFLAGS`/`SIOCSIFFLAGS`.
    pub fn set_iface_up(if_name: &str) -> i32 {
        Self::set_iface_flag_up(if_name, true)
    }

    /// Brings an interface down (`~IFF_UP`) via `SIOCGIFFLAGS`/`SIOCSIFFLAGS`.
    pub fn set_iface_down(if_name: &str) -> i32 {
        Self::set_iface_flag_up(if_name, false)
    }

    fn set_iface_flag_up(if_name: &str, up: bool) -> i32 {
        let sock = match IoctlSocket::open() {
            Ok(s) => s,
            Err(e) => return e,
        };
        let mut ifr = match make_ifreq(if_name) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let rc = sock.ioctl_ifreq(SIOCGIFFLAGS, &mut ifr);
        if rc != 0 {
            return rc;
        }
        unsafe {
            if up {
                ifr.ifr_ifru.ifr_flags |= IFF_UP as i16;
            } else {
                ifr.ifr_ifru.ifr_flags &= !(IFF_UP as i16);
            }
        }
        sock.ioctl_ifreq(SIOCSIFFLAGS, &mut ifr)
    }

    // --- IPv6 & sysctl toggles ---

    pub fn set_enable_ipv6(if_name: &str, on: bool) -> i32 {
        if !is_iface_name(if_name.as_bytes()) {
            return -ENOENT;
        }
        let disable_ipv6 = if on { "0" } else { "1" };
        write_value_to_path(IPV6_PROC_PATH, if_name, "disable_ipv6", disable_ipv6)
    }

    pub fn set_ipv6_privacy_extensions(if_name: &str, on: bool) -> i32 {
        if !is_iface_name(if_name.as_bytes()) {
            return -ENOENT;
        }
        write_value_to_path(
            IPV6_PROC_PATH,
            if_name,
            "use_tempaddr",
            if on { "2" } else { "0" },
        )
    }

    pub fn set_ipv6_addr_gen_mode(if_name: &str, mode: i32) -> i32 {
        if !is_iface_name(if_name.as_bytes()) {
            return -ENOENT;
        }
        match mode {
            IPV6_ADDR_GEN_MODE_EUI64 => {
                // Ignore return value: older kernels without addr_gen_mode default to EUI64.
                let _ = write_value_to_path(IPV6_PROC_PATH, if_name, "addr_gen_mode", "0");
                0
            }
            IPV6_ADDR_GEN_MODE_STABLE_PRIVACY => {
                Self::enable_stable_privacy_addresses(if_name, get_system_property, set_system_property)
            }
            IPV6_ADDR_GEN_MODE_NONE | IPV6_ADDR_GEN_MODE_RANDOM | _ => -EOPNOTSUPP,
        }
    }

    /// Configures RFC 7217 stable privacy SLAAC secret on `if_name` via
    /// `/proc/sys/net/ipv6/conf/<iface>/stable_secret` and `persist.netd.stable_secret`.
    pub fn enable_stable_privacy_addresses<G, S>(
        if_name: &str,
        get_prop: G,
        set_prop: S,
    ) -> i32
    where
        G: Fn(&str, &str) -> String,
        S: Fn(&str, &str) -> i32,
    {
        let proc_target = format!("{IPV6_PROC_PATH}/{if_name}/stable_secret");
        let mut file = match OpenOptions::new().write(true).open(&proc_target) {
            Ok(f) => f,
            Err(e) => {
                let code = e.raw_os_error().unwrap_or(EREMOTEIO);
                if code == ENOENT {
                    return -EOPNOTSUPP;
                }
                return -code;
            }
        };

        let old_secret = get_prop(STABLE_SECRET_PROPERTY, UNINITIALIZED_SECRET);
        let secret = if old_secret == UNINITIALIZED_SECRET || old_secret.is_empty() {
            match generate_random_ipv6_secret() {
                Ok(s) => s,
                Err(e) => return e,
            }
        } else {
            old_secret.clone()
        };

        if let Err(e) = file.write_all(secret.as_bytes()) {
            return -e.raw_os_error().unwrap_or(EREMOTEIO);
        }

        if old_secret != UNINITIALIZED_SECRET && !old_secret.is_empty() {
            return 0;
        }
        set_prop(STABLE_SECRET_PROPERTY, &secret)
    }

    pub fn set_accept_ipv6_ra(if_name: &str, on: bool) -> i32 {
        if !is_iface_name(if_name.as_bytes()) {
            return -ENOENT;
        }
        write_value_to_path(
            IPV6_PROC_PATH,
            if_name,
            "accept_ra",
            if on { "2" } else { "0" },
        )
    }

    pub fn set_accept_ipv6_dad(if_name: &str, on: bool) -> i32 {
        if !is_iface_name(if_name.as_bytes()) {
            return -ENOENT;
        }
        write_value_to_path(
            IPV6_PROC_PATH,
            if_name,
            "accept_dad",
            if on { "1" } else { "0" },
        )
    }

    pub fn set_ipv6_dad_transmits(if_name: &str, value: &str) -> i32 {
        if !is_iface_name(if_name.as_bytes()) {
            return -ENOENT;
        }
        write_value_to_path(IPV6_PROC_PATH, if_name, "dad_transmits", value)
    }

    pub fn set_base_reachable_time_ms(millis: u32) {
        let value = millis.to_string();
        set_on_all_interfaces(IPV4_NEIGH_CONF_DIR, "base_reachable_time_ms", &value);
        set_on_all_interfaces(IPV6_NEIGH_CONF_DIR, "base_reachable_time_ms", &value);
    }

    pub fn disable_icmp_redirects() -> i32 {
        let mut rv = 0;
        rv |= write_value_to_path(IPV4_PROC_PATH, "all", "accept_redirects", "0");
        rv |= write_value_to_path(IPV6_PROC_PATH, "all", "accept_redirects", "0");
        set_on_all_interfaces(IPV4_PROC_PATH, "accept_redirects", "0");
        set_on_all_interfaces(IPV6_PROC_PATH, "accept_redirects", "0");
        rv
    }

    fn set_accept_ra(value: &str) {
        set_on_all_interfaces(IPV6_PROC_PATH, "accept_ra", value);
    }

    fn set_accept_ipv6_rio(min: i32, max: i32) {
        let min_str = min.to_string();
        let max_str = max.to_string();
        for_each_interface(IPV6_PROC_PATH, |prefix, iface| {
            let rv = write_value_to_path(prefix, iface, "accept_ra_rt_info_min_plen", &min_str);
            if rv == 0 {
                let _ = write_value_to_path(prefix, iface, "accept_ra_rt_info_max_plen", &max_str);
            }
        });
    }

    fn set_accept_ra_route_table(table_or_offset: i32) {
        let value = table_or_offset.to_string();
        set_on_all_interfaces(IPV6_PROC_PATH, "accept_ra_rt_table", &value);
    }

    fn set_ipv6_optimistic_mode(value: &str) {
        set_on_all_interfaces(IPV6_PROC_PATH, "optimistic_dad", value);
        set_on_all_interfaces(IPV6_PROC_PATH, "use_optimistic", value);
    }

    fn set_ipv6_use_outgoing_interface_addrs_only(value: &str) {
        set_on_all_interfaces(IPV6_PROC_PATH, "use_oif_addrs_only", value);
    }

    // --- /proc/sys/net/<family>/<which>/<ifName>/<parameter> ---

    pub fn get_proc_sys_net(
        family: &str,
        which: &str,
        if_name: &str,
        parameter: &str,
    ) -> Result<String, i32> {
        let path = build_parameter_pathname(family, which, if_name, parameter)?;
        let raw = fs::read_to_string(&path).map_err(|e| -e.raw_os_error().unwrap_or(ENOENT))?;
        Ok(raw.trim().to_string())
    }

    pub fn set_proc_sys_net(
        family: &str,
        which: &str,
        if_name: &str,
        parameter: &str,
        value: &str,
    ) -> i32 {
        let path = match build_parameter_pathname(family, which, if_name, parameter) {
            Ok(p) => p,
            Err(e) => return e,
        };
        match fs::write(&path, value.as_bytes()) {
            Ok(()) => 0,
            Err(e) => -e.raw_os_error().unwrap_or(EREMOTEIO),
        }
    }

    // --- RTNetlink address management (RTM_NEWADDR / RTM_DELADDR) ---

    /// Adds an IPv4 or IPv6 address to `if_name` via `RTM_NEWADDR`.
    pub fn add_address(if_name: &str, addr_str: &str, prefix_len: u8) -> i32 {
        let ifindex = resolve_ifindex(if_name);
        if ifindex == 0 {
            return -ENODEV;
        }
        let mut msg = match build_addr_msg(RTM_NEWADDR, ifindex, addr_str, prefix_len) {
            Ok(m) => m,
            Err(e) => return e,
        };
        send_netlink_msg(&mut msg, None)
    }

    /// Deletes an IPv4 or IPv6 address from `if_name` via `RTM_DELADDR`.
    pub fn del_address(if_name: &str, addr_str: &str, prefix_len: u8) -> i32 {
        let ifindex = resolve_ifindex(if_name);
        if ifindex == 0 {
            return -ENODEV;
        }
        let mut msg = match build_addr_msg(RTM_DELADDR, ifindex, addr_str, prefix_len) {
            Ok(m) => m,
            Err(e) => return e,
        };
        send_netlink_msg(&mut msg, None)
    }

    /// Removes all IPv4 and IPv6 addresses configured on `if_name`.
    pub fn clear_addrs(if_name: &str) -> i32 {
        let ifindex = resolve_ifindex(if_name);
        if ifindex == 0 {
            return -ENODEV;
        }
        let write_sock = match open_netlink_socket(NETLINK_ROUTE) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let mut del_buf = Vec::with_capacity(128);

        for &family in &[AF_INET, AF_INET6] {
            let req = IfAddrMsg {
                ifa_family: family,
                ifa_prefixlen: 0,
                ifa_flags: 0,
                ifa_scope: 0,
                ifa_index: ifindex,
            };
            let mut cb = |nlmsg: &[u8]| {
                if nlmsg.len() < NLMSG_HDRLEN + size_of::<IfAddrMsg>() {
                    return;
                }
                let Some(ifa) = read_struct::<IfAddrMsg>(&nlmsg[NLMSG_HDRLEN..]) else {
                    return;
                };
                if ifa.ifa_index != ifindex {
                    return;
                }
                del_buf.clear();
                del_buf.extend_from_slice(nlmsg);
                del_buf[4..6].copy_from_slice(&RTM_DELADDR.to_ne_bytes());
                del_buf[6..8].copy_from_slice(&NETLINK_REQUEST_FLAGS.to_ne_bytes());
                if write_sock.write_all_msg(&del_buf) == 0 {
                    let _ = write_sock.recv_ack();
                }
            };
            let ret = send_netlink_request(
                RTM_GETADDR,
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
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink_cmd::{NlMsgHdr, RtAttrIter};

    #[test]
    fn ifreq_layout_matches_64bit_linux() {
        assert_eq!(size_of::<SockAddr>(), 16);
        assert_eq!(size_of::<SockAddrIn>(), 16);
        assert_eq!(size_of::<IfReq>(), 40);
    }

    #[test]
    fn parameter_pathname_validation() {
        assert_eq!(
            build_parameter_pathname("ipv6", "conf", "wlan0", "accept_ra").unwrap(),
            "/proc/sys/net/ipv6/conf/wlan0/accept_ra"
        );
        assert_eq!(
            build_parameter_pathname("ipv4", "neigh", "rmnet_data0", "base_reachable_time_ms")
                .unwrap(),
            "/proc/sys/net/ipv4/neigh/rmnet_data0/base_reachable_time_ms"
        );
        assert_eq!(
            build_parameter_pathname("ipv5", "conf", "wlan0", "accept_ra").unwrap_err(),
            -EAFNOSUPPORT
        );
        assert_eq!(
            build_parameter_pathname("ipv6", "conf", "default", "accept_ra").unwrap_err(),
            -EINVAL
        );
        assert_eq!(
            build_parameter_pathname("ipv6", "conf", "all", "accept_ra").unwrap_err(),
            -EINVAL
        );
        assert_eq!(
            build_parameter_pathname("ipv6", "../etc", "wlan0", "passwd").unwrap_err(),
            -EINVAL
        );
    }

    #[test]
    fn build_addr_msg_ipv4_and_ipv6() {
        let v4 = build_addr_msg(RTM_NEWADDR, 7, "192.168.43.1", 24).unwrap();
        let hdr = read_struct::<NlMsgHdr>(v4.as_bytes()).unwrap();
        assert_eq!(hdr.nlmsg_type, RTM_NEWADDR);
        assert_eq!(
            hdr.nlmsg_flags,
            NETLINK_REQUEST_FLAGS | NLM_F_CREATE | NLM_F_REPLACE
        );
        let ifa = read_struct::<IfAddrMsg>(&v4.as_bytes()[NLMSG_HDRLEN..]).unwrap();
        assert_eq!(ifa.ifa_family, AF_INET);
        assert_eq!(ifa.ifa_prefixlen, 24);
        assert_eq!(ifa.ifa_index, 7);
        let attrs: Vec<(u16, &[u8])> =
            RtAttrIter::from_nlmsg(v4.as_bytes(), size_of::<IfAddrMsg>()).collect();
        assert_eq!(attrs.len(), 2);
        assert_eq!(attrs[0], (IFA_LOCAL, [192, 168, 43, 1].as_slice()));
        assert_eq!(attrs[1], (IFA_ADDRESS, [192, 168, 43, 1].as_slice()));

        let v6 = build_addr_msg(RTM_DELADDR, 7, "2001:db8::1", 64).unwrap();
        let hdr6 = read_struct::<NlMsgHdr>(v6.as_bytes()).unwrap();
        assert_eq!(hdr6.nlmsg_type, RTM_DELADDR);
        assert_eq!(hdr6.nlmsg_flags, NETLINK_REQUEST_FLAGS);
        let ifa6 = read_struct::<IfAddrMsg>(&v6.as_bytes()[NLMSG_HDRLEN..]).unwrap();
        assert_eq!(ifa6.ifa_family, AF_INET6);
        assert_eq!(ifa6.ifa_prefixlen, 64);

        assert_eq!(
            build_addr_msg(RTM_NEWADDR, 7, "192.168.1.1", 33).unwrap_err(),
            -EINVAL
        );
        assert_eq!(
            build_addr_msg(RTM_NEWADDR, 0, "192.168.1.1", 24).unwrap_err(),
            -ENODEV
        );
    }

    #[test]
    fn netmask_prefix_len_conversions() {
        assert_eq!(ipv4_netmask_to_prefix_len(prefix_len_to_ipv4_netmask_be(0)), 0);
        assert_eq!(ipv4_netmask_to_prefix_len(prefix_len_to_ipv4_netmask_be(24)), 24);
        assert_eq!(ipv4_netmask_to_prefix_len(prefix_len_to_ipv4_netmask_be(32)), 32);
        assert_eq!(format_hw_addr(&[0xaa, 0xbb, 0xcc, 0x01, 0x02, 0x03]), "aa:bb:cc:01:02:03");
    }

    #[test]
    fn random_ipv6_secret_is_valid_ipv6() {
        let s = generate_random_ipv6_secret().unwrap();
        assert!(s.parse::<Ipv6Addr>().is_ok(), "invalid secret: {s}");
    }
}
