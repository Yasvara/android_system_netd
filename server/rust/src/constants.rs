// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Shared constants, error types, netid definitions, Android UIDs, connmark/fwmark
//! bitmasks, iptables targets, firewall enums, and permission bitflags for the
//! Pure Rust rewrite of Android 17 `netd`.

#![allow(dead_code)]

use std::fmt;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

// ---------------------------------------------------------------------------
// Standard Linux / Android errno constants
// ---------------------------------------------------------------------------

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const ESRCH: i32 = 3;
pub const EINTR: i32 = 4;
pub const EIO: i32 = 5;
pub const EAGAIN: i32 = 11;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const EEXIST: i32 = 17;
pub const ENODEV: i32 = 19;
pub const EINVAL: i32 = 22;
pub const EPIPE: i32 = 32;
pub const ERANGE: i32 = 34;
pub const EOPNOTSUPP: i32 = 95;
pub const ETIMEDOUT: i32 = 110;
pub const EREMOTEIO: i32 = 121;

// ---------------------------------------------------------------------------
// Shared error type
// ---------------------------------------------------------------------------

/// Unified error type for `netd` controllers, mappable 1-to-1 to negative Linux errno
/// codes for Binder / FFI compatibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetdError {
    /// Raw positive Linux errno value.
    Errno(i32),
    /// Invalid parameter (`EINVAL`).
    InvalidArgument(&'static str),
    /// Resource or interface not found (`ENOENT`).
    NotFound(&'static str),
    /// Device or tracked quota entry missing (`ENODEV`).
    NoDevice(&'static str),
    /// Numeric value out of valid range (`ERANGE`).
    OutOfRange(&'static str),
    /// Remote iptables-restore / kernel netfilter execution failure (`EREMOTEIO`).
    RemoteIo(&'static str),
    /// Operation timed out waiting for subprocess or kernel (`ETIMEDOUT`).
    TimedOut,
    /// Subprocess pipe closed unexpectedly (`EPIPE`).
    BrokenPipe,
    /// Caller lacks required permission (`EACCES`).
    PermissionDenied,
    /// Operation unsupported in current mode (`EOPNOTSUPP`).
    Unsupported(&'static str),
    /// Generic I/O failure with context (`EIO`).
    Io(String),
}

impl NetdError {
    /// Constructs a `NetdError` from a positive or negative errno value.
    #[inline]
    pub const fn from_errno(err: i32) -> Self {
        let code = if err < 0 { err.saturating_neg() } else { err };
        match code {
            ETIMEDOUT => Self::TimedOut,
            EPIPE => Self::BrokenPipe,
            EACCES => Self::PermissionDenied,
            _ => Self::Errno(code),
        }
    }

    /// Returns the positive Linux errno code corresponding to this error.
    #[inline]
    pub const fn to_errno(&self) -> i32 {
        match self {
            Self::Errno(e) => *e,
            Self::InvalidArgument(_) => EINVAL,
            Self::NotFound(_) => ENOENT,
            Self::NoDevice(_) => ENODEV,
            Self::OutOfRange(_) => ERANGE,
            Self::RemoteIo(_) => EREMOTEIO,
            Self::TimedOut => ETIMEDOUT,
            Self::BrokenPipe => EPIPE,
            Self::PermissionDenied => EACCES,
            Self::Unsupported(_) => EOPNOTSUPP,
            Self::Io(_) => EIO,
        }
    }

    /// Returns the negated Linux errno code (e.g. `-EINVAL`) matching AOSP C++ `netd` return conventions.
    #[inline]
    pub const fn to_neg_errno(&self) -> i32 {
        -self.to_errno()
    }
}

impl fmt::Display for NetdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Errno(e) => write!(f, "errno {e}"),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::NoDevice(msg) => write!(f, "no such device: {msg}"),
            Self::OutOfRange(msg) => write!(f, "out of range: {msg}"),
            Self::RemoteIo(msg) => write!(f, "remote I/O error: {msg}"),
            Self::TimedOut => write!(f, "operation timed out"),
            Self::BrokenPipe => write!(f, "broken pipe"),
            Self::PermissionDenied => write!(f, "permission denied"),
            Self::Unsupported(msg) => write!(f, "unsupported: {msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for NetdError {}

impl From<std::io::Error> for NetdError {
    fn from(err: std::io::Error) -> Self {
        if let Some(raw) = err.raw_os_error() {
            Self::from_errno(raw)
        } else {
            Self::Io(err.to_string())
        }
    }
}

/// Convenience result alias for `netd` controller methods.
pub type NetdResult<T> = Result<T, NetdError>;

// ---------------------------------------------------------------------------
// NetID constants (INetd.aidl / NetworkController.h)
// ---------------------------------------------------------------------------

/// Unspecified network ID sentinel.
pub const NETID_UNSET: u32 = 0;
/// Start of OEM-allocated physical network ID range (inclusive).
pub const OEM_NETID_START: u32 = 1;
/// End of OEM-allocated physical network ID range (inclusive).
pub const OEM_NETID_END: u32 = 50;
/// Minimum OEM NetID (`NetworkController::MIN_OEM_ID`).
pub const MIN_OEM_ID: u32 = OEM_NETID_START;
/// Maximum OEM NetID (`NetworkController::MAX_OEM_ID`).
pub const MAX_OEM_ID: u32 = OEM_NETID_END;
/// Dummy network ID (`INetd::DUMMY_NET_ID`).
pub const DUMMY_NET_ID: u32 = 51;
/// Unreachable network ID (`INetd::UNREACHABLE_NET_ID`).
pub const UNREACHABLE_NET_ID: u32 = 52;
/// Local network ID (`INetd::LOCAL_NET_ID`).
pub const LOCAL_NET_ID: u32 = 99;
/// Minimum standard ConnectivityService-managed NetID.
pub const MIN_STANDARD_NET_ID: u32 = 100;
/// Maximum standard 16-bit NetID fitting in Fwmark.
pub const MAX_STANDARD_NET_ID: u32 = 0xFFFF;

/// Magic low 32 bits for `net_handle_t` (`kHandleMagic`).
pub const NET_HANDLE_MAGIC: u64 = 0xcafe_d00d;

/// Returns `true` if `net_id` is in the OEM range `[1..=50]`.
#[inline]
pub const fn is_oem_net_id(net_id: u32) -> bool {
    net_id >= MIN_OEM_ID && net_id <= MAX_OEM_ID
}

/// Converts a `net_id` to an Android `net_handle_t`.
#[inline]
pub const fn net_id_to_handle(net_id: u32) -> u64 {
    if net_id == NETID_UNSET {
        0
    } else {
        ((net_id as u64) << 32) | NET_HANDLE_MAGIC
    }
}

/// Extracts `net_id` from an Android `net_handle_t`, returning `0` if invalid/unspecified.
#[inline]
pub const fn net_handle_to_net_id(handle: u64) -> u32 {
    if handle != 0 && (handle & 0xFFFF_FFFF) != NET_HANDLE_MAGIC {
        return 0;
    }
    ((handle >> 32) & 0xFFFF_FFFF) as u32
}

// ---------------------------------------------------------------------------
// Android UID constants (android_filesystem_config.h / UidConstants.h)
// ---------------------------------------------------------------------------

pub const AID_ROOT: u32 = 0;
pub const AID_SYSTEM: u32 = 1000;
pub const AID_DNS: u32 = 1051;
pub const AID_NETWORK_STACK: u32 = 1073;
pub const AID_APP_START: u32 = 10000;
pub const AID_APP_END: u32 = 19999;
pub const AID_USER_OFFSET: u32 = 100000;
pub const INVALID_UID: u32 = u32::MAX;

// ---------------------------------------------------------------------------
// Connmark & Fwmark bitmasks (ConnmarkFlags.h / Fwmark.h / INetd.aidl)
// ---------------------------------------------------------------------------

/// Low 20 bits of connmark storing partial fwmark (netId, explicitlySelected,
/// protectedFromVpn, permission).
pub const CONNMARK_FWMARK_MASK: u32 = 0x000F_FFFF;
/// Connmark flag marking a connection resolved as accepted by `StrictController`.
pub const CONNMARK_STRICT_RESOLVED_ACCEPT: u32 = 0x0100_0000;
/// Connmark flag marking a connection resolved as rejected by `StrictController`.
pub const CONNMARK_STRICT_RESOLVED_REJECT: u32 = 0x0200_0000;

/// Fwmark mask for the 16-bit NetID field.
pub const FWMARK_NET_ID_MASK: u32 = 0x0000_FFFF;
/// Fwmark bit 20: `uidBillingDone` (`Fwmark::getUidBillingMask()`).
pub const FWMARK_UID_BILLING_MASK: u32 = 0x0010_0000;
/// Fwmark bit 31: `ingress_cpu_wakeup` (`Fwmark::getIngressCpuWakeupMask()`).
pub const FWMARK_INGRESS_CPU_WAKEUP_MASK: u32 = 0x8000_0000;
/// Packet mark identifying non-offloaded ingress 464xlat (clat) packets (`INetd::CLAT_MARK`).
pub const CLAT_MARK: u32 = 0xDEAD_C1A7;

/// Prefix for IPsec VTI interfaces used to avoid double-counting.
pub const IPSEC_IFACE_PREFIX: &str = "ipsec";

/// Connmark mangle chains initialized by `Controllers.cpp`.
pub const CONNMARK_MANGLE_INPUT: &str = "connmark_mangle_INPUT";
pub const CONNMARK_MANGLE_OUTPUT: &str = "connmark_mangle_OUTPUT";

/// Exact iptables-restore script from `Controllers.cpp::setupConnmarkIptablesHooks()`.
pub const CONNMARK_IPTABLES_SETUP_CMD: &str = concat!(
    "*mangle\n",
    "-A connmark_mangle_INPUT -m connmark --mark 0/0x000FFFFF ",
    "-j CONNMARK --save-mark --ctmask 0x000FFFFF --nfmask 0x000FFFFF\n",
    "-A connmark_mangle_OUTPUT -m connmark --mark 0/0x000FFFFF ",
    "-j CONNMARK --save-mark --ctmask 0x000FFFFF --nfmask 0x000FFFFF\n",
    "COMMIT\n",
);

// ---------------------------------------------------------------------------
// Top-level iptables child-chain hook ordering (Controllers.cpp)
// ---------------------------------------------------------------------------

pub const FILTER_INPUT_CHAINS: &[&str] = &["oem_in", "bw_INPUT", "fw_INPUT"];
pub const FILTER_FORWARD_CHAINS: &[&str] = &[
    "oem_fwd",
    "fw_FORWARD",
    "bw_FORWARD",
    "tetherctrl_FORWARD",
];
pub const FILTER_OUTPUT_CHAINS: &[&str] = &["oem_out", "fw_OUTPUT", "st_OUTPUT", "bw_OUTPUT"];
pub const RAW_PREROUTING_CHAINS: &[&str] = &[
    "idletimer_raw_PREROUTING",
    "bw_raw_PREROUTING",
    "tetherctrl_raw_PREROUTING",
];
pub const MANGLE_POSTROUTING_CHAINS: &[&str] = &[
    "oem_mangle_post",
    "bw_mangle_POSTROUTING",
    "idletimer_mangle_POSTROUTING",
];
pub const MANGLE_INPUT_CHAINS: &[&str] = &[
    CONNMARK_MANGLE_INPUT,
    "wakeupctrl_mangle_INPUT",
    "routectrl_mangle_INPUT",
];
pub const MANGLE_FORWARD_CHAINS: &[&str] = &["tetherctrl_mangle_FORWARD"];
pub const MANGLE_OUTPUT_CHAINS: &[&str] = &[CONNMARK_MANGLE_OUTPUT];
pub const NAT_PREROUTING_CHAINS: &[&str] = &["oem_nat_pre"];
pub const NAT_POSTROUTING_CHAINS: &[&str] = &["tetherctrl_nat_POSTROUTING"];

// ---------------------------------------------------------------------------
// IptablesTarget
// ---------------------------------------------------------------------------

/// Target iptables binary set (`NetdConstants.h::IptablesTarget`).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IptablesTarget {
    V4 = 0,
    V6 = 1,
    V4V6 = 2,
}

// ---------------------------------------------------------------------------
// Firewall enums (NetdConstants.h / INetd.aidl / ConnectivityManager.java)
// ---------------------------------------------------------------------------

/// Firewall default policy mode (`INetd::FIREWALL_ALLOWLIST` / `FIREWALL_DENYLIST`).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FirewallType {
    /// Denies all traffic by default; UIDs/interfaces must be explicitly allowed.
    Allowlist = 0,
    /// Allows all traffic by default; UIDs/interfaces must be explicitly denied.
    Denylist = 1,
}

impl FirewallType {
    #[inline]
    pub const fn from_i32(val: i32) -> Option<Self> {
        match val {
            0 => Some(Self::Allowlist),
            1 => Some(Self::Denylist),
            _ => None,
        }
    }
}

/// Firewall per-UID or per-interface rule action (`INetd::FIREWALL_RULE_*`).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FirewallRule {
    Allow = 1,
    Deny = 2,
}

impl FirewallRule {
    #[inline]
    pub const fn from_i32(val: i32) -> Option<Self> {
        match val {
            1 => Some(Self::Allow),
            2 => Some(Self::Deny),
            _ => None,
        }
    }
}

/// Firewall child chain identifier (`INetd::FIREWALL_CHAIN_*` & Android 17 `ConnectivityManager`).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChildChain {
    None = 0,
    Dozable = 1,
    Standby = 2,
    Powersave = 3,
    Restricted = 4,
    LowPowerStandby = 5,
    Background = 6,
    OemDeny1 = 7,
    OemDeny2 = 8,
    OemDeny3 = 9,
}

impl ChildChain {
    /// All named child chains (excluding `None`).
    pub const ALL_NAMED: &'static [ChildChain] = &[
        ChildChain::Dozable,
        ChildChain::Standby,
        ChildChain::Powersave,
        ChildChain::Restricted,
        ChildChain::LowPowerStandby,
        ChildChain::Background,
        ChildChain::OemDeny1,
        ChildChain::OemDeny2,
        ChildChain::OemDeny3,
    ];

    #[inline]
    pub const fn from_i32(val: i32) -> Option<Self> {
        match val {
            0 => Some(Self::None),
            1 => Some(Self::Dozable),
            2 => Some(Self::Standby),
            3 => Some(Self::Powersave),
            4 => Some(Self::Restricted),
            5 => Some(Self::LowPowerStandby),
            6 => Some(Self::Background),
            7 => Some(Self::OemDeny1),
            8 => Some(Self::OemDeny2),
            9 => Some(Self::OemDeny3),
            _ => None,
        }
    }

    /// Returns the iptables chain name for this child chain, or `None` for `ChildChain::None`.
    #[inline]
    pub const fn chain_name(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Dozable => Some("fw_dozable"),
            Self::Standby => Some("fw_standby"),
            Self::Powersave => Some("fw_powersave"),
            Self::Restricted => Some("fw_restricted"),
            Self::LowPowerStandby => Some("fw_low_power_standby"),
            Self::Background => Some("fw_background"),
            Self::OemDeny1 => Some("fw_oem_deny_1"),
            Self::OemDeny2 => Some("fw_oem_deny_2"),
            Self::OemDeny3 => Some("fw_oem_deny_3"),
        }
    }

    /// Parses a known iptables child chain name back into a [`ChildChain`].
    pub fn from_chain_name(name: &str) -> Option<Self> {
        match name {
            "fw_dozable" | "dozable" => Some(Self::Dozable),
            "fw_standby" | "standby" => Some(Self::Standby),
            "fw_powersave" | "powersave" => Some(Self::Powersave),
            "fw_restricted" | "restricted" => Some(Self::Restricted),
            "fw_low_power_standby" | "low_power_standby" => Some(Self::LowPowerStandby),
            "fw_background" | "background" => Some(Self::Background),
            "fw_oem_deny_1" | "oem_deny_1" => Some(Self::OemDeny1),
            "fw_oem_deny_2" | "oem_deny_2" => Some(Self::OemDeny2),
            "fw_oem_deny_3" | "oem_deny_3" => Some(Self::OemDeny3),
            _ => None,
        }
    }

    /// Returns `true` if this child chain operates in allowlist mode (default deny),
    /// or `false` if it operates in denylist mode (default allow).
    #[inline]
    pub const fn is_allowlist(self) -> bool {
        match self {
            Self::Dozable
            | Self::Powersave
            | Self::Restricted
            | Self::LowPowerStandby
            | Self::Background => true,
            Self::None
            | Self::Standby
            | Self::OemDeny1
            | Self::OemDeny2
            | Self::OemDeny3 => false,
        }
    }
}

// ---------------------------------------------------------------------------
// Permission bitflags (include/Permission.h)
// ---------------------------------------------------------------------------

/// Network access permission bitflags (`Permission.h`).
///
/// `PERMISSION_SYSTEM` (0x3) is a superset of `PERMISSION_NETWORK` (0x1).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Permission(u32);

impl Permission {
    pub const NONE: Self = Self(0x0);
    pub const NETWORK: Self = Self(0x1);
    /// Includes `NETWORK` (`0x3 = 0x1 | 0x2`).
    pub const SYSTEM: Self = Self(0x3);
    const ALL_BITS: u32 = 0x3;

    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL_BITS)
    }

    #[inline]
    pub const fn from_bits(bits: u32) -> Option<Self> {
        match bits {
            0x0 => Some(Self::NONE),
            0x1 => Some(Self::NETWORK),
            0x3 => Some(Self::SYSTEM),
            _ => None,
        }
    }

    /// Returns `true` if `self` holds all permission bits required by `required`.
    #[inline]
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    #[inline]
    pub const fn name(self) -> &'static str {
        match self.0 {
            0x0 => "NONE",
            0x1 => "NETWORK",
            0x3 => "SYSTEM",
            _ => "UNKNOWN",
        }
    }
}

impl BitOr for Permission {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self((self.0 | rhs.0) & Self::ALL_BITS)
    }
}

impl BitOrAssign for Permission {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 = (self.0 | rhs.0) & Self::ALL_BITS;
    }
}

impl BitAnd for Permission {
    type Output = Self;
    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for Permission {
    #[inline]
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netid_and_handle_roundtrip() {
        assert!(is_oem_net_id(OEM_NETID_START));
        assert!(is_oem_net_id(OEM_NETID_END));
        assert!(!is_oem_net_id(NETID_UNSET));
        assert!(!is_oem_net_id(DUMMY_NET_ID));
        assert_eq!(net_id_to_handle(0), 0);
        let h = net_id_to_handle(100);
        assert_eq!(net_handle_to_net_id(h), 100);
        assert_eq!(net_handle_to_net_id(0x1234_5678), 0);
    }

    #[test]
    fn permission_hierarchy() {
        assert!(Permission::SYSTEM.contains(Permission::NETWORK));
        assert!(Permission::SYSTEM.contains(Permission::NONE));
        assert!(!Permission::NETWORK.contains(Permission::SYSTEM));
        assert_eq!(Permission::NETWORK | Permission::SYSTEM, Permission::SYSTEM);
    }

    #[test]
    fn child_chain_properties() {
        assert!(ChildChain::Dozable.is_allowlist());
        assert!(ChildChain::LowPowerStandby.is_allowlist());
        assert!(!ChildChain::Standby.is_allowlist());
        assert!(!ChildChain::OemDeny1.is_allowlist());
        assert_eq!(ChildChain::OemDeny3.chain_name(), Some("fw_oem_deny_3"));
        assert_eq!(
            ChildChain::from_chain_name("fw_low_power_standby"),
            Some(ChildChain::LowPowerStandby)
        );
    }
}
