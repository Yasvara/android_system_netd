// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Pure Rust `NetworkController` and network model (`PhysicalNetwork`,
//! `VirtualNetwork`, `LocalNetwork`, `DummyNetwork`, `UnreachableNetwork`)
//! for Android 17 `netd`.
//!
//! Zero external crate dependencies (`std` + raw POSIX FFI only).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{c_char, c_uint, CStr};
use std::fmt::Write as _;
use std::sync::{Arc, RwLock};

use crate::fwmark_bits::{fwmark_encode, FwmarkFields};
use crate::uid_ranges::{has_uid, overlaps_self, UidRange, INVALID_UID};

// ---------------------------------------------------------------------------
// POSIX errno constants (Linux / Bionic aarch64)
// ---------------------------------------------------------------------------

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const ESRCH: i32 = 3;
pub const EACCES: i32 = 13;
pub const EBUSY: i32 = 16;
pub const EEXIST: i32 = 17;
pub const ENODEV: i32 = 19;
pub const EINVAL: i32 = 22;
pub const ENONET: i32 = 64;
pub const EREMOTEIO: i32 = 121;

// ---------------------------------------------------------------------------
// NetId, UID, and Sub-priority Constants
// ---------------------------------------------------------------------------

pub const NETID_UNSET: u32 = 0;
pub const MARK_UNSET: u32 = 0;
pub const NETWORK_UNSPECIFIED: u64 = 0;

pub const MIN_OEM_ID: u32 = 1;
pub const MAX_OEM_ID: u32 = 50;
pub const DUMMY_NET_ID: u32 = 51;
pub const UNREACHABLE_NET_ID: u32 = 52;
pub const LOCAL_NET_ID: u32 = 99;
pub const MIN_NET_ID: u32 = 100;
pub const MAX_NET_ID: u32 = 65535;

pub const SUB_PRIORITY_HIGHEST: i32 = 0;
pub const SUB_PRIORITY_LOWEST: i32 = 998;
pub const SUB_PRIORITY_NO_DEFAULT: i32 = 999;

pub const FIRST_APPLICATION_UID: u32 = 10000;
pub const AID_VPN: u32 = 1016;

pub const HANDLE_MAGIC: u32 = 0xcafe_d00d;

pub const DUMMY_INTERFACE_NAME: &str = "dummy0";

const IFNAMSIZ: usize = 16;

extern "C" {
    fn if_indextoname(ifindex: c_uint, ifname: *mut c_char) -> *mut c_char;
    fn if_nametoindex(ifname: *const c_char) -> c_uint;
}

// ---------------------------------------------------------------------------
// Handle <-> NetId conversion
// ---------------------------------------------------------------------------

#[inline]
pub const fn is_oem_net_id(net_id: u32) -> bool {
    net_id >= MIN_OEM_ID && net_id <= MAX_OEM_ID
}

#[inline]
pub const fn is_standard_net_id(net_id: u32) -> bool {
    net_id >= MIN_NET_ID && net_id <= MAX_NET_ID
}

#[inline]
pub const fn net_handle_to_net_id(from_net_handle: u64) -> u32 {
    if from_net_handle != NETWORK_UNSPECIFIED && (from_net_handle as u32) != HANDLE_MAGIC {
        return 0;
    }
    (from_net_handle >> 32) as u32
}

#[inline]
pub const fn net_id_to_net_handle(from_net_id: u32) -> u64 {
    if from_net_id == 0 {
        return NETWORK_UNSPECIFIED;
    }
    ((from_net_id as u64) << 32) | (HANDLE_MAGIC as u64)
}

// ---------------------------------------------------------------------------
// Permission & VPN Type
// ---------------------------------------------------------------------------

/// Network permission bitmask matching `Permission.h`.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Permission(pub u8);

impl Permission {
    pub const NONE: Self = Self(0x0);
    pub const NETWORK: Self = Self(0x1);
    /// `PERMISSION_SYSTEM` includes `PERMISSION_NETWORK` (`0x3`).
    pub const SYSTEM: Self = Self(0x3);

    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & 0x3)
    }

    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[inline]
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self((self.0 | other.0) & 0x3)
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

/// Matching `android::net::NativeVpnType`.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NativeVpnType {
    Service = 1,
    Platform = 2,
    Legacy = 3,
    Oem = 4,
    OemLegacy = 5,
}

impl NativeVpnType {
    pub const fn from_i32(v: i32) -> Option<Self> {
        match v {
            1 => Some(Self::Service),
            2 => Some(Self::Platform),
            3 => Some(Self::Legacy),
            4 => Some(Self::Oem),
            5 => Some(Self::OemLegacy),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteOperation {
    Add,
    Update,
    Remove,
}

/// Binary-compatible with Bionic `struct android_net_context`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AndroidNetContext {
    pub app_netid: u32,
    pub app_mark: u32,
    pub dns_netid: u32,
    pub dns_mark: u32,
    pub uid: u32,
}

// ---------------------------------------------------------------------------
// UidRangeSet
// ---------------------------------------------------------------------------

/// Sorted collection of inclusive `[start, stop]` UID ranges.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UidRangeSet {
    ranges: Vec<UidRange>,
}

impl UidRangeSet {
    pub fn new(mut ranges: Vec<UidRange>) -> Self {
        ranges.sort_unstable_by_key(|r| (r.start, r.stop));
        Self { ranges }
    }

    #[inline]
    pub fn as_slice(&self) -> &[UidRange] {
        &self.ranges
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    #[inline]
    pub fn has_uid(&self, uid: u32) -> bool {
        has_uid(&self.ranges, uid)
    }

    #[inline]
    pub fn overlaps_self(&self) -> bool {
        overlaps_self(&self.ranges)
    }

    pub fn add(&mut self, other: &Self) {
        if other.ranges.is_empty() {
            return;
        }
        self.ranges.extend_from_slice(&other.ranges);
        self.ranges.sort_unstable_by_key(|r| (r.start, r.stop));
    }

    pub fn remove(&mut self, other: &Self) {
        if other.ranges.is_empty() || self.ranges.is_empty() {
            return;
        }
        // Match AOSP UidRanges::remove exact range removal semantics.
        for target in &other.ranges {
            if let Some(pos) = self.ranges.iter().position(|r| r == target) {
                self.ranges.remove(pos);
            }
        }
    }

    pub fn to_display_string(&self) -> String {
        let mut out = String::new();
        for (i, r) in self.ranges.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            if r.start == r.stop {
                let _ = write!(out, "{}", r.start);
            } else {
                let _ = write!(out, "{}-{}", r.start, r.stop);
            }
        }
        out
    }
}

pub type UidRangeMap = BTreeMap<i32, UidRangeSet>;

// ---------------------------------------------------------------------------
// Route & Subsystem Delegate Hook
// ---------------------------------------------------------------------------

/// Hook interface connecting `NetworkController` to routing rules, socket
/// destruction, DNS resolver checks, and `TcpSocketMonitor` polling control.
pub trait NetworkDelegate: Send + Sync {
    fn add_interface_to_physical_network(
        &self,
        _net_id: u32,
        _iface: &str,
        _permission: Permission,
        _uid_ranges: &UidRangeMap,
        _is_local: bool,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn remove_interface_from_physical_network(
        &self,
        _net_id: u32,
        _iface: &str,
        _permission: Permission,
        _uid_ranges: &UidRangeMap,
        _is_local: bool,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn add_interface_to_default_network(
        &self,
        _iface: &str,
        _permission: Permission,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn remove_interface_from_default_network(
        &self,
        _iface: &str,
        _permission: Permission,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn add_virtual_network_fallthrough(
        &self,
        _vpn_net_id: u32,
        _physical_iface: &str,
        _permission: Permission,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn remove_virtual_network_fallthrough(
        &self,
        _vpn_net_id: u32,
        _physical_iface: &str,
        _permission: Permission,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn modify_physical_network_permission(
        &self,
        _net_id: u32,
        _iface: &str,
        _old_permission: Permission,
        _new_permission: Permission,
        _is_local: bool,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn add_interface_to_virtual_network(
        &self,
        _net_id: u32,
        _iface: &str,
        _secure: bool,
        _uid_ranges: &UidRangeMap,
        _exclude_local_routes: bool,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn remove_interface_from_virtual_network(
        &self,
        _net_id: u32,
        _iface: &str,
        _secure: bool,
        _uid_ranges: &UidRangeMap,
        _exclude_local_routes: bool,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn add_interface_to_local_network(&self, _net_id: u32, _iface: &str) -> Result<(), i32> {
        Ok(())
    }

    fn remove_interface_from_local_network(&self, _net_id: u32, _iface: &str) -> Result<(), i32> {
        Ok(())
    }

    fn add_users_to_physical_network(
        &self,
        _net_id: u32,
        _iface: &str,
        _sub_priority: i32,
        _uid_ranges: &UidRangeSet,
        _is_local: bool,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn remove_users_from_physical_network(
        &self,
        _net_id: u32,
        _iface: &str,
        _sub_priority: i32,
        _uid_ranges: &UidRangeSet,
        _is_local: bool,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn add_users_to_virtual_network(
        &self,
        _net_id: u32,
        _iface: &str,
        _secure: bool,
        _sub_priority: i32,
        _uid_ranges: &UidRangeSet,
        _exclude_local_routes: bool,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn remove_users_from_virtual_network(
        &self,
        _net_id: u32,
        _iface: &str,
        _secure: bool,
        _sub_priority: i32,
        _uid_ranges: &UidRangeSet,
        _exclude_local_routes: bool,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn add_users_to_unreachable_network(
        &self,
        _net_id: u32,
        _sub_priority: i32,
        _uid_ranges: &UidRangeSet,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn remove_users_from_unreachable_network(
        &self,
        _net_id: u32,
        _sub_priority: i32,
        _uid_ranges: &UidRangeSet,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn destroy_sockets_lacking_permission(
        &self,
        _net_id: u32,
        _permission: Permission,
    ) -> Result<(), i32> {
        Ok(())
    }

    fn invalidate_route_cache(&self, _iface: &str) {}

    fn get_ifindex(&self, iface: &str) -> u32 {
        if iface.is_empty() || iface.len() >= IFNAMSIZ || iface.as_bytes().contains(&0) {
            return 0;
        }
        let mut buf = [0u8; IFNAMSIZ];
        buf[..iface.len()].copy_from_slice(iface.as_bytes());
        unsafe { if_nametoindex(buf.as_ptr() as *const c_char) }
    }

    fn ifindex_to_name(&self, ifindex: u32) -> Option<String> {
        if ifindex == 0 {
            return None;
        }
        let mut buf = [0u8; IFNAMSIZ];
        let ptr = unsafe { if_indextoname(ifindex, buf.as_mut_ptr() as *mut c_char) };
        if ptr.is_null() {
            return None;
        }
        let cstr = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) };
        cstr.to_str().ok().map(|s| s.to_owned())
    }

    fn has_nameservers(&self, _net_id: u32) -> bool {
        true
    }

    fn on_tcp_monitor_polling_changed(&self, _should_poll: bool) {}
}

#[derive(Debug, Default)]
pub struct NoopNetworkDelegate;

impl NetworkDelegate for NoopNetworkDelegate {}

// ---------------------------------------------------------------------------
// Network Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct NetworkBase {
    pub net_id: u32,
    pub interfaces: BTreeSet<String>,
    pub uid_range_map: UidRangeMap,
    pub secure: bool,
    pub allowed_uids: Option<UidRangeSet>,
}

impl NetworkBase {
    pub fn new(net_id: u32, secure: bool) -> Self {
        Self {
            net_id,
            interfaces: BTreeSet::new(),
            uid_range_map: BTreeMap::new(),
            secure,
            allowed_uids: None,
        }
    }

    pub fn has_interface(&self, iface: &str) -> bool {
        self.interfaces.contains(iface)
    }

    /// Returns the highest priority (lowest integer value) matching `uid`.
    pub fn applies_to_user(&self, uid: u32) -> Option<i32> {
        for (&priority, ranges) in &self.uid_range_map {
            if ranges.has_uid(uid) {
                return Some(priority);
            }
        }
        None
    }

    pub fn add_to_uid_range_map(&mut self, uid_ranges: &UidRangeSet, sub_priority: i32) {
        self.uid_range_map
            .entry(sub_priority)
            .and_modify(|existing| existing.add(uid_ranges))
            .or_insert_with(|| uid_ranges.clone());
    }

    pub fn remove_from_uid_range_map(&mut self, uid_ranges: &UidRangeSet, sub_priority: i32) {
        if let Some(existing) = self.uid_range_map.get_mut(&sub_priority) {
            existing.remove(uid_ranges);
            if existing.is_empty() {
                self.uid_range_map.remove(&sub_priority);
            }
        }
    }

    pub fn clear_allowed_uids(&mut self) {
        self.allowed_uids = None;
    }

    pub fn set_allowed_uids(&mut self, uid_ranges: UidRangeSet) {
        self.allowed_uids = Some(uid_ranges);
    }

    pub fn is_uid_allowed(&self, uid: u32) -> bool {
        match &self.allowed_uids {
            None => true,
            Some(ranges) => ranges.has_uid(uid),
        }
    }

    pub fn uid_ranges_to_string(&self) -> String {
        if self.uid_range_map.is_empty() {
            return String::new();
        }
        let mut out = String::new();
        for (i, (prio, ranges)) in self.uid_range_map.iter().enumerate() {
            if i > 0 {
                out.push_str("; ");
            }
            let _ = write!(out, "prio {} {}", prio, ranges.to_display_string());
        }
        out
    }

    pub fn allowed_uids_to_string(&self) -> String {
        match &self.allowed_uids {
            None => "unrestricted".to_owned(),
            Some(ranges) => ranges.to_display_string(),
        }
    }

    pub fn format_summary(&self, type_str: &str) -> String {
        let mut out = format!("{} {}", self.net_id, type_str);
        if !self.interfaces.is_empty() {
            out.push(' ');
            for (i, iface) in self.interfaces.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(iface);
            }
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct PhysicalNetwork {
    pub base: NetworkBase,
    pub permission: Permission,
    pub is_default: bool,
    pub is_local_network: bool,
}

impl PhysicalNetwork {
    pub fn new(net_id: u32, is_local_network: bool) -> Self {
        Self {
            base: NetworkBase::new(net_id, false),
            permission: Permission::NONE,
            is_default: false,
            is_local_network,
        }
    }

    #[inline]
    pub const fn is_valid_sub_priority(priority: i32) -> bool {
        (priority >= SUB_PRIORITY_HIGHEST && priority <= SUB_PRIORITY_LOWEST)
            || priority == SUB_PRIORITY_NO_DEFAULT
    }
}

#[derive(Debug, Clone)]
pub struct VirtualNetwork {
    pub base: NetworkBase,
    pub vpn_type: NativeVpnType,
    pub exclude_local_routes: bool,
}

impl VirtualNetwork {
    pub fn new(
        net_id: u32,
        secure: bool,
        vpn_type: NativeVpnType,
        exclude_local_routes: bool,
    ) -> Self {
        Self {
            base: NetworkBase::new(net_id, secure),
            vpn_type,
            exclude_local_routes,
        }
    }

    #[inline]
    pub const fn is_valid_sub_priority(priority: i32) -> bool {
        priority == SUB_PRIORITY_HIGHEST
    }
}

#[derive(Debug, Clone)]
pub struct LocalNetwork {
    pub base: NetworkBase,
}

impl LocalNetwork {
    pub fn new(net_id: u32) -> Self {
        Self {
            base: NetworkBase::new(net_id, false),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DummyNetwork {
    pub base: NetworkBase,
}

impl DummyNetwork {
    pub fn new(net_id: u32) -> Self {
        let mut base = NetworkBase::new(net_id, false);
        base.interfaces.insert(DUMMY_INTERFACE_NAME.to_owned());
        Self { base }
    }
}

#[derive(Debug, Clone)]
pub struct UnreachableNetwork {
    pub base: NetworkBase,
}

impl UnreachableNetwork {
    pub fn new(net_id: u32) -> Self {
        Self {
            base: NetworkBase::new(net_id, false),
        }
    }

    #[inline]
    pub const fn is_valid_sub_priority(priority: i32) -> bool {
        priority >= SUB_PRIORITY_HIGHEST && priority <= SUB_PRIORITY_LOWEST
    }
}

#[derive(Debug, Clone)]
pub enum Network {
    Physical(PhysicalNetwork),
    Virtual(VirtualNetwork),
    Local(LocalNetwork),
    Dummy(DummyNetwork),
    Unreachable(UnreachableNetwork),
}

impl Network {
    pub fn base(&self) -> &NetworkBase {
        match self {
            Self::Physical(n) => &n.base,
            Self::Virtual(n) => &n.base,
            Self::Local(n) => &n.base,
            Self::Dummy(n) => &n.base,
            Self::Unreachable(n) => &n.base,
        }
    }

    pub fn base_mut(&mut self) -> &mut NetworkBase {
        match self {
            Self::Physical(n) => &mut n.base,
            Self::Virtual(n) => &mut n.base,
            Self::Local(n) => &mut n.base,
            Self::Dummy(n) => &mut n.base,
            Self::Unreachable(n) => &mut n.base,
        }
    }

    pub const fn type_string(&self) -> &'static str {
        match self {
            Self::Physical(_) => "PHYSICAL",
            Self::Virtual(_) => "VIRTUAL",
            Self::Local(_) => "LOCAL",
            Self::Dummy(_) => "DUMMY",
            Self::Unreachable(_) => "UNREACHABLE",
        }
    }

    #[inline]
    pub fn net_id(&self) -> u32 {
        self.base().net_id
    }

    #[inline]
    pub fn permission(&self) -> Permission {
        match self {
            Self::Physical(n) => n.permission,
            Self::Virtual(_) | Self::Local(_) | Self::Dummy(_) | Self::Unreachable(_) => {
                Permission::SYSTEM
            }
        }
    }

    #[inline]
    pub fn is_physical(&self) -> bool {
        matches!(self, Self::Physical(_))
    }

    #[inline]
    pub fn is_virtual(&self) -> bool {
        matches!(self, Self::Virtual(_))
    }

    #[inline]
    pub fn is_unreachable(&self) -> bool {
        matches!(self, Self::Unreachable(_))
    }

    #[inline]
    pub fn is_secure(&self) -> bool {
        self.base().secure
    }

    #[inline]
    pub fn can_add_users(&self) -> bool {
        matches!(
            self,
            Self::Physical(_) | Self::Virtual(_) | Self::Unreachable(_)
        )
    }

    #[inline]
    pub fn is_valid_sub_priority(&self, priority: i32) -> bool {
        match self {
            Self::Physical(_) => PhysicalNetwork::is_valid_sub_priority(priority),
            Self::Virtual(_) => VirtualNetwork::is_valid_sub_priority(priority),
            Self::Unreachable(_) => UnreachableNetwork::is_valid_sub_priority(priority),
            Self::Local(_) | Self::Dummy(_) => false,
        }
    }
}

// ---------------------------------------------------------------------------
// NetworkController
// ---------------------------------------------------------------------------

struct NetworkControllerState {
    default_net_id: u32,
    networks: BTreeMap<u32, Network>,
    users: BTreeMap<u32, Permission>,
    protectable_users: BTreeSet<(u32, u32)>,
    ifindex_to_last_net_id: HashMap<u32, u32>,
    address_to_ifindices: HashMap<String, HashSet<u32>>,
}

impl NetworkControllerState {
    fn new() -> Self {
        let mut networks = BTreeMap::new();
        networks.insert(LOCAL_NET_ID, Network::Local(LocalNetwork::new(LOCAL_NET_ID)));
        networks.insert(DUMMY_NET_ID, Network::Dummy(DummyNetwork::new(DUMMY_NET_ID)));
        networks.insert(
            UNREACHABLE_NET_ID,
            Network::Unreachable(UnreachableNetwork::new(UNREACHABLE_NET_ID)),
        );

        let mut protectable_users = BTreeSet::new();
        protectable_users.insert((AID_VPN, NETID_UNSET));

        Self {
            default_net_id: NETID_UNSET,
            networks,
            users: BTreeMap::new(),
            protectable_users,
            ifindex_to_last_net_id: HashMap::new(),
            address_to_ifindices: HashMap::new(),
        }
    }

    fn get_permission_for_user(&self, uid: u32) -> Permission {
        if let Some(&perm) = self.users.get(&uid) {
            return perm;
        }
        if uid < FIRST_APPLICATION_UID {
            Permission::SYSTEM
        } else {
            Permission::NONE
        }
    }

    fn is_protectable(&self, uid: u32, net_id: u32) -> bool {
        self.protectable_users.contains(&(uid, NETID_UNSET))
            || self.protectable_users.contains(&(uid, net_id))
    }

    fn can_protect(&self, uid: u32, net_id: u32) -> bool {
        if self.get_permission_for_user(uid).contains(Permission::SYSTEM) {
            return true;
        }
        self.is_protectable(uid, net_id)
    }

    fn is_virtual_network(&self, net_id: u32) -> bool {
        self.networks
            .get(&net_id)
            .map(Network::is_virtual)
            .unwrap_or(false)
    }

    fn get_virtual_network_for_user(&self, uid: u32) -> Option<&VirtualNetwork> {
        for net in self.networks.values() {
            if let Network::Virtual(vpn) = net {
                if vpn.base.applies_to_user(uid).is_some() {
                    return Some(vpn);
                }
            }
        }
        None
    }

    fn get_physical_or_unreachable_for_user(&self, uid: u32) -> Option<&Network> {
        let mut best: Option<&Network> = None;
        let mut best_sub_priority = SUB_PRIORITY_NO_DEFAULT;
        for net in self.networks.values() {
            if !net.is_physical() && !net.is_unreachable() {
                continue;
            }
            let Some(sub_priority) = net.base().applies_to_user(uid) else {
                continue;
            };
            if sub_priority == SUB_PRIORITY_NO_DEFAULT {
                continue;
            }
            if sub_priority < best_sub_priority {
                best = Some(net);
                best_sub_priority = sub_priority;
            }
        }
        best
    }

    fn get_network_for_connect(&self, uid: u32) -> u32 {
        if let Some(net) = self.get_physical_or_unreachable_for_user(uid) {
            return net.net_id();
        }
        self.default_net_id
    }

    fn get_network_for_interface(&self, iface: &str) -> u32 {
        for (&net_id, net) in &self.networks {
            if net.base().has_interface(iface) {
                return net_id;
            }
        }
        NETID_UNSET
    }

    fn check_user_network_access(&self, uid: u32, net_id: u32) -> Result<(), i32> {
        let network = self.networks.get(&net_id).ok_or(-ENONET)?;

        if uid == INVALID_UID {
            return Err(-EREMOTEIO);
        }
        let user_perm = self.get_permission_for_user(uid);
        if user_perm.contains(Permission::SYSTEM) {
            return Ok(());
        }
        if network.is_virtual() {
            return if network.base().applies_to_user(uid).is_some() {
                Ok(())
            } else {
                Err(-EPERM)
            };
        }
        if let Some(vpn) = self.get_virtual_network_for_user(uid) {
            if vpn.base.secure && !self.is_protectable(uid, net_id) {
                return Err(-EPERM);
            }
        }
        if network.is_physical() && network.base().applies_to_user(uid).is_some() {
            return Ok(());
        }
        if network.is_unreachable() {
            return if network.base().applies_to_user(uid).is_some() {
                Ok(())
            } else {
                Err(-EPERM)
            };
        }
        if !network.base().is_uid_allowed(uid) {
            return Err(-EACCES);
        }
        let net_perm = network.permission();
        if user_perm.contains(net_perm) {
            Ok(())
        } else {
            Err(-EACCES)
        }
    }

    fn get_network_for_dns(
        &self,
        net_id: &mut u32,
        uid: u32,
        delegate: &dyn NetworkDelegate,
    ) -> u32 {
        let mut fwmark = FwmarkFields {
            net_id: 0,
            explicitly_selected: 0,
            protected_from_vpn: 1,
            permission: Permission::SYSTEM.bits(),
            uid_billing_done: 0,
            _pad: 0,
        };

        let default_net_id = self
            .get_physical_or_unreachable_for_user(uid)
            .map(Network::net_id)
            .unwrap_or(self.default_net_id);

        if *net_id == NETID_UNSET && self.get_virtual_network_for_user(uid).is_none() {
            *net_id = default_net_id;
            fwmark.net_id = *net_id as u16;
            fwmark.explicitly_selected = 1;
            return fwmark_encode(fwmark);
        }

        if self.check_user_network_access(uid, *net_id).is_ok() {
            fwmark.explicitly_selected = 1;
            if let Some(net) = self.networks.get(net_id) {
                if net.is_virtual() && !delegate.has_nameservers(*net_id) {
                    *net_id = default_net_id;
                }
            }
        } else if let Some(vpn) = self.get_virtual_network_for_user(uid) {
            if delegate.has_nameservers(vpn.base.net_id) {
                fwmark.explicitly_selected = 1;
                *net_id = vpn.base.net_id;
            } else {
                *net_id = default_net_id;
            }
        } else {
            *net_id = default_net_id;
        }

        fwmark.net_id = *net_id as u16;
        fwmark_encode(fwmark)
    }

    fn virtual_net_ids(&self) -> Vec<u32> {
        self.networks
            .iter()
            .filter_map(|(&id, n)| if n.is_virtual() { Some(id) } else { None })
            .collect()
    }

    fn has_standard_physical_network(&self) -> bool {
        self.networks
            .iter()
            .any(|(&id, n)| n.is_physical() && id >= MIN_NET_ID)
    }

    fn add_fallthrough_for_iface(
        &self,
        delegate: &dyn NetworkDelegate,
        iface: &str,
        permission: Permission,
    ) -> Result<(), i32> {
        for vpn_id in self.virtual_net_ids() {
            delegate.add_virtual_network_fallthrough(vpn_id, iface, permission)?;
        }
        Ok(())
    }

    fn remove_fallthrough_for_iface(
        &self,
        delegate: &dyn NetworkDelegate,
        iface: &str,
        permission: Permission,
    ) -> Result<(), i32> {
        for vpn_id in self.virtual_net_ids() {
            delegate.remove_virtual_network_fallthrough(vpn_id, iface, permission)?;
        }
        Ok(())
    }

    fn modify_fallthrough_for_vpn(
        &self,
        delegate: &dyn NetworkDelegate,
        vpn_net_id: u32,
        add: bool,
    ) -> Result<(), i32> {
        if self.default_net_id == NETID_UNSET {
            return Ok(());
        }
        let default_net = self.networks.get(&self.default_net_id).ok_or(-ESRCH)?;
        let Network::Physical(phys) = default_net else {
            return Err(-EINVAL);
        };
        for iface in &phys.base.interfaces {
            if add {
                delegate.add_virtual_network_fallthrough(vpn_net_id, iface, phys.permission)?;
            } else {
                delegate.remove_virtual_network_fallthrough(vpn_net_id, iface, phys.permission)?;
            }
        }
        Ok(())
    }

    fn add_iface_to_default(
        &self,
        delegate: &dyn NetworkDelegate,
        iface: &str,
        permission: Permission,
    ) -> Result<(), i32> {
        delegate.add_interface_to_default_network(iface, permission)?;
        if let Err(err) = self.add_fallthrough_for_iface(delegate, iface, permission) {
            let _ = delegate.remove_interface_from_default_network(iface, permission);
            return Err(err);
        }
        Ok(())
    }

    fn remove_iface_from_default(
        &self,
        delegate: &dyn NetworkDelegate,
        iface: &str,
        permission: Permission,
    ) -> Result<(), i32> {
        delegate.remove_interface_from_default_network(iface, permission)?;
        self.remove_fallthrough_for_iface(delegate, iface, permission)
    }

    fn create_physical_locked(
        &mut self,
        delegate: &dyn NetworkDelegate,
        net_id: u32,
        permission: Permission,
        local: bool,
    ) -> Result<(), i32> {
        if !(is_standard_net_id(net_id) || is_oem_net_id(net_id)) {
            return Err(-EINVAL);
        }
        if self.networks.contains_key(&net_id) {
            return Err(-EEXIST);
        }
        let mut phys = PhysicalNetwork::new(net_id, local);
        phys.permission = permission;
        self.networks.insert(net_id, Network::Physical(phys));
        delegate.on_tcp_monitor_polling_changed(self.has_standard_physical_network());
        Ok(())
    }
}

/// Thread-safe Android 17 `NetworkController`.
pub struct NetworkController {
    state: RwLock<NetworkControllerState>,
    delegate: Arc<dyn NetworkDelegate>,
}

impl Default for NetworkController {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkController {
    pub fn new() -> Self {
        Self::with_delegate(Arc::new(NoopNetworkDelegate))
    }

    pub fn with_delegate(delegate: Arc<dyn NetworkDelegate>) -> Self {
        Self {
            state: RwLock::new(NetworkControllerState::new()),
            delegate,
        }
    }

    pub fn get_default_network(&self) -> u32 {
        self.state.read().unwrap().default_net_id
    }

    pub fn set_default_network(&self, net_id: u32) -> Result<(), i32> {
        let mut st = self.state.write().unwrap();
        if net_id == st.default_net_id {
            return Ok(());
        }

        if net_id != NETID_UNSET {
            let (ifaces, perm, already_default) = match st.networks.get(&net_id) {
                None => return Err(-ENONET),
                Some(Network::Physical(p)) => (
                    p.base.interfaces.iter().cloned().collect::<Vec<_>>(),
                    p.permission,
                    p.is_default,
                ),
                Some(_) => return Err(-EINVAL),
            };
            if !already_default {
                for iface in &ifaces {
                    st.add_iface_to_default(self.delegate.as_ref(), iface, perm)?;
                }
                if let Some(Network::Physical(p)) = st.networks.get_mut(&net_id) {
                    p.is_default = true;
                }
            }
        }

        if st.default_net_id != NETID_UNSET {
            let prev_id = st.default_net_id;
            let (ifaces, perm, is_default) = match st.networks.get(&prev_id) {
                Some(Network::Physical(p)) => (
                    p.base.interfaces.iter().cloned().collect::<Vec<_>>(),
                    p.permission,
                    p.is_default,
                ),
                _ => return Err(-ESRCH),
            };
            if is_default {
                for iface in &ifaces {
                    st.remove_iface_from_default(self.delegate.as_ref(), iface, perm)?;
                }
                if let Some(Network::Physical(p)) = st.networks.get_mut(&prev_id) {
                    p.is_default = false;
                }
            }
        }

        st.default_net_id = net_id;
        Ok(())
    }

    pub fn create_physical_network(
        &self,
        net_id: u32,
        permission: Permission,
        local: bool,
    ) -> Result<(), i32> {
        let mut st = self.state.write().unwrap();
        st.create_physical_locked(self.delegate.as_ref(), net_id, permission, local)
    }

    pub fn create_physical_oem_network(&self, permission: Permission) -> Result<u32, i32> {
        let mut st = self.state.write().unwrap();
        let Some(free_id) = (MIN_OEM_ID..=MAX_OEM_ID).find(|id| !st.networks.contains_key(id))
        else {
            return Err(-ENONET);
        };
        st.create_physical_locked(self.delegate.as_ref(), free_id, permission, false)?;
        Ok(free_id)
    }

    pub fn create_virtual_network(
        &self,
        net_id: u32,
        secure: bool,
        vpn_type: NativeVpnType,
        exclude_local_routes: bool,
    ) -> Result<(), i32> {
        let mut st = self.state.write().unwrap();
        if !is_standard_net_id(net_id) {
            return Err(-EINVAL);
        }
        if st.networks.contains_key(&net_id) {
            return Err(-EEXIST);
        }
        st.modify_fallthrough_for_vpn(self.delegate.as_ref(), net_id, true)?;
        st.networks.insert(
            net_id,
            Network::Virtual(VirtualNetwork::new(
                net_id,
                secure,
                vpn_type,
                exclude_local_routes,
            )),
        );
        Ok(())
    }

    pub fn destroy_network(&self, net_id: u32) -> Result<(), i32> {
        let mut st = self.state.write().unwrap();
        if net_id == LOCAL_NET_ID || net_id == UNREACHABLE_NET_ID {
            return Err(-EINVAL);
        }
        if !st.networks.contains_key(&net_id) {
            return Err(-ENONET);
        }

        let mut first_err: Option<i32> = None;

        // Clear all interfaces belonging to this network.
        let ifaces: Vec<String> = st.networks[&net_id]
            .base()
            .interfaces
            .iter()
            .cloned()
            .collect();
        for iface in ifaces {
            if let Err(err) = self.remove_interface_locked(&mut st, net_id, &iface) {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }

        let was_virtual = st.is_virtual_network(net_id);
        if st.default_net_id == net_id {
            if let Some(Network::Physical(p)) = st.networks.get_mut(&net_id) {
                p.is_default = false;
            }
            st.default_net_id = NETID_UNSET;
        } else if was_virtual {
            if let Err(err) = st.modify_fallthrough_for_vpn(self.delegate.as_ref(), net_id, false) {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }

        st.networks.remove(&net_id);
        st.ifindex_to_last_net_id.retain(|_, &mut v| v != net_id);

        self.delegate
            .on_tcp_monitor_polling_changed(st.has_standard_physical_network());

        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub fn add_interface_to_network(&self, net_id: u32, interface: &str) -> Result<(), i32> {
        let mut st = self.state.write().unwrap();
        if !st.networks.contains_key(&net_id) {
            return Err(-ENONET);
        }
        let existing = st.get_network_for_interface(interface);
        if existing != NETID_UNSET && existing != net_id {
            return Err(-EBUSY);
        }

        match st.networks.get(&net_id) {
            Some(Network::Physical(p)) => {
                if p.base.has_interface(interface) {
                    return Ok(());
                }
                let perm = p.permission;
                let is_default = p.is_default;
                let is_local = p.is_local_network;
                let uid_map = p.base.uid_range_map.clone();
                self.delegate.add_interface_to_physical_network(
                    net_id, interface, perm, &uid_map, is_local,
                )?;
                if is_default {
                    if let Err(err) = st.add_iface_to_default(self.delegate.as_ref(), interface, perm)
                    {
                        let _ = self.delegate.remove_interface_from_physical_network(
                            net_id, interface, perm, &uid_map, is_local,
                        );
                        return Err(err);
                    }
                }
                if let Some(Network::Physical(p_mut)) = st.networks.get_mut(&net_id) {
                    p_mut.base.interfaces.insert(interface.to_owned());
                }
            }
            Some(Network::Virtual(v)) => {
                if v.base.has_interface(interface) {
                    return Ok(());
                }
                self.delegate.add_interface_to_virtual_network(
                    net_id,
                    interface,
                    v.base.secure,
                    &v.base.uid_range_map,
                    v.exclude_local_routes,
                )?;
                if let Some(Network::Virtual(v_mut)) = st.networks.get_mut(&net_id) {
                    v_mut.base.interfaces.insert(interface.to_owned());
                }
            }
            Some(Network::Local(l)) => {
                if l.base.has_interface(interface) {
                    return Ok(());
                }
                self.delegate
                    .add_interface_to_local_network(net_id, interface)?;
                if let Some(Network::Local(l_mut)) = st.networks.get_mut(&net_id) {
                    l_mut.base.interfaces.insert(interface.to_owned());
                }
            }
            Some(Network::Dummy(_)) | Some(Network::Unreachable(_)) => return Err(-EINVAL),
            None => return Err(-ENONET),
        }

        if net_id != LOCAL_NET_ID {
            let ifindex = self.delegate.get_ifindex(interface);
            if ifindex != 0 {
                st.ifindex_to_last_net_id.insert(ifindex, net_id);
            }
        }
        Ok(())
    }

    fn remove_interface_locked(
        &self,
        st: &mut NetworkControllerState,
        net_id: u32,
        interface: &str,
    ) -> Result<(), i32> {
        match st.networks.get(&net_id) {
            Some(Network::Physical(p)) => {
                if !p.base.has_interface(interface) {
                    return Ok(());
                }
                let perm = p.permission;
                let is_default = p.is_default;
                let is_local = p.is_local_network;
                let uid_map = p.base.uid_range_map.clone();
                if is_default {
                    st.remove_iface_from_default(self.delegate.as_ref(), interface, perm)?;
                }
                self.delegate.remove_interface_from_physical_network(
                    net_id, interface, perm, &uid_map, is_local,
                )?;
                if let Some(Network::Physical(p_mut)) = st.networks.get_mut(&net_id) {
                    p_mut.base.interfaces.remove(interface);
                }
                Ok(())
            }
            Some(Network::Virtual(v)) => {
                if !v.base.has_interface(interface) {
                    return Ok(());
                }
                self.delegate.remove_interface_from_virtual_network(
                    net_id,
                    interface,
                    v.base.secure,
                    &v.base.uid_range_map,
                    v.exclude_local_routes,
                )?;
                if let Some(Network::Virtual(v_mut)) = st.networks.get_mut(&net_id) {
                    v_mut.base.interfaces.remove(interface);
                }
                Ok(())
            }
            Some(Network::Local(l)) => {
                if !l.base.has_interface(interface) {
                    return Ok(());
                }
                self.delegate
                    .remove_interface_from_local_network(net_id, interface)?;
                if let Some(Network::Local(l_mut)) = st.networks.get_mut(&net_id) {
                    l_mut.base.interfaces.remove(interface);
                }
                Ok(())
            }
            Some(Network::Dummy(_)) | Some(Network::Unreachable(_)) => Err(-EINVAL),
            None => Err(-ENONET),
        }
    }

    pub fn remove_interface_from_network(&self, net_id: u32, interface: &str) -> Result<(), i32> {
        let mut st = self.state.write().unwrap();
        if !st.networks.contains_key(&net_id) {
            return Err(-ENONET);
        }
        self.remove_interface_locked(&mut st, net_id, interface)
    }

    /// Holds the `NetworkController` read lock and enforces AOSP
    /// `NetworkController::modifyRoute()` checks (`-ENONET`, `-ENODEV`, `-ENOENT`)
    /// before executing `f` against `RouteController`.
    pub fn with_validated_route<F>(&self, net_id: u32, interface: &str, f: F) -> Result<(), i32>
    where
        F: FnOnce() -> i32,
    {
        let st = self.state.read().unwrap();
        if !st.networks.contains_key(&net_id) {
            return Err(-ENONET);
        }
        let existing_net_id = st.get_network_for_interface(interface);
        if existing_net_id == NETID_UNSET {
            return Err(-ENODEV);
        }
        if existing_net_id != net_id {
            return Err(-ENOENT);
        }
        let rc = f();
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    pub fn add_users_to_network(
        &self,
        net_id: u32,
        uid_ranges: &UidRangeSet,
        sub_priority: i32,
    ) -> Result<(), i32> {
        let mut st = self.state.write().unwrap();
        let net = st.networks.get_mut(&net_id).ok_or(-ENONET)?;
        if !net.can_add_users() || !net.is_valid_sub_priority(sub_priority) {
            return Err(-EINVAL);
        }
        if uid_ranges.overlaps_self() {
            return Err(-EINVAL);
        }

        match net {
            Network::Physical(p) => {
                for iface in &p.base.interfaces {
                    self.delegate.add_users_to_physical_network(
                        net_id,
                        iface,
                        sub_priority,
                        uid_ranges,
                        p.is_local_network,
                    )?;
                }
                p.base.add_to_uid_range_map(uid_ranges, sub_priority);
            }
            Network::Virtual(v) => {
                for iface in &v.base.interfaces {
                    self.delegate.add_users_to_virtual_network(
                        net_id,
                        iface,
                        v.base.secure,
                        sub_priority,
                        uid_ranges,
                        v.exclude_local_routes,
                    )?;
                }
                v.base.add_to_uid_range_map(uid_ranges, sub_priority);
            }
            Network::Unreachable(u) => {
                self.delegate.add_users_to_unreachable_network(
                    net_id,
                    sub_priority,
                    uid_ranges,
                )?;
                u.base.add_to_uid_range_map(uid_ranges, sub_priority);
            }
            Network::Local(_) | Network::Dummy(_) => return Err(-EINVAL),
        }
        Ok(())
    }

    pub fn remove_users_from_network(
        &self,
        net_id: u32,
        uid_ranges: &UidRangeSet,
        sub_priority: i32,
    ) -> Result<(), i32> {
        let mut st = self.state.write().unwrap();
        let net = st.networks.get_mut(&net_id).ok_or(-ENONET)?;
        if !net.can_add_users() || !net.is_valid_sub_priority(sub_priority) {
            return Err(-EINVAL);
        }

        match net {
            Network::Physical(p) => {
                for iface in &p.base.interfaces {
                    self.delegate.remove_users_from_physical_network(
                        net_id,
                        iface,
                        sub_priority,
                        uid_ranges,
                        p.is_local_network,
                    )?;
                }
                p.base.remove_from_uid_range_map(uid_ranges, sub_priority);
            }
            Network::Virtual(v) => {
                for iface in &v.base.interfaces {
                    self.delegate.remove_users_from_virtual_network(
                        net_id,
                        iface,
                        v.base.secure,
                        sub_priority,
                        uid_ranges,
                        v.exclude_local_routes,
                    )?;
                }
                v.base.remove_from_uid_range_map(uid_ranges, sub_priority);
            }
            Network::Unreachable(u) => {
                self.delegate.remove_users_from_unreachable_network(
                    net_id,
                    sub_priority,
                    uid_ranges,
                )?;
                u.base.remove_from_uid_range_map(uid_ranges, sub_priority);
            }
            Network::Local(_) | Network::Dummy(_) => return Err(-EINVAL),
        }
        Ok(())
    }

    pub fn get_network_for_user(&self, uid: u32) -> u32 {
        let st = self.state.read().unwrap();
        if let Some(vpn) = st.get_virtual_network_for_user(uid) {
            return vpn.base.net_id;
        }
        if let Some(net) = st.get_physical_or_unreachable_for_user(uid) {
            return net.net_id();
        }
        st.default_net_id
    }

    pub fn get_network_for_connect(&self, uid: u32) -> u32 {
        let st = self.state.read().unwrap();
        st.get_network_for_connect(uid)
    }

    pub fn get_network_for_dns(&self, net_id: &mut u32, uid: u32) -> u32 {
        let st = self.state.read().unwrap();
        st.get_network_for_dns(net_id, uid, self.delegate.as_ref())
    }

    pub fn get_network_context(&self, net_id: u32, uid: u32) -> AndroidNetContext {
        let st = self.state.read().unwrap();
        let explicitly_selected = net_id != NETID_UNSET;
        let app_netid = if explicitly_selected {
            net_id
        } else {
            st.get_network_for_connect(uid)
        };

        let app_mark = fwmark_encode(FwmarkFields {
            net_id: app_netid as u16,
            explicitly_selected: u8::from(explicitly_selected),
            protected_from_vpn: u8::from(explicitly_selected && st.can_protect(uid, app_netid)),
            permission: st.get_permission_for_user(uid).bits(),
            uid_billing_done: 0,
            _pad: 0,
        });

        let mut dns_netid = net_id;
        let dns_mark = st.get_network_for_dns(&mut dns_netid, uid, self.delegate.as_ref());

        AndroidNetContext {
            app_netid,
            app_mark,
            dns_netid,
            dns_mark,
            uid,
        }
    }

    pub fn get_network_for_interface(&self, interface: &str) -> u32 {
        let st = self.state.read().unwrap();
        st.get_network_for_interface(interface)
    }

    pub fn get_network_for_ifindex(&self, ifindex: u32) -> u32 {
        let st = self.state.read().unwrap();
        if let Some(name) = self.delegate.ifindex_to_name(ifindex) {
            return st.get_network_for_interface(&name);
        }
        NETID_UNSET
    }

    pub fn is_virtual_network(&self, net_id: u32) -> bool {
        self.state.read().unwrap().is_virtual_network(net_id)
    }

    pub fn get_permission_for_user(&self, uid: u32) -> Permission {
        self.state.read().unwrap().get_permission_for_user(uid)
    }

    pub fn set_permission_for_users(&self, permission: Permission, uids: &[u32]) {
        let mut st = self.state.write().unwrap();
        for &uid in uids {
            st.users.insert(uid, permission);
        }
    }

    pub fn set_permission_for_networks(
        &self,
        permission: Permission,
        net_ids: &[u32],
    ) -> Result<(), i32> {
        let mut st = self.state.write().unwrap();
        for &net_id in net_ids {
            let (old_perm, is_default, is_local, ifaces) = match st.networks.get(&net_id) {
                None => return Err(-ENONET),
                Some(Network::Physical(p)) => (
                    p.permission,
                    p.is_default,
                    p.is_local_network,
                    p.base.interfaces.iter().cloned().collect::<Vec<_>>(),
                ),
                Some(_) => return Err(-EINVAL),
            };

            if old_perm == permission {
                continue;
            }
            if ifaces.is_empty() {
                if let Some(Network::Physical(p)) = st.networks.get_mut(&net_id) {
                    p.permission = permission;
                }
                continue;
            }

            let _ = self
                .delegate
                .destroy_sockets_lacking_permission(net_id, permission);
            for iface in &ifaces {
                self.delegate.modify_physical_network_permission(
                    net_id, iface, old_perm, permission, is_local,
                )?;
                self.delegate.invalidate_route_cache(iface);
            }
            if is_default {
                for iface in &ifaces {
                    st.add_iface_to_default(self.delegate.as_ref(), iface, permission)?;
                    st.remove_iface_from_default(self.delegate.as_ref(), iface, old_perm)?;
                }
            }
            let _ = self
                .delegate
                .destroy_sockets_lacking_permission(net_id, permission);

            if let Some(Network::Physical(p)) = st.networks.get_mut(&net_id) {
                p.permission = permission;
            }
        }
        Ok(())
    }

    pub fn check_user_network_access(&self, uid: u32, net_id: u32) -> Result<(), i32> {
        self.state
            .read()
            .unwrap()
            .check_user_network_access(uid, net_id)
    }

    pub fn can_protect(&self, uid: u32, net_id: u32) -> bool {
        self.state.read().unwrap().can_protect(uid, net_id)
    }

    pub fn allow_protect(&self, uid: u32, net_id: u32) -> Result<(), i32> {
        let mut st = self.state.write().unwrap();
        if st.protectable_users.insert((uid, net_id)) {
            Ok(())
        } else {
            Err(-EEXIST)
        }
    }

    pub fn deny_protect(&self, uid: u32, net_id: u32) -> Result<(), i32> {
        let mut st = self.state.write().unwrap();
        if st.protectable_users.remove(&(uid, net_id)) {
            Ok(())
        } else {
            Err(-ENOENT)
        }
    }

    pub fn set_network_allowlist(&self, configs: &[(u32, UidRangeSet)]) -> Result<(), i32> {
        let mut st = self.state.write().unwrap();
        for (net_id, _) in configs {
            if !st.networks.contains_key(net_id) {
                return Err(-ENONET);
            }
        }
        for net in st.networks.values_mut() {
            net.base_mut().clear_allowed_uids();
        }
        for (net_id, ranges) in configs {
            if let Some(net) = st.networks.get_mut(net_id) {
                net.base_mut().set_allowed_uids(ranges.clone());
            }
        }
        Ok(())
    }

    pub fn is_uid_allowed(&self, net_id: u32, uid: u32) -> bool {
        let st = self.state.read().unwrap();
        if net_id == NETID_UNSET && st.default_net_id == NETID_UNSET {
            return true;
        }
        st.networks
            .get(&net_id)
            .map(|n| n.base().is_uid_allowed(uid))
            .unwrap_or(false)
    }

    pub fn add_interface_address(&self, ifindex: u32, address: &str) {
        if ifindex == 0 {
            return;
        }
        let mut st = self.state.write().unwrap();
        st.address_to_ifindices
            .entry(address.to_owned())
            .or_default()
            .insert(ifindex);
    }

    /// Returns `true` if sockets bound to `address` should be destroyed.
    pub fn remove_interface_address(&self, ifindex: u32, address: &str) -> bool {
        let mut st = self.state.write().unwrap();
        let remaining: Vec<u32> = match st.address_to_ifindices.get_mut(address) {
            None => return true,
            Some(set) => {
                if !set.remove(&ifindex) {
                    return true;
                }
                if set.is_empty() {
                    st.address_to_ifindices.remove(address);
                    return true;
                }
                set.iter().copied().collect()
            }
        };

        let Some(&last_net_id) = st.ifindex_to_last_net_id.get(&ifindex) else {
            return true;
        };
        for idx in remaining {
            if let Some(&active_net_id) = st.ifindex_to_last_net_id.get(&idx) {
                if last_net_id == active_net_id && st.is_virtual_network(active_net_id) {
                    return false;
                }
            }
        }
        true
    }

    pub fn dump(&self) -> String {
        let st = self.state.read().unwrap();
        let mut out = String::new();
        let _ = writeln!(out, "  NetworkController");
        let _ = writeln!(out, "    Default network: {}", st.default_net_id);
        out.push('\n');
        let _ = writeln!(out, "    Networks:");
        for net in st.networks.values() {
            let _ = writeln!(out, "      {}", net.base().format_summary(net.type_string()));
            if let Network::Physical(p) = net {
                let _ = writeln!(out, "        Required permission: {}", p.permission.name());
            }
            let uid_str = net.base().uid_ranges_to_string();
            if !uid_str.is_empty() {
                let _ = writeln!(out, "        Per-app UID ranges: {}", uid_str);
            }
            let allowed_str = net.base().allowed_uids_to_string();
            if !allowed_str.is_empty() {
                let _ = writeln!(out, "        Allowed UID ranges: {}", allowed_str);
            }
            out.push('\n');
        }

        let _ = writeln!(out, "    Interface <-> last network map:");
        let mut ifindex_pairs: Vec<(u32, u32)> =
            st.ifindex_to_last_net_id.iter().map(|(&k, &v)| (k, v)).collect();
        ifindex_pairs.sort_unstable();
        for (ifindex, net_id) in ifindex_pairs {
            let _ = writeln!(out, "      Ifindex: {} NetId: {}", ifindex, net_id);
        }

        out.push('\n');
        let _ = writeln!(out, "    Permission of users:");
        let mut network_uids = Vec::new();
        let mut system_uids = Vec::new();
        for (&uid, &perm) in &st.users {
            if perm.contains(Permission::SYSTEM) {
                system_uids.push(uid.to_string());
            } else if perm.contains(Permission::NETWORK) {
                network_uids.push(uid.to_string());
            }
        }
        let _ = writeln!(out, "      NETWORK: {}", network_uids.join(", "));
        let _ = writeln!(out, "      SYSTEM: {}", system_uids.join(", "));

        out.push('\n');
        let _ = writeln!(out, "    Protectable users:");
        for &(uid, net_id) in &st.protectable_users {
            let _ = writeln!(out, "      [uid: {} : netId: {}]", uid, net_id);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fwmark_bits::fwmark_decode;

    #[test]
    fn built_in_networks_and_oem_allocation() {
        let ctrl = NetworkController::new();
        assert_eq!(ctrl.get_default_network(), NETID_UNSET);
        assert!(ctrl.can_protect(AID_VPN, NETID_UNSET));
        assert!(ctrl.can_protect(0, 100)); // root < FIRST_APPLICATION_UID
        assert!(!ctrl.can_protect(10001, 100));

        // Cannot destroy LOCAL or UNREACHABLE.
        assert_eq!(ctrl.destroy_network(LOCAL_NET_ID), Err(-EINVAL));
        assert_eq!(ctrl.destroy_network(UNREACHABLE_NET_ID), Err(-EINVAL));

        // OEM IDs allocate sequentially 1..=50.
        let oem1 = ctrl.create_physical_oem_network(Permission::NONE).unwrap();
        let oem2 = ctrl.create_physical_oem_network(Permission::NETWORK).unwrap();
        assert_eq!(oem1, 1);
        assert_eq!(oem2, 2);

        // Reserved gap 53..=98 rejected.
        assert_eq!(
            ctrl.create_physical_network(60, Permission::NONE, false),
            Err(-EINVAL)
        );
    }

    #[test]
    fn physical_default_and_sub_priority_routing() {
        let ctrl = NetworkController::new();
        ctrl.create_physical_network(100, Permission::NONE, false)
            .unwrap();
        ctrl.create_physical_network(101, Permission::NETWORK, false)
            .unwrap();
        ctrl.set_default_network(100).unwrap();
        assert_eq!(ctrl.get_default_network(), 100);

        // Regular app gets default net 100.
        assert_eq!(ctrl.get_network_for_connect(10050), 100);
        // Regular app cannot access PERMISSION_NETWORK net 101.
        assert_eq!(ctrl.check_user_network_access(10050, 101), Err(-EACCES));

        // Adding UID at SUB_PRIORITY_NO_DEFAULT (999) grants access without changing default.
        let r = UidRangeSet::new(vec![UidRange::new(10050, 10060)]);
        ctrl.add_users_to_network(101, &r, SUB_PRIORITY_NO_DEFAULT)
            .unwrap();
        assert_eq!(ctrl.check_user_network_access(10050, 101), Ok(()));
        assert_eq!(ctrl.get_network_for_connect(10050), 100);

        // Adding UID at sub-priority 10 overrides default for connect.
        ctrl.add_users_to_network(101, &r, 10).unwrap();
        assert_eq!(ctrl.get_network_for_connect(10050), 101);

        // Higher priority (lower number) on UNREACHABLE (prio 5) trumps prio 10.
        ctrl.add_users_to_network(UNREACHABLE_NET_ID, &r, 5).unwrap();
        assert_eq!(ctrl.get_network_for_connect(10050), UNREACHABLE_NET_ID);
    }

    #[test]
    fn vpn_access_protect_and_context() {
        let ctrl = NetworkController::new();
        ctrl.create_physical_network(100, Permission::NONE, false)
            .unwrap();
        ctrl.set_default_network(100).unwrap();
        ctrl.create_virtual_network(105, true, NativeVpnType::Service, false)
            .unwrap();

        let vpn_uids = UidRangeSet::new(vec![UidRange::new(10100, 10200)]);
        ctrl.add_users_to_network(105, &vpn_uids, SUB_PRIORITY_HIGHEST)
            .unwrap();
        // Virtual networks only allow SUB_PRIORITY_HIGHEST (0).
        assert_eq!(ctrl.add_users_to_network(105, &vpn_uids, 1), Err(-EINVAL));

        // App in secure VPN cannot select physical net 100 unless protectable.
        assert_eq!(ctrl.check_user_network_access(10150, 100), Err(-EPERM));
        assert_eq!(ctrl.check_user_network_access(10150, 105), Ok(()));
        assert_eq!(ctrl.get_network_for_user(10150), 105);

        ctrl.allow_protect(10150, 100).unwrap();
        assert!(ctrl.can_protect(10150, 100));
        assert_eq!(ctrl.check_user_network_access(10150, 100), Ok(()));

        let ctx = ctrl.get_network_context(NETID_UNSET, 10150);
        assert_eq!(ctx.app_netid, 100);
        assert_eq!(ctx.dns_netid, 105);
        let dns_mark = fwmark_decode(ctx.dns_mark);
        assert_eq!(dns_mark.net_id, 105);
        assert_eq!(dns_mark.protected_from_vpn, 1);
        assert_eq!(dns_mark.permission, Permission::SYSTEM.bits());

        ctrl.deny_protect(10150, 100).unwrap();
        assert!(!ctrl.can_protect(10150, 100));
    }

    #[test]
    fn handle_conversion_and_dump() {
        let h = net_id_to_net_handle(100);
        assert_eq!(net_handle_to_net_id(h), 100);
        assert_eq!(net_handle_to_net_id(0xdead_beef), 0);

        let ctrl = NetworkController::new();
        ctrl.set_permission_for_users(Permission::NETWORK, &[10010]);
        ctrl.set_permission_for_users(Permission::SYSTEM, &[10020]);
        let dump = ctrl.dump();
        assert!(dump.contains("NetworkController"));
        assert!(dump.contains("99 LOCAL"));
        assert!(dump.contains("51 DUMMY dummy0"));
        assert!(dump.contains("52 UNREACHABLE"));
        assert!(dump.contains("NETWORK: 10010"));
        assert!(dump.contains("SYSTEM: 10020"));
    }
}
