// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Unified `Controllers` container for Pure Rust Android 17 `netd`.
//!
//! Connects all netd subsystems (`IptablesRestoreController`, `NetworkController`,
//! `RouteController`, `InterfaceController`, `FirewallController`, `BandwidthController`,
//! `StrictController`, `IdletimerController`, `TetherController`, `XfrmController`,
//! `WakeupController`, `TcpSocketMonitor`, `EventReporter`, `NetlinkManager`) and
//! implements both [`NetdBackend`] (`INetd` V18) and [`HalBackend`] (`android.system.net.netd.INetd` V1).

use std::ffi::c_void;
use std::fs;
use std::io::Write;
use std::os::fd::RawFd;
use std::sync::{Arc, Mutex};

use crate::apex_seams::{
    resolv_has_nameservers, updatable_tag_socket, updatable_untag_socket, AndroidNetContext,
    ResolverHooks,
};
use crate::bandwidth_ctrl::BandwidthController;
use crate::binder_ffi::{
    calling_uid, check_service, parcel_write_bool, parcel_write_i32, parcel_write_i32_array,
    parcel_write_i64, parcel_write_string, parcel_write_string_array, transact_oneway,
    DeathRecipient as BinderDeathRecipient, StrongBinder, STATUS_OK,
};
use crate::constants::{FirewallRule, FirewallType, IptablesTarget, EINVAL, EIO, EREMOTEIO};
use crate::event_reporter::{
    BinderStatus as EventBinderStatus, DeathRecipient as EventDeathRecipient, EventReporter,
    UnsolicitedEventListener,
};
use crate::firewall_ctrl::FirewallController;
use crate::fwmark_server::SocketTagger;
use crate::hal_service::HalBackend;
use crate::idletimer_ctrl::IdletimerController;
use crate::iface_ctrl::{InterfaceConfig, InterfaceController};
use crate::iptables_restore::{
    init_child_chains, setup_connmark_iptables_hooks, IptablesRestoreController,
    IptablesRestoreExecutor,
};
use crate::netlink_mgr::{ControllerCallbacks, NetlinkEventSink};
use crate::network_ctrl::{
    NativeVpnType, NetworkController, NetworkDelegate, Permission as NetPermission, UidRangeMap,
    UidRangeSet, LOCAL_NET_ID,
};
use crate::nflog_wakeup::{
    NfLogListenerInterface, WakeupController, WakeupError, WakeupIptablesRunner, WakeupReportArgs,
};
use crate::route_ctrl::{
    Permission as RoutePermission, RouteController, RouteIptablesExecutor, TableType,
};
use crate::service::{
    unsol_txn, InterfaceConfigurationParcel, IpSecMigrateInfoParcel, IpSecSaParams, IpSecSpParams,
    NativeNetworkConfig, NativeUidRangeConfig, NetdBackend, NetdResult, RouteInfoParcel,
    TetherConfigParcel, TetherStatsParcel, UidRangeParcel, SUB_PRIORITY_HIGHEST,
};
use crate::sock_diag::SockDiag;
use crate::strict_ctrl::{StrictController, StrictPenalty};
use crate::tcp_monitor::TcpSocketMonitor;
use crate::tether_ctrl::{
    IptablesExecutor as TetherIptablesExecutor, IptablesTarget as TetherIptablesTarget,
    ProcSysctlBackend, TetherController,
};
use crate::uid_ranges::UidRange;
use crate::xfrm_ctrl::{
    AddSaParams, XfrmAlgo, XfrmController, XfrmDirection, XfrmEncap, XfrmEncapType, XfrmMode,
};

const TCP_RMEM_PROC_FILE: &str = "/proc/sys/net/ipv4/tcp_rmem";
const TCP_WMEM_PROC_FILE: &str = "/proc/sys/net/ipv4/tcp_wmem";
const EAFNOSUPPORT: i32 = 97;

// INetd.aidl constants
const INETD_IPV4: i32 = 4;
const INETD_IPV6: i32 = 6;
const INETD_CONF: i32 = 1;
const INETD_NEIGH: i32 = 2;

const INETD_PERMISSION_NETWORK: i32 = 1;
const INETD_PERMISSION_SYSTEM: i32 = 2;

const NATIVE_NETWORK_TYPE_PHYSICAL: i32 = 0;
const NATIVE_NETWORK_TYPE_VIRTUAL: i32 = 1;
const NATIVE_NETWORK_TYPE_PHYSICAL_LOCAL: i32 = 2;

#[inline]
const fn convert_aidl_permission(permission: i32) -> NetPermission {
    match permission {
        INETD_PERMISSION_NETWORK => NetPermission::NETWORK,
        INETD_PERMISSION_SYSTEM | 3 => NetPermission::SYSTEM,
        _ => NetPermission::NONE,
    }
}

#[inline]
const fn net_to_route_permission(permission: NetPermission) -> RoutePermission {
    match permission.bits() {
        0x1 => RoutePermission::Network,
        0x3 | 0x2 => RoutePermission::System,
        _ => RoutePermission::None,
    }
}

fn parcels_to_uid_range_set(ranges: &[UidRangeParcel]) -> UidRangeSet {
    let mut vec = Vec::with_capacity(ranges.len());
    for r in ranges {
        if r.start >= 0 && r.stop >= r.start {
            vec.push(UidRange {
                start: r.start,
                stop: r.stop,
            });
        }
    }
    UidRangeSet::new(vec)
}

fn parcels_to_uid_ranges_vec(ranges: &[UidRangeParcel]) -> Vec<UidRange> {
    parcels_to_uid_range_set(ranges).as_slice().to_vec()
}

// ---------------------------------------------------------------------------
// Adapters connecting subsystems to shared IptablesRestoreController
// ---------------------------------------------------------------------------

struct IptablesToTetherAdapter(Arc<IptablesRestoreController>);

impl TetherIptablesExecutor for IptablesToTetherAdapter {
    fn execute(&self, target: TetherIptablesTarget, commands: &str) -> Result<String, i32> {
        let tgt = match target {
            TetherIptablesTarget::V4 => IptablesTarget::V4,
            TetherIptablesTarget::V6 => IptablesTarget::V6,
            TetherIptablesTarget::V4V6 => IptablesTarget::V4V6,
        };
        let mut out = String::new();
        self.0
            .execute(tgt, commands, Some(&mut out))
            .map(|()| out)
            .map_err(|e| e.to_neg_errno())
    }
}

struct IptablesToWakeupAdapter(Arc<IptablesRestoreController>);

impl WakeupIptablesRunner for IptablesToWakeupAdapter {
    fn execute_v4v6(&self, cmd: &str) -> Result<(), WakeupError> {
        self.0
            .execute_no_output(IptablesTarget::V4V6, cmd)
            .map_err(|e| WakeupError::new(e.to_errno(), e.to_string()))
    }
}

struct IptablesToRouteAdapter(Arc<IptablesRestoreController>);

impl RouteIptablesExecutor for IptablesToRouteAdapter {
    fn execute_mangle_v4v6(&self, cmd: &str) -> i32 {
        let full = format!("*mangle\n{cmd}\nCOMMIT\n");
        match self.0.execute_no_output(IptablesTarget::V4V6, &full) {
            Ok(()) => 0,
            Err(e) => e.to_neg_errno(),
        }
    }
}

// ---------------------------------------------------------------------------
// NetworkDelegate implementation backed by RouteController + SockDiag + TcpSocketMonitor
// ---------------------------------------------------------------------------

struct RouteNetworkDelegate {
    route_ctrl: Arc<RouteController>,
    tcp_monitor: Arc<TcpSocketMonitor>,
}

impl NetworkDelegate for RouteNetworkDelegate {
    fn add_interface_to_physical_network(
        &self,
        net_id: u32,
        iface: &str,
        permission: NetPermission,
        uid_ranges: &UidRangeMap,
        is_local: bool,
    ) -> Result<(), i32> {
        let map: std::collections::BTreeMap<i32, Vec<UidRange>> = uid_ranges
            .iter()
            .map(|(&prio, set)| (prio, set.as_slice().to_vec()))
            .collect();
        let rc = self.route_ctrl.add_interface_to_physical_network(
            net_id,
            iface,
            net_to_route_permission(permission),
            &map,
            is_local,
        );
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn remove_interface_from_physical_network(
        &self,
        net_id: u32,
        iface: &str,
        permission: NetPermission,
        uid_ranges: &UidRangeMap,
        is_local: bool,
    ) -> Result<(), i32> {
        let map: std::collections::BTreeMap<i32, Vec<UidRange>> = uid_ranges
            .iter()
            .map(|(&prio, set)| (prio, set.as_slice().to_vec()))
            .collect();
        let rc = self.route_ctrl.remove_interface_from_physical_network(
            net_id,
            iface,
            net_to_route_permission(permission),
            &map,
            is_local,
        );
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn add_interface_to_default_network(
        &self,
        iface: &str,
        permission: NetPermission,
    ) -> Result<(), i32> {
        let rc = self
            .route_ctrl
            .add_interface_to_default_network(iface, net_to_route_permission(permission));
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn remove_interface_from_default_network(
        &self,
        iface: &str,
        permission: NetPermission,
    ) -> Result<(), i32> {
        let rc = self
            .route_ctrl
            .remove_interface_from_default_network(iface, net_to_route_permission(permission));
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn add_virtual_network_fallthrough(
        &self,
        vpn_net_id: u32,
        physical_iface: &str,
        permission: NetPermission,
    ) -> Result<(), i32> {
        let rc = self.route_ctrl.add_virtual_network_fallthrough(
            vpn_net_id,
            physical_iface,
            net_to_route_permission(permission),
        );
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn remove_virtual_network_fallthrough(
        &self,
        vpn_net_id: u32,
        physical_iface: &str,
        permission: NetPermission,
    ) -> Result<(), i32> {
        let rc = self.route_ctrl.remove_virtual_network_fallthrough(
            vpn_net_id,
            physical_iface,
            net_to_route_permission(permission),
        );
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn modify_physical_network_permission(
        &self,
        net_id: u32,
        iface: &str,
        old_permission: NetPermission,
        new_permission: NetPermission,
        is_local: bool,
    ) -> Result<(), i32> {
        let rc = self.route_ctrl.modify_physical_network_permission(
            net_id,
            iface,
            net_to_route_permission(old_permission),
            net_to_route_permission(new_permission),
            is_local,
        );
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn add_interface_to_virtual_network(
        &self,
        net_id: u32,
        iface: &str,
        secure: bool,
        uid_ranges: &UidRangeMap,
        exclude_local_routes: bool,
    ) -> Result<(), i32> {
        let map: std::collections::BTreeMap<i32, Vec<UidRange>> = uid_ranges
            .iter()
            .map(|(&prio, set)| (prio, set.as_slice().to_vec()))
            .collect();
        let rc = self.route_ctrl.add_interface_to_virtual_network(
            net_id,
            iface,
            secure,
            &map,
            exclude_local_routes,
        );
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn remove_interface_from_virtual_network(
        &self,
        net_id: u32,
        iface: &str,
        secure: bool,
        uid_ranges: &UidRangeMap,
        exclude_local_routes: bool,
    ) -> Result<(), i32> {
        let map: std::collections::BTreeMap<i32, Vec<UidRange>> = uid_ranges
            .iter()
            .map(|(&prio, set)| (prio, set.as_slice().to_vec()))
            .collect();
        let rc = self.route_ctrl.remove_interface_from_virtual_network(
            net_id,
            iface,
            secure,
            &map,
            exclude_local_routes,
        );
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn add_interface_to_local_network(&self, net_id: u32, iface: &str) -> Result<(), i32> {
        let rc = self.route_ctrl.add_interface_to_local_network(net_id, iface);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn remove_interface_from_local_network(&self, net_id: u32, iface: &str) -> Result<(), i32> {
        let rc = self
            .route_ctrl
            .remove_interface_from_local_network(net_id, iface);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn add_users_to_physical_network(
        &self,
        net_id: u32,
        iface: &str,
        sub_priority: i32,
        uid_ranges: &UidRangeSet,
        is_local: bool,
    ) -> Result<(), i32> {
        let mut map = std::collections::BTreeMap::new();
        map.insert(sub_priority, uid_ranges.as_slice().to_vec());
        let rc = self
            .route_ctrl
            .add_users_to_physical_network(net_id, iface, &map, is_local);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn remove_users_from_physical_network(
        &self,
        net_id: u32,
        iface: &str,
        sub_priority: i32,
        uid_ranges: &UidRangeSet,
        is_local: bool,
    ) -> Result<(), i32> {
        let mut map = std::collections::BTreeMap::new();
        map.insert(sub_priority, uid_ranges.as_slice().to_vec());
        let rc = self
            .route_ctrl
            .remove_users_from_physical_network(net_id, iface, &map, is_local);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn add_users_to_virtual_network(
        &self,
        net_id: u32,
        iface: &str,
        secure: bool,
        sub_priority: i32,
        uid_ranges: &UidRangeSet,
        exclude_local_routes: bool,
    ) -> Result<(), i32> {
        let mut map = std::collections::BTreeMap::new();
        map.insert(sub_priority, uid_ranges.as_slice().to_vec());
        let rc = self.route_ctrl.add_users_to_virtual_network(
            net_id,
            iface,
            secure,
            &map,
            exclude_local_routes,
        );
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn remove_users_from_virtual_network(
        &self,
        net_id: u32,
        iface: &str,
        secure: bool,
        sub_priority: i32,
        uid_ranges: &UidRangeSet,
        exclude_local_routes: bool,
    ) -> Result<(), i32> {
        let mut map = std::collections::BTreeMap::new();
        map.insert(sub_priority, uid_ranges.as_slice().to_vec());
        let rc = self.route_ctrl.remove_users_from_virtual_network(
            net_id,
            iface,
            secure,
            &map,
            exclude_local_routes,
        );
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn add_users_to_unreachable_network(
        &self,
        net_id: u32,
        sub_priority: i32,
        uid_ranges: &UidRangeSet,
    ) -> Result<(), i32> {
        let mut map = std::collections::BTreeMap::new();
        map.insert(sub_priority, uid_ranges.as_slice().to_vec());
        let rc = self
            .route_ctrl
            .add_users_to_unreachable_network(net_id, &map);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn remove_users_from_unreachable_network(
        &self,
        net_id: u32,
        sub_priority: i32,
        uid_ranges: &UidRangeSet,
    ) -> Result<(), i32> {
        let mut map = std::collections::BTreeMap::new();
        map.insert(sub_priority, uid_ranges.as_slice().to_vec());
        let rc = self
            .route_ctrl
            .remove_users_from_unreachable_network(net_id, &map);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn destroy_sockets_lacking_permission(
        &self,
        net_id: u32,
        permission: NetPermission,
    ) -> Result<(), i32> {
        // Match AOSP PhysicalNetwork::destroySocketsLackingPermission():
        // PERMISSION_NONE means no permission is required, so never destroy sockets.
        if permission == NetPermission::NONE {
            return Ok(());
        }
        let mut sd = SockDiag::new();
        sd.open()?;
        sd.destroy_sockets_lacking_permission(net_id, permission.bits(), true)
            .map(|_| ())
    }

    fn has_nameservers(&self, net_id: u32) -> bool {
        // SAFETY: `resolv_has_nameservers` is a thread-safe C FFI symbol in `libnetd_resolv.so`.
        unsafe { resolv_has_nameservers(net_id) }
    }

    fn on_tcp_monitor_polling_changed(&self, should_poll: bool) {
        if should_poll {
            self.tcp_monitor.resume_polling();
        } else {
            self.tcp_monitor.suspend_polling();
        }
    }
}

// ---------------------------------------------------------------------------
// NetlinkManager -> EventReporter & NetworkController/SockDiag sinks
// ---------------------------------------------------------------------------

pub struct EventReporterNetlinkSink(pub Arc<EventReporter>);

impl NetlinkEventSink for EventReporterNetlinkSink {
    fn on_interface_added(&self, if_name: &str) {
        self.0.on_interface_added(if_name);
    }

    fn on_interface_removed(&self, if_name: &str) {
        self.0.on_interface_removed(if_name);
    }

    fn on_interface_changed(&self, if_name: &str, up: bool) {
        self.0.on_interface_changed(if_name, up);
    }

    fn on_interface_link_state_changed(&self, if_name: &str, up: bool) {
        self.0.on_interface_link_state_changed(if_name, up);
    }

    fn on_quota_limit_reached(&self, alert_name: &str, if_name: &str) {
        self.0.on_quota_limit_reached(alert_name, if_name);
    }

    fn on_interface_class_activity_changed(
        &self,
        is_active: bool,
        label: i32,
        timestamp: i64,
        uid: i32,
    ) {
        self.0
            .on_interface_class_activity_changed(is_active, label, timestamp, uid);
    }

    fn on_interface_address_updated(&self, addr: &str, if_name: &str, flags: i32, scope: i32) {
        self.0
            .on_interface_address_updated(addr, if_name, flags, scope);
    }

    fn on_interface_address_removed(&self, addr: &str, if_name: &str, flags: i32, scope: i32) {
        self.0
            .on_interface_address_removed(addr, if_name, flags, scope);
    }

    fn on_interface_dns_server_info(&self, if_name: &str, lifetime: i64, servers: &[String]) {
        self.0
            .on_interface_dns_server_info(if_name, lifetime, servers);
    }

    fn on_route_changed(&self, updated: bool, route: &str, gateway: &str, if_name: &str) {
        self.0.on_route_changed(updated, route, gateway, if_name);
    }

    fn on_strict_cleartext_detected(&self, uid: i32, hex: &str) {
        self.0.on_strict_cleartext_detected(uid, hex);
    }
}

pub struct NetlinkControllerCallbacks {
    net_ctrl: Arc<NetworkController>,
}

impl NetlinkControllerCallbacks {
    pub fn new(net_ctrl: Arc<NetworkController>) -> Self {
        Self { net_ctrl }
    }
}

impl ControllerCallbacks for NetlinkControllerCallbacks {
    fn add_interface_address(&self, if_index: u32, address: &str) {
        self.net_ctrl.add_interface_address(if_index, address);
    }

    fn remove_interface_address(&self, if_index: u32, address: &str) -> bool {
        self.net_ctrl.remove_interface_address(if_index, address)
    }

    fn destroy_sockets(&self, ip_addr: &str, if_index: u32) {
        let mut sd = SockDiag::new();
        if sd.open().is_ok() {
            let _ = sd.destroy_sockets(ip_addr, if_index as i32);
        }
    }
}

// ---------------------------------------------------------------------------
// FwmarkServer SocketTagger backed by libnetd_updatable.so
// ---------------------------------------------------------------------------

pub struct UpdatableSocketTagger;

impl SocketTagger for UpdatableSocketTagger {
    fn tag_socket(&self, sock_fd: RawFd, tag: u32, uid: u32, caller_uid: u32) -> i32 {
        match updatable_tag_socket(sock_fd, tag, uid, caller_uid) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    fn untag_socket(&self, sock_fd: RawFd) -> i32 {
        match updatable_untag_socket(sock_fd) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }
}

// ---------------------------------------------------------------------------
// ResolverHooks backed by NetworkController
// ---------------------------------------------------------------------------

pub struct ControllersResolverHooks {
    net_ctrl: Arc<NetworkController>,
}

impl ControllersResolverHooks {
    pub fn new(net_ctrl: Arc<NetworkController>) -> Self {
        Self { net_ctrl }
    }
}

impl ResolverHooks for ControllersResolverHooks {
    fn check_calling_permission(&self, _permission: &str) -> bool {
        // No longer called by DnsResolver on Android R+; AID_SYSTEM/root allowed.
        let uid = calling_uid();
        uid == 0 || uid == 1000
    }

    fn get_network_context(&self, net_id: u32, uid: u32) -> AndroidNetContext {
        let ctx = self.net_ctrl.get_network_context(net_id, uid);
        AndroidNetContext {
            app_netid: ctx.app_netid,
            app_mark: ctx.app_mark,
            dns_netid: ctx.dns_netid,
            dns_mark: ctx.dns_mark,
            uid: ctx.uid,
            flags: 0,
            pid: crate::apex_seams::NET_CONTEXT_INVALID_PID,
        }
    }

    fn is_uid_allowed(&self, net_id: u32, uid: u32) -> bool {
        self.net_ctrl.is_uid_allowed(net_id, uid)
    }

    fn log(&self, _msg: &str) {}
}

// ---------------------------------------------------------------------------
// Binder Proxy for INetdUnsolicitedEventListener
// ---------------------------------------------------------------------------

struct BinderUnsolEventListener {
    binder: StrongBinder,
    death_recipient: Mutex<Option<BinderDeathRecipient>>,
}

unsafe extern "C" fn on_unsol_listener_died(cookie: *mut c_void) {
    if cookie.is_null() {
        return;
    }
    // SAFETY: `cookie` is an `Arc<EventDeathRecipient>` raw pointer cloned at link time.
    let recipient = unsafe { Arc::from_raw(cookie as *const EventDeathRecipient) };
    recipient.binder_died();
    // Keep pointer valid until `on_unsol_listener_unlinked` frees it.
    let _ = Arc::into_raw(recipient);
}

unsafe extern "C" fn on_unsol_listener_unlinked(cookie: *mut c_void) {
    if !cookie.is_null() {
        // SAFETY: Matches `Arc::into_raw` in `link_to_death`.
        drop(unsafe { Arc::from_raw(cookie as *const EventDeathRecipient) });
    }
}

impl UnsolicitedEventListener for BinderUnsolEventListener {
    fn link_to_death(&self, recipient: Arc<EventDeathRecipient>) -> EventBinderStatus {
        let Some(dr) = BinderDeathRecipient::new(
            on_unsol_listener_died,
            Some(on_unsol_listener_unlinked),
        ) else {
            return EventBinderStatus::Other(-12);
        };
        let cookie = Arc::into_raw(recipient) as *mut c_void;
        // SAFETY: `cookie` is freed in `on_unsol_listener_unlinked` if link succeeds.
        let rc = unsafe { dr.link(&self.binder, cookie) };
        if rc != STATUS_OK {
            // Link failed: reclaim the leaked Arc immediately.
            drop(unsafe { Arc::from_raw(cookie as *const EventDeathRecipient) });
            return EventBinderStatus::from_code(rc);
        }
        *self.death_recipient.lock().unwrap_or_else(|e| e.into_inner()) = Some(dr);
        EventBinderStatus::Ok
    }

    fn on_interface_class_activity_changed(
        &self,
        is_active: bool,
        label: i32,
        timestamp: i64,
        uid: i32,
    ) -> EventBinderStatus {
        let rc = unsafe {
            transact_oneway(
                &self.binder,
                unsol_txn::ON_INTERFACE_CLASS_ACTIVITY_CHANGED,
                |p| {
                    let mut r = parcel_write_bool(p, is_active);
                    if r != STATUS_OK { return r; }
                    r = parcel_write_i32(p, label);
                    if r != STATUS_OK { return r; }
                    r = parcel_write_i64(p, timestamp);
                    if r != STATUS_OK { return r; }
                    parcel_write_i32(p, uid)
                },
            )
        };
        EventBinderStatus::from_code(rc)
    }

    fn on_quota_limit_reached(&self, alert_name: &str, if_name: &str) -> EventBinderStatus {
        let rc = unsafe {
            transact_oneway(&self.binder, unsol_txn::ON_QUOTA_LIMIT_REACHED, |p| {
                let r = parcel_write_string(p, alert_name);
                if r != STATUS_OK { return r; }
                parcel_write_string(p, if_name)
            })
        };
        EventBinderStatus::from_code(rc)
    }

    fn on_interface_dns_server_info(
        &self,
        if_name: &str,
        lifetime: i64,
        servers: &[String],
    ) -> EventBinderStatus {
        let rc = unsafe {
            transact_oneway(&self.binder, unsol_txn::ON_INTERFACE_DNS_SERVER_INFO, |p| {
                let mut r = parcel_write_string(p, if_name);
                if r != STATUS_OK { return r; }
                r = parcel_write_i64(p, lifetime);
                if r != STATUS_OK { return r; }
                parcel_write_string_array(p, servers)
            })
        };
        EventBinderStatus::from_code(rc)
    }

    fn on_interface_address_updated(
        &self,
        addr: &str,
        if_name: &str,
        flags: i32,
        scope: i32,
    ) -> EventBinderStatus {
        let rc = unsafe {
            transact_oneway(&self.binder, unsol_txn::ON_INTERFACE_ADDRESS_UPDATED, |p| {
                let mut r = parcel_write_string(p, addr);
                if r != STATUS_OK { return r; }
                r = parcel_write_string(p, if_name);
                if r != STATUS_OK { return r; }
                r = parcel_write_i32(p, flags);
                if r != STATUS_OK { return r; }
                parcel_write_i32(p, scope)
            })
        };
        EventBinderStatus::from_code(rc)
    }

    fn on_interface_address_removed(
        &self,
        addr: &str,
        if_name: &str,
        flags: i32,
        scope: i32,
    ) -> EventBinderStatus {
        let rc = unsafe {
            transact_oneway(&self.binder, unsol_txn::ON_INTERFACE_ADDRESS_REMOVED, |p| {
                let mut r = parcel_write_string(p, addr);
                if r != STATUS_OK { return r; }
                r = parcel_write_string(p, if_name);
                if r != STATUS_OK { return r; }
                r = parcel_write_i32(p, flags);
                if r != STATUS_OK { return r; }
                parcel_write_i32(p, scope)
            })
        };
        EventBinderStatus::from_code(rc)
    }

    fn on_interface_added(&self, if_name: &str) -> EventBinderStatus {
        let rc = unsafe {
            transact_oneway(&self.binder, unsol_txn::ON_INTERFACE_ADDED, |p| {
                parcel_write_string(p, if_name)
            })
        };
        EventBinderStatus::from_code(rc)
    }

    fn on_interface_removed(&self, if_name: &str) -> EventBinderStatus {
        let rc = unsafe {
            transact_oneway(&self.binder, unsol_txn::ON_INTERFACE_REMOVED, |p| {
                parcel_write_string(p, if_name)
            })
        };
        EventBinderStatus::from_code(rc)
    }

    fn on_interface_changed(&self, if_name: &str, up: bool) -> EventBinderStatus {
        let rc = unsafe {
            transact_oneway(&self.binder, unsol_txn::ON_INTERFACE_CHANGED, |p| {
                let r = parcel_write_string(p, if_name);
                if r != STATUS_OK { return r; }
                parcel_write_bool(p, up)
            })
        };
        EventBinderStatus::from_code(rc)
    }

    fn on_interface_link_state_changed(&self, if_name: &str, up: bool) -> EventBinderStatus {
        let rc = unsafe {
            transact_oneway(&self.binder, unsol_txn::ON_INTERFACE_LINK_STATE_CHANGED, |p| {
                let r = parcel_write_string(p, if_name);
                if r != STATUS_OK { return r; }
                parcel_write_bool(p, up)
            })
        };
        EventBinderStatus::from_code(rc)
    }

    fn on_route_changed(
        &self,
        updated: bool,
        route: &str,
        gateway: &str,
        if_name: &str,
    ) -> EventBinderStatus {
        let rc = unsafe {
            transact_oneway(&self.binder, unsol_txn::ON_ROUTE_CHANGED, |p| {
                let mut r = parcel_write_bool(p, updated);
                if r != STATUS_OK { return r; }
                r = parcel_write_string(p, route);
                if r != STATUS_OK { return r; }
                r = parcel_write_string(p, gateway);
                if r != STATUS_OK { return r; }
                parcel_write_string(p, if_name)
            })
        };
        EventBinderStatus::from_code(rc)
    }

    fn on_strict_cleartext_detected(&self, uid: i32, hex: &str) -> EventBinderStatus {
        let rc = unsafe {
            transact_oneway(&self.binder, unsol_txn::ON_STRICT_CLEARTEXT_DETECTED, |p| {
                let r = parcel_write_i32(p, uid);
                if r != STATUS_OK { return r; }
                parcel_write_string(p, hex)
            })
        };
        EventBinderStatus::from_code(rc)
    }
}

// ---------------------------------------------------------------------------
// Unified Controllers Container
// ---------------------------------------------------------------------------

pub struct Controllers {
    pub iptables_restore_ctrl: Arc<IptablesRestoreController>,
    pub route_ctrl: Arc<RouteController>,
    pub net_ctrl: Arc<NetworkController>,
    pub firewall_ctrl: FirewallController,
    pub bandwidth_ctrl: BandwidthController,
    pub strict_ctrl: StrictController,
    pub idletimer_ctrl: IdletimerController,
    pub tether_ctrl: TetherController,
    pub xfrm_ctrl: XfrmController,
    pub wakeup_ctrl: Mutex<WakeupController>,
    pub tcp_socket_monitor: Arc<TcpSocketMonitor>,
    pub event_reporter: Arc<EventReporter>,
}

impl Controllers {
    /// Constructs all netd controllers and initializes interface sysctls
    /// (matching `Controllers::Controllers()` in `Controllers.cpp`).
    pub fn new() -> Arc<Self> {
        InterfaceController::initialize_all();

        let iptables_restore_ctrl = Arc::new(IptablesRestoreController::new());
        let route_ctrl = Arc::new(RouteController::with_iptables_executor(Arc::new(
            IptablesToRouteAdapter(Arc::clone(&iptables_restore_ctrl)),
        )));
        let tcp_listener_cache: Arc<Mutex<Option<StrongBinder>>> = Arc::new(Mutex::new(None));
        let tcp_socket_monitor = Arc::new(TcpSocketMonitor::with_callback(Arc::new(
            move |snap| {
                if snap.net_ids.is_empty() {
                    return;
                }
                let binder = {
                    let mut guard = tcp_listener_cache.lock().unwrap_or_else(|e| e.into_inner());
                    if guard.is_none() {
                        *guard = check_service("netd_listener");
                    }
                    guard.clone()
                };
                let Some(binder) = binder else {
                    return;
                };
                let net_ids: Vec<i32> = snap.net_ids.iter().map(|&v| v as i32).collect();
                let sent: Vec<i32> = snap.sent_packets.iter().map(|&v| v as i32).collect();
                let lost: Vec<i32> = snap.lost_packets.iter().map(|&v| v as i32).collect();
                let rtts: Vec<i32> = snap.avg_rtt_us.iter().map(|&v| v as i32).collect();
                let ack_diffs = &snap.avg_sent_ack_diff_ms;
                // INetdEventListener::onTcpSocketStatsEvent is transaction code 5 (oneway).
                let rc = unsafe {
                    transact_oneway(&binder, 5, |p| {
                        let mut r = parcel_write_i32_array(p, &net_ids);
                        if r != STATUS_OK { return r; }
                        r = parcel_write_i32_array(p, &sent);
                        if r != STATUS_OK { return r; }
                        r = parcel_write_i32_array(p, &lost);
                        if r != STATUS_OK { return r; }
                        r = parcel_write_i32_array(p, &rtts);
                        if r != STATUS_OK { return r; }
                        parcel_write_i32_array(p, ack_diffs)
                    })
                };
                if rc != STATUS_OK {
                    // Drop cached dead/stale proxy so next poll re-queries service manager.
                    if let Ok(mut guard) = tcp_listener_cache.lock() {
                        *guard = None;
                    }
                }
            },
        )));
        let event_reporter = Arc::new(EventReporter::new());

        let net_delegate = Arc::new(RouteNetworkDelegate {
            route_ctrl: Arc::clone(&route_ctrl),
            tcp_monitor: Arc::clone(&tcp_socket_monitor),
        });
        let net_ctrl = Arc::new(NetworkController::with_delegate(net_delegate));

        let tether_ctrl = TetherController::with_backends(
            Box::new(IptablesToTetherAdapter(Arc::clone(&iptables_restore_ctrl))),
            Box::new(ProcSysctlBackend),
        );

        let wakeup_ctrl = WakeupController::with_runner(
            Arc::new(|_args: &WakeupReportArgs| {
                // Wakeup packets are logged via INetdEventListener when available.
            }),
            Box::new(IptablesToWakeupAdapter(Arc::clone(&iptables_restore_ctrl))),
        );

        Arc::new(Self {
            iptables_restore_ctrl,
            route_ctrl,
            net_ctrl,
            firewall_ctrl: FirewallController::new(),
            bandwidth_ctrl: BandwidthController::new(),
            strict_ctrl: StrictController::new(),
            idletimer_ctrl: IdletimerController::new(),
            tether_ctrl,
            xfrm_ctrl: XfrmController::new(),
            wakeup_ctrl: Mutex::new(wakeup_ctrl),
            tcp_socket_monitor,
            event_reporter,
        })
    }

    /// Initializes iptables child chains, module hooks, connmark `0x000FFFFF` rules,
    /// `BandwidthController`, `RouteController::init(99)`, and `XfrmController::init()`.
    ///
    /// Returns `Err((exit_code, reason))` matching `Controllers::init()` exit codes 1..=4.
    pub fn init(&self) -> Result<(), (i32, &'static str)> {
        if self.init_iptables_rules().is_err() {
            return Err((1, "Failed to initialize iptables rules"));
        }

        if self
            .bandwidth_ctrl
            .enable_bandwidth_control(self.iptables_restore_ctrl.as_ref())
            .is_err()
        {
            return Err((2, "Failed to initialize BandwidthController"));
        }

        if self.route_ctrl.init(LOCAL_NET_ID) != 0 {
            return Err((3, "Failed to initialize RouteController"));
        }

        if self.xfrm_ctrl.init().is_err() {
            return Err((4, "Failed to initialize XfrmController"));
        }

        Ok(())
    }

    fn init_iptables_rules(&self) -> Result<(), i32> {
        let ipt = self.iptables_restore_ctrl.as_ref();
        init_child_chains(ipt).map_err(|e| e.to_neg_errno())?;
        self.firewall_ctrl
            .setup_iptables_hooks(ipt)
            .map_err(|e| e.to_neg_errno())?;
        self.tether_ctrl
            .setup_iptables_hooks()
            .map_err(|e| -e.errno)?;
        self.bandwidth_ctrl
            .setup_iptables_hooks(ipt)
            .map_err(|e| e.to_neg_errno())?;
        if !self.idletimer_ctrl.setup_iptables_hooks() {
            return Err(-EREMOTEIO);
        }
        self.strict_ctrl
            .setup_iptables_hooks(ipt)
            .map_err(|e| e.to_neg_errno())?;
        setup_connmark_iptables_hooks(ipt).map_err(|e| e.to_neg_errno())?;
        Ok(())
    }

    /// Connects `WakeupController` to the running `NFLogListener`.
    pub fn init_wakeup(
        &self,
        listener: Arc<dyn NfLogListenerInterface>,
    ) -> Result<(), WakeupError> {
        let mut guard = self.wakeup_ctrl.lock().unwrap_or_else(|e| e.into_inner());
        guard.init(listener)
    }

    fn table_type_for_net_id(&self, net_id: u32) -> TableType {
        if net_id == LOCAL_NET_ID {
            TableType::LocalNetwork
        } else {
            TableType::Interface
        }
    }

    fn map_ipsec_sa_params(sa: &IpSecSaParams) -> Result<AddSaParams, i32> {
        let mode = XfrmMode::from_i32(sa.mode).map_err(|e| -e.errno)?;
        let encap_type = XfrmEncapType::from_i32(sa.encap_type).map_err(|e| -e.errno)?;
        Ok(AddSaParams {
            transform_id: sa.transform_id,
            mode,
            source_address: sa.source_address.clone(),
            destination_address: sa.destination_address.clone(),
            underlying_net_id: sa.underlying_net_id,
            spi: sa.spi,
            mark_value: sa.mark_value,
            mark_mask: sa.mark_mask,
            auth: XfrmAlgo {
                name: sa.auth_algo.clone(),
                key: sa.auth_key.clone(),
                trunc_len_bits: sa.auth_trunc_bits as u16,
            },
            crypt: XfrmAlgo {
                name: sa.crypt_algo.clone(),
                key: sa.crypt_key.clone(),
                trunc_len_bits: sa.crypt_trunc_bits as u16,
            },
            aead: XfrmAlgo {
                name: sa.aead_algo.clone(),
                key: sa.aead_key.clone(),
                trunc_len_bits: sa.aead_icv_bits as u16,
            },
            encap: XfrmEncap {
                encap_type,
                src_port: sa.encap_local_port as u16,
                dst_port: sa.encap_remote_port as u16,
            },
            xfrm_interface_id: sa.interface_id,
        })
    }
}

// ---------------------------------------------------------------------------
// NetdBackend implementation (INetd V18)
// ---------------------------------------------------------------------------

impl NetdBackend for Controllers {
    fn dump(&self, fd: RawFd, _args: &[&str]) {
        let mut out = String::new();
        out.push_str("NetworkController:\n");
        out.push_str(&self.net_ctrl.dump());
        out.push_str("\nTetherController:\n");
        out.push_str(&self.tether_ctrl.dump());
        out.push_str("\nXfrmController:\n");
        out.push_str(&self.xfrm_ctrl.dump());
        out.push_str("\nTcpSocketMonitor:\n");
        out.push_str(&self.tcp_socket_monitor.dump());
        out.push_str("\nUnsolicitedEvents:\n");
        for line in self.event_reporter.dump_unsolicited_log() {
            out.push_str("  ");
            out.push_str(&line);
            out.push('\n');
        }
        // SAFETY: Write to dump fd without taking ownership so Binder closes it.
        if fd >= 0 {
            use std::os::fd::FromRawFd;
            let mut file = unsafe { fs::File::from_raw_fd(fd) };
            let _ = file.write_all(out.as_bytes());
            let _ = std::mem::ManuallyDrop::new(file);
        }
    }

    // --- Bandwidth ---
    fn bandwidth_enable_data_saver(&self, enable: bool) -> bool {
        self.bandwidth_ctrl
            .enable_data_saver(self.iptables_restore_ctrl.as_ref(), enable)
            .is_ok()
    }

    fn bandwidth_set_interface_quota(&self, if_name: &str, bytes: i64) -> NetdResult {
        self.bandwidth_ctrl
            .set_interface_quota(self.iptables_restore_ctrl.as_ref(), if_name, bytes)
            .map_err(|e| e.to_neg_errno())
    }

    fn bandwidth_remove_interface_quota(&self, if_name: &str) -> NetdResult {
        self.bandwidth_ctrl
            .remove_interface_quota(self.iptables_restore_ctrl.as_ref(), if_name)
            .map_err(|e| e.to_neg_errno())
    }

    fn bandwidth_set_interface_alert(&self, if_name: &str, bytes: i64) -> NetdResult {
        self.bandwidth_ctrl
            .set_interface_alert(self.iptables_restore_ctrl.as_ref(), if_name, bytes)
            .map_err(|e| e.to_neg_errno())
    }

    fn bandwidth_remove_interface_alert(&self, if_name: &str) -> NetdResult {
        self.bandwidth_ctrl
            .remove_interface_alert(self.iptables_restore_ctrl.as_ref(), if_name)
            .map_err(|e| e.to_neg_errno())
    }

    fn bandwidth_set_global_alert(&self, bytes: i64) -> NetdResult {
        self.bandwidth_ctrl
            .set_global_alert(self.iptables_restore_ctrl.as_ref(), bytes)
            .map_err(|e| e.to_neg_errno())
    }

    // --- Network & Routing ---
    fn network_create_physical(&self, net_id: i32, permission: i32) -> NetdResult {
        self.net_ctrl.create_physical_network(
            net_id as u32,
            convert_aidl_permission(permission),
            false,
        )
    }

    fn network_create_vpn(&self, net_id: i32, secure: bool) -> NetdResult {
        self.net_ctrl.create_virtual_network(
            net_id as u32,
            secure,
            NativeVpnType::Legacy,
            false,
        )
    }

    fn network_create(&self, config: &NativeNetworkConfig) -> NetdResult {
        match config.network_type {
            NATIVE_NETWORK_TYPE_PHYSICAL => self.net_ctrl.create_physical_network(
                config.net_id as u32,
                convert_aidl_permission(config.permission),
                false,
            ),
            NATIVE_NETWORK_TYPE_PHYSICAL_LOCAL => self.net_ctrl.create_physical_network(
                config.net_id as u32,
                convert_aidl_permission(config.permission),
                true,
            ),
            NATIVE_NETWORK_TYPE_VIRTUAL => {
                let vpn_type = NativeVpnType::from_i32(config.vpn_type).unwrap_or(NativeVpnType::Legacy);
                self.net_ctrl.create_virtual_network(
                    config.net_id as u32,
                    config.secure,
                    vpn_type,
                    config.exclude_local_routes,
                )
            }
            _ => Err(-EINVAL),
        }
    }

    fn network_destroy(&self, net_id: i32) -> NetdResult {
        self.net_ctrl.destroy_network(net_id as u32)
    }

    fn network_add_interface(&self, net_id: i32, iface: &str) -> NetdResult {
        self.net_ctrl.add_interface_to_network(net_id as u32, iface)
    }

    fn network_remove_interface(&self, net_id: i32, iface: &str) -> NetdResult {
        self.net_ctrl
            .remove_interface_from_network(net_id as u32, iface)
    }

    fn network_add_uid_ranges(&self, net_id: i32, ranges: &[UidRangeParcel]) -> NetdResult {
        self.net_ctrl.add_users_to_network(
            net_id as u32,
            &parcels_to_uid_range_set(ranges),
            SUB_PRIORITY_HIGHEST,
        )
    }

    fn network_remove_uid_ranges(&self, net_id: i32, ranges: &[UidRangeParcel]) -> NetdResult {
        self.net_ctrl.remove_users_from_network(
            net_id as u32,
            &parcels_to_uid_range_set(ranges),
            SUB_PRIORITY_HIGHEST,
        )
    }

    fn network_add_uid_ranges_parcel(&self, config: &NativeUidRangeConfig) -> NetdResult {
        self.net_ctrl.add_users_to_network(
            config.net_id as u32,
            &parcels_to_uid_range_set(&config.uid_ranges),
            config.sub_priority,
        )
    }

    fn network_remove_uid_ranges_parcel(&self, config: &NativeUidRangeConfig) -> NetdResult {
        self.net_ctrl.remove_users_from_network(
            config.net_id as u32,
            &parcels_to_uid_range_set(&config.uid_ranges),
            config.sub_priority,
        )
    }

    fn network_reject_non_secure_vpn(&self, add: bool, ranges: &[UidRangeParcel]) -> NetdResult {
        let vec = parcels_to_uid_ranges_vec(ranges);
        let rc = if add {
            self.route_ctrl
                .add_users_to_reject_non_secure_network_rule(&vec)
        } else {
            self.route_ctrl
                .remove_users_from_reject_non_secure_network_rule(&vec)
        };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn network_add_route_parcel(&self, net_id: i32, route: &RouteInfoParcel) -> NetdResult {
        let nh = if route.next_hop.is_empty() {
            None
        } else {
            Some(route.next_hop.as_str())
        };
        let table_type = self.table_type_for_net_id(net_id as u32);
        self.net_ctrl
            .with_validated_route(net_id as u32, &route.if_name, || {
                self.route_ctrl.add_route(
                    &route.if_name,
                    &route.destination,
                    nh,
                    table_type,
                    route.mtu.max(0) as u32,
                    0,
                    route.is_local_route,
                )
            })
    }

    fn network_update_route_parcel(&self, net_id: i32, route: &RouteInfoParcel) -> NetdResult {
        let nh = if route.next_hop.is_empty() {
            None
        } else {
            Some(route.next_hop.as_str())
        };
        let table_type = self.table_type_for_net_id(net_id as u32);
        self.net_ctrl
            .with_validated_route(net_id as u32, &route.if_name, || {
                self.route_ctrl.update_route(
                    &route.if_name,
                    &route.destination,
                    nh,
                    table_type,
                    route.mtu.max(0) as u32,
                    route.is_local_route,
                )
            })
    }

    fn network_remove_route_parcel(&self, net_id: i32, route: &RouteInfoParcel) -> NetdResult {
        let nh = if route.next_hop.is_empty() {
            None
        } else {
            Some(route.next_hop.as_str())
        };
        let table_type = self.table_type_for_net_id(net_id as u32);
        self.net_ctrl
            .with_validated_route(net_id as u32, &route.if_name, || {
                self.route_ctrl.remove_route(
                    &route.if_name,
                    &route.destination,
                    nh,
                    table_type,
                    0,
                    route.is_local_route,
                )
            })
    }

    fn network_get_default(&self) -> u32 {
        self.net_ctrl.get_default_network()
    }

    fn network_set_default(&self, net_id: i32) -> NetdResult {
        self.net_ctrl.set_default_network(net_id as u32)
    }

    fn network_clear_default(&self) -> NetdResult {
        self.net_ctrl.set_default_network(0)
    }

    fn network_set_permission_for_network(&self, net_id: i32, permission: i32) -> NetdResult {
        self.net_ctrl
            .set_permission_for_networks(convert_aidl_permission(permission), &[net_id as u32])
    }

    fn network_set_permission_for_user(&self, permission: i32, uids: &[i32]) -> NetdResult {
        let u32_uids: Vec<u32> = uids.iter().map(|&u| u as u32).collect();
        self.net_ctrl
            .set_permission_for_users(convert_aidl_permission(permission), &u32_uids);
        Ok(())
    }

    fn network_clear_permission_for_user(&self, uids: &[i32]) -> NetdResult {
        let u32_uids: Vec<u32> = uids.iter().map(|&u| u as u32).collect();
        self.net_ctrl
            .set_permission_for_users(NetPermission::NONE, &u32_uids);
        Ok(())
    }

    fn network_set_protect_allow(&self, uid: i32) -> NetdResult {
        self.net_ctrl.allow_protect(uid as u32, 0)
    }

    fn network_set_protect_deny(&self, uid: i32) -> NetdResult {
        self.net_ctrl.deny_protect(uid as u32, 0)
    }

    fn network_can_protect(&self, uid: i32) -> bool {
        self.net_ctrl.can_protect(uid as u32, 0)
    }

    fn network_allow_bypass_vpn_on_network(
        &self,
        allow: bool,
        uid: i32,
        net_id: i32,
    ) -> NetdResult {
        if allow {
            self.net_ctrl.allow_protect(uid as u32, net_id as u32)
        } else {
            self.net_ctrl.deny_protect(uid as u32, net_id as u32)
        }
    }

    fn set_network_allowlist(&self, configs: &[NativeUidRangeConfig]) -> NetdResult {
        let pairs: Vec<(u32, UidRangeSet)> = configs
            .iter()
            .map(|c| (c.net_id as u32, parcels_to_uid_range_set(&c.uid_ranges)))
            .collect();
        self.net_ctrl.set_network_allowlist(&pairs)
    }

    // --- Tethering & IP forwarding ---
    fn tether_apply_dns_interfaces(&self) -> bool {
        self.tether_ctrl.apply_dns_interfaces()
    }

    fn tether_get_stats(&self) -> NetdResult<Vec<TetherStatsParcel>> {
        let stats = self.tether_ctrl.get_tether_stats().map_err(|e| -e.errno)?;
        Ok(stats
            .into_iter()
            .map(|s| {
                let if_index = self.route_ctrl.get_if_index(&s.ext_iface) as i32;
                TetherStatsParcel {
                    iface: s.ext_iface,
                    rx_bytes: s.rx_bytes,
                    rx_packets: s.rx_packets,
                    tx_bytes: s.tx_bytes,
                    tx_packets: s.tx_packets,
                    if_index,
                }
            })
            .collect())
    }

    fn tether_start(&self, dhcp_ranges: &[String]) -> NetdResult {
        self.tether_ctrl
            .start_tethering(true, dhcp_ranges)
            .map_err(|e| -e.errno)
    }

    fn tether_start_with_configuration(&self, config: &TetherConfigParcel) -> NetdResult {
        self.tether_ctrl
            .start_tethering(config.using_legacy_dns_proxy, &config.dhcp_ranges)
            .map_err(|e| -e.errno)
    }

    fn tether_stop(&self) -> NetdResult {
        self.tether_ctrl.stop_tethering().map_err(|e| -e.errno)
    }

    fn tether_is_enabled(&self) -> bool {
        self.tether_ctrl.is_tethering_started()
    }

    fn tether_interface_add(&self, if_name: &str) -> NetdResult {
        self.tether_ctrl
            .tether_interface(if_name)
            .map_err(|e| -e.errno)
    }

    fn tether_interface_remove(&self, if_name: &str) -> NetdResult {
        self.tether_ctrl
            .untether_interface(if_name)
            .map_err(|e| -e.errno)
    }

    fn tether_interface_list(&self) -> Vec<String> {
        self.tether_ctrl.get_tethered_interface_list()
    }

    fn tether_dns_set(&self, net_id: i32, dns_addrs: &[String]) -> NetdResult {
        self.tether_ctrl
            .set_dns_forwarders(net_id as u32, dns_addrs)
            .map_err(|e| -e.errno)
    }

    fn tether_dns_list(&self) -> Vec<String> {
        self.tether_ctrl.get_dns_forwarders()
    }

    fn tether_add_forward(&self, int_iface: &str, ext_iface: &str) -> NetdResult {
        self.tether_ctrl
            .enable_nat(int_iface, ext_iface)
            .map_err(|e| -e.errno)
    }

    fn tether_remove_forward(&self, int_iface: &str, ext_iface: &str) -> NetdResult {
        self.tether_ctrl
            .disable_nat(int_iface, ext_iface)
            .map_err(|e| -e.errno)
    }

    fn ipfwd_enabled(&self) -> bool {
        !self.tether_ctrl.get_ipfwd_requester_list().is_empty()
    }

    fn ipfwd_get_requester_list(&self) -> Vec<String> {
        self.tether_ctrl.get_ipfwd_requester_list()
    }

    fn ipfwd_enable_forwarding(&self, requester: &str) -> NetdResult {
        if self.tether_ctrl.enable_forwarding(requester) {
            Ok(())
        } else {
            Err(-EREMOTEIO)
        }
    }

    fn ipfwd_disable_forwarding(&self, requester: &str) -> NetdResult {
        if self.tether_ctrl.disable_forwarding(requester) {
            Ok(())
        } else {
            Err(-EREMOTEIO)
        }
    }

    fn ipfwd_add_interface_forward(&self, from_iface: &str, to_iface: &str) -> NetdResult {
        let rc = self.route_ctrl.enable_tethering(from_iface, to_iface);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn ipfwd_remove_interface_forward(&self, from_iface: &str, to_iface: &str) -> NetdResult {
        let rc = self.route_ctrl.disable_tethering(from_iface, to_iface);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    // --- Interface & sysctl ---
    fn interface_add_address(&self, if_name: &str, addr: &str, prefix_len: i32) -> NetdResult {
        if !(0..=128).contains(&prefix_len) {
            return Err(-EINVAL);
        }
        let rc = InterfaceController::add_address(if_name, addr, prefix_len as u8);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn interface_del_address(&self, if_name: &str, addr: &str, prefix_len: i32) -> NetdResult {
        if !(0..=128).contains(&prefix_len) {
            return Err(-EINVAL);
        }
        let rc = InterfaceController::del_address(if_name, addr, prefix_len as u8);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn interface_get_list(&self) -> NetdResult<Vec<String>> {
        InterfaceController::get_if_names()
    }

    fn interface_get_cfg(&self, if_name: &str) -> NetdResult<InterfaceConfigurationParcel> {
        let cfg = InterfaceController::get_cfg(if_name)?;
        Ok(InterfaceConfigurationParcel {
            if_name: cfg.if_name,
            hw_addr: cfg.hw_addr,
            ipv4_addr: cfg.ipv4_addr,
            prefix_length: cfg.prefix_length,
            flags: cfg.flags,
        })
    }

    fn interface_set_cfg(&self, cfg: &InterfaceConfigurationParcel) -> NetdResult {
        let icfg = InterfaceConfig {
            if_name: cfg.if_name.clone(),
            hw_addr: cfg.hw_addr.clone(),
            ipv4_addr: cfg.ipv4_addr.clone(),
            prefix_length: cfg.prefix_length,
            flags: cfg.flags.clone(),
        };
        InterfaceController::set_cfg(&icfg)
    }

    fn interface_set_ipv6_privacy_extensions(&self, if_name: &str, enable: bool) -> NetdResult {
        let rc = InterfaceController::set_ipv6_privacy_extensions(if_name, enable);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn interface_clear_addrs(&self, if_name: &str) -> NetdResult {
        let rc = InterfaceController::clear_addrs(if_name);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn interface_set_enable_ipv6(&self, if_name: &str, enable: bool) -> NetdResult {
        let rc = InterfaceController::set_enable_ipv6(if_name, enable);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn interface_set_mtu(&self, if_name: &str, mtu: i32) -> NetdResult {
        if mtu <= 0 {
            return Err(-EINVAL);
        }
        let rc = InterfaceController::set_mtu_ioctl(if_name, mtu as u32);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn set_ipv6_addr_gen_mode(&self, if_name: &str, mode: i32) -> NetdResult {
        let rc = InterfaceController::set_ipv6_addr_gen_mode(if_name, mode);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn get_proc_sys_net(
        &self,
        ip_version: i32,
        which: i32,
        if_name: &str,
        parameter: &str,
    ) -> NetdResult<String> {
        let family = match ip_version {
            INETD_IPV4 => "ipv4",
            INETD_IPV6 => "ipv6",
            _ => return Err(-EAFNOSUPPORT),
        };
        let cat = match which {
            INETD_CONF => "conf",
            INETD_NEIGH => "neigh",
            _ => return Err(-EINVAL),
        };
        InterfaceController::get_proc_sys_net(family, cat, if_name, parameter)
    }

    fn set_proc_sys_net(
        &self,
        ip_version: i32,
        which: i32,
        if_name: &str,
        parameter: &str,
        value: &str,
    ) -> NetdResult {
        let family = match ip_version {
            INETD_IPV4 => "ipv4",
            INETD_IPV6 => "ipv6",
            _ => return Err(-EAFNOSUPPORT),
        };
        let cat = match which {
            INETD_CONF => "conf",
            INETD_NEIGH => "neigh",
            _ => return Err(-EINVAL),
        };
        let rc = InterfaceController::set_proc_sys_net(family, cat, if_name, parameter, value);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn set_tcp_rw_memory_size(&self, rmem: &str, wmem: &str) -> NetdResult {
        fs::write(TCP_RMEM_PROC_FILE, rmem.as_bytes())
            .map_err(|e| -e.raw_os_error().unwrap_or(EIO))?;
        fs::write(TCP_WMEM_PROC_FILE, wmem.as_bytes())
            .map_err(|e| -e.raw_os_error().unwrap_or(EIO))?;
        Ok(())
    }

    // --- Firewall / Idletimer / Strict / Wakeup ---
    fn firewall_set_firewall_type(&self, firewall_type: i32) -> NetdResult {
        let ftype = FirewallType::from_i32(firewall_type).ok_or(-EINVAL)?;
        self.firewall_ctrl
            .set_firewall_type(self.iptables_restore_ctrl.as_ref(), ftype)
            .map_err(|e| e.to_neg_errno())
    }

    fn firewall_set_interface_rule(&self, if_name: &str, rule: i32) -> NetdResult {
        let frule = FirewallRule::from_i32(rule).ok_or(-EINVAL)?;
        self.firewall_ctrl
            .set_interface_rule(self.iptables_restore_ctrl.as_ref(), if_name, frule)
            .map_err(|e| e.to_neg_errno())
    }

    fn wakeup_add_interface(
        &self,
        if_name: &str,
        prefix: &str,
        mark: i32,
        mask: i32,
    ) -> NetdResult {
        let guard = self.wakeup_ctrl.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .add_interface(if_name, prefix, mark as u32, mask as u32)
            .map_err(|e| -e.errno)
    }

    fn wakeup_del_interface(
        &self,
        if_name: &str,
        prefix: &str,
        mark: i32,
        mask: i32,
    ) -> NetdResult {
        let guard = self.wakeup_ctrl.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .del_interface(if_name, prefix, mark as u32, mask as u32)
            .map_err(|e| -e.errno)
    }

    fn idletimer_add_interface(
        &self,
        if_name: &str,
        timeout: i32,
        class_label: &str,
    ) -> NetdResult {
        if timeout < 0 {
            return Err(-EINVAL);
        }
        self.idletimer_ctrl
            .add_interface_idletimer(
                self.iptables_restore_ctrl.as_ref(),
                if_name,
                timeout as u32,
                class_label,
            )
            .map_err(|e| e.to_neg_errno())
    }

    fn idletimer_remove_interface(
        &self,
        if_name: &str,
        timeout: i32,
        class_label: &str,
    ) -> NetdResult {
        if timeout < 0 {
            return Err(-EINVAL);
        }
        self.idletimer_ctrl
            .remove_interface_idletimer(
                self.iptables_restore_ctrl.as_ref(),
                if_name,
                timeout as u32,
                class_label,
            )
            .map_err(|e| e.to_neg_errno())
    }

    fn strict_uid_cleartext_penalty(&self, uid: i32, policy_penalty: i32) -> NetdResult {
        if uid < 0 {
            return Err(-EINVAL);
        }
        let penalty = StrictPenalty::from_i32(policy_penalty);
        self.strict_ctrl
            .set_uid_cleartext_penalty(self.iptables_restore_ctrl.as_ref(), uid as u32, penalty)
            .map_err(|e| e.to_neg_errno())
    }

    // --- IPsec (XfrmController) ---
    fn ipsec_set_encap_socket_owner(&self, sock_fd: RawFd, new_uid: i32) -> NetdResult {
        if new_uid < 0 {
            return Err(-EINVAL);
        }
        XfrmController::ip_sec_set_encap_socket_owner(sock_fd, new_uid as u32, calling_uid())
            .map_err(|e| -e.errno)
    }

    fn ipsec_allocate_spi(
        &self,
        transform_id: i32,
        local_addr: &str,
        remote_addr: &str,
        in_spi: i32,
    ) -> NetdResult<i32> {
        self.xfrm_ctrl
            .ip_sec_allocate_spi(transform_id, local_addr, remote_addr, in_spi)
            .map_err(|e| -e.errno)
    }

    fn ipsec_add_security_association(&self, sa: &IpSecSaParams) -> NetdResult {
        let params = Self::map_ipsec_sa_params(sa)?;
        self.xfrm_ctrl
            .ip_sec_add_security_association(&params)
            .map_err(|e| -e.errno)
    }

    fn ipsec_delete_security_association(
        &self,
        transform_id: i32,
        src_addr: &str,
        dst_addr: &str,
        spi: i32,
        mark_value: i32,
        mark_mask: i32,
        interface_id: i32,
    ) -> NetdResult {
        self.xfrm_ctrl
            .ip_sec_delete_security_association(
                transform_id,
                src_addr,
                dst_addr,
                spi,
                mark_value,
                mark_mask,
                interface_id,
            )
            .map_err(|e| -e.errno)
    }

    fn ipsec_apply_transport_mode_transform(
        &self,
        sock_fd: RawFd,
        transform_id: i32,
        direction: i32,
        src_addr: &str,
        dst_addr: &str,
        spi: i32,
    ) -> NetdResult {
        let dir = XfrmDirection::from_i32(direction).map_err(|e| -e.errno)?;
        XfrmController::ip_sec_apply_transport_mode_transform(
            sock_fd,
            transform_id,
            dir,
            src_addr,
            dst_addr,
            spi,
        )
        .map_err(|e| -e.errno)
    }

    fn ipsec_remove_transport_mode_transform(&self, sock_fd: RawFd) -> NetdResult {
        XfrmController::ip_sec_remove_transport_mode_transform(sock_fd).map_err(|e| -e.errno)
    }

    fn ipsec_add_security_policy(&self, sp: &IpSecSpParams) -> NetdResult {
        let dir = XfrmDirection::from_i32(sp.direction).map_err(|e| -e.errno)?;
        self.xfrm_ctrl
            .ip_sec_add_security_policy(
                sp.transform_id,
                sp.sel_addr_family as u16,
                dir,
                &sp.tmpl_src_address,
                &sp.tmpl_dst_address,
                sp.spi,
                sp.mark_value,
                sp.mark_mask,
                sp.interface_id,
            )
            .map_err(|e| -e.errno)
    }

    fn ipsec_update_security_policy(&self, sp: &IpSecSpParams) -> NetdResult {
        let dir = XfrmDirection::from_i32(sp.direction).map_err(|e| -e.errno)?;
        self.xfrm_ctrl
            .ip_sec_update_security_policy(
                sp.transform_id,
                sp.sel_addr_family as u16,
                dir,
                &sp.tmpl_src_address,
                &sp.tmpl_dst_address,
                sp.spi,
                sp.mark_value,
                sp.mark_mask,
                sp.interface_id,
            )
            .map_err(|e| -e.errno)
    }

    fn ipsec_delete_security_policy(
        &self,
        transform_id: i32,
        sel_addr_family: i32,
        direction: i32,
        mark_value: i32,
        mark_mask: i32,
        interface_id: i32,
    ) -> NetdResult {
        let dir = XfrmDirection::from_i32(direction).map_err(|e| -e.errno)?;
        self.xfrm_ctrl
            .ip_sec_delete_security_policy(
                transform_id,
                sel_addr_family as u16,
                dir,
                mark_value,
                mark_mask,
                interface_id,
            )
            .map_err(|e| -e.errno)
    }

    fn ipsec_add_tunnel_interface(
        &self,
        device_name: &str,
        local_addr: &str,
        remote_addr: &str,
        ikey: i32,
        okey: i32,
        interface_id: i32,
    ) -> NetdResult {
        self.xfrm_ctrl
            .ip_sec_add_tunnel_interface(
                device_name,
                local_addr,
                remote_addr,
                ikey,
                okey,
                interface_id,
            )
            .map_err(|e| -e.errno)
    }

    fn ipsec_update_tunnel_interface(
        &self,
        device_name: &str,
        local_addr: &str,
        remote_addr: &str,
        ikey: i32,
        okey: i32,
        interface_id: i32,
    ) -> NetdResult {
        self.xfrm_ctrl
            .ip_sec_update_tunnel_interface(
                device_name,
                local_addr,
                remote_addr,
                ikey,
                okey,
                interface_id,
            )
            .map_err(|e| -e.errno)
    }

    fn ipsec_remove_tunnel_interface(&self, device_name: &str) -> NetdResult {
        self.xfrm_ctrl
            .ip_sec_remove_tunnel_interface(device_name)
            .map_err(|e| -e.errno)
    }

    fn ipsec_migrate(&self, info: &IpSecMigrateInfoParcel) -> NetdResult {
        let dir = XfrmDirection::from_i32(info.direction).map_err(|e| -e.errno)?;
        self.xfrm_ctrl
            .ip_sec_migrate(
                info.request_id,
                info.sel_addr_family as u16,
                dir,
                &info.old_source_address,
                &info.old_destination_address,
                &info.new_source_address,
                &info.new_destination_address,
                info.interface_id,
            )
            .map_err(|e| -e.errno)
    }

    // --- Events ---
    fn register_unsolicited_event_listener(&self, listener: StrongBinder) {
        let proxy = Arc::new(BinderUnsolEventListener {
            binder: listener,
            death_recipient: Mutex::new(None),
        });
        let _ = self.event_reporter.register_unsol_event_listener(proxy);
    }
}

// ---------------------------------------------------------------------------
// HalBackend implementation (android.system.net.netd.INetd V1)
// ---------------------------------------------------------------------------

impl HalBackend for Controllers {
    fn create_physical_oem_network(&self, permission: u8) -> Result<u32, i32> {
        self.net_ctrl
            .create_physical_oem_network(convert_aidl_permission(permission as i32))
    }

    fn destroy_network(&self, net_id: u32) -> Result<(), i32> {
        self.net_ctrl.destroy_network(net_id)
    }

    fn add_route(
        &self,
        net_id: u32,
        ifname: &str,
        destination: &str,
        nexthop: Option<&str>,
    ) -> Result<(), i32> {
        let table_type = self.table_type_for_net_id(net_id);
        self.net_ctrl.with_validated_route(net_id, ifname, || {
            self.route_ctrl
                .add_route(ifname, destination, nexthop, table_type, 0, 0, false)
        })
    }

    fn remove_route(
        &self,
        net_id: u32,
        ifname: &str,
        destination: &str,
        nexthop: Option<&str>,
    ) -> Result<(), i32> {
        let table_type = self.table_type_for_net_id(net_id);
        self.net_ctrl.with_validated_route(net_id, ifname, || {
            self.route_ctrl
                .remove_route(ifname, destination, nexthop, table_type, 0, false)
        })
    }

    fn add_interface_to_network(&self, net_id: u32, ifname: &str) -> Result<(), i32> {
        self.net_ctrl.add_interface_to_network(net_id, ifname)
    }

    fn remove_interface_from_network(&self, net_id: u32, ifname: &str) -> Result<(), i32> {
        self.net_ctrl.remove_interface_from_network(net_id, ifname)
    }

    fn get_network_for_interface(&self, ifname: &str) -> u32 {
        self.net_ctrl.get_network_for_interface(ifname)
    }

    fn enable_forwarding(&self, requester: &str) -> bool {
        self.tether_ctrl.enable_forwarding(requester)
    }

    fn disable_forwarding(&self, requester: &str) -> bool {
        self.tether_ctrl.disable_forwarding(requester)
    }

    fn enable_tethering(&self, input_if: &str, output_if: &str) -> Result<(), i32> {
        let rc = self.route_ctrl.enable_tethering(input_if, output_if);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn disable_tethering(&self, input_if: &str, output_if: &str) -> Result<(), i32> {
        let rc = self.route_ctrl.disable_tethering(input_if, output_if);
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    fn ipsec_set_encap_socket_owner(&self, sock_fd: RawFd, new_uid: i32) -> Result<(), i32> {
        NetdBackend::ipsec_set_encap_socket_owner(self, sock_fd, new_uid)
    }

    fn ipsec_allocate_spi(
        &self,
        transform_id: i32,
        local_addr: &str,
        remote_addr: &str,
        in_spi: i32,
    ) -> Result<i32, i32> {
        NetdBackend::ipsec_allocate_spi(self, transform_id, local_addr, remote_addr, in_spi)
    }

    fn ipsec_add_security_association(&self, sa: &IpSecSaParams) -> Result<(), i32> {
        NetdBackend::ipsec_add_security_association(self, sa)
    }

    fn ipsec_delete_security_association(
        &self,
        transform_id: i32,
        src_addr: &str,
        dst_addr: &str,
        spi: i32,
        mark_value: i32,
        mark_mask: i32,
        interface_id: i32,
    ) -> Result<(), i32> {
        NetdBackend::ipsec_delete_security_association(
            self,
            transform_id,
            src_addr,
            dst_addr,
            spi,
            mark_value,
            mark_mask,
            interface_id,
        )
    }

    fn ipsec_apply_transport_mode_transform(
        &self,
        sock_fd: RawFd,
        transform_id: i32,
        direction: i32,
        src_addr: &str,
        dst_addr: &str,
        spi: i32,
    ) -> Result<(), i32> {
        NetdBackend::ipsec_apply_transport_mode_transform(
            self,
            sock_fd,
            transform_id,
            direction,
            src_addr,
            dst_addr,
            spi,
        )
    }

    fn ipsec_remove_transport_mode_transform(&self, sock_fd: RawFd) -> Result<(), i32> {
        NetdBackend::ipsec_remove_transport_mode_transform(self, sock_fd)
    }

    fn ipsec_add_security_policy(&self, sp: &IpSecSpParams) -> Result<(), i32> {
        NetdBackend::ipsec_add_security_policy(self, sp)
    }

    fn ipsec_update_security_policy(&self, sp: &IpSecSpParams) -> Result<(), i32> {
        NetdBackend::ipsec_update_security_policy(self, sp)
    }

    fn ipsec_delete_security_policy(
        &self,
        transform_id: i32,
        sel_addr_family: i32,
        direction: i32,
        mark_value: i32,
        mark_mask: i32,
        interface_id: i32,
    ) -> Result<(), i32> {
        NetdBackend::ipsec_delete_security_policy(
            self,
            transform_id,
            sel_addr_family,
            direction,
            mark_value,
            mark_mask,
            interface_id,
        )
    }
}
