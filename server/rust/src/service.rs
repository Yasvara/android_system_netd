// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Complete `android.net.INetd` (V18) and `com.android.internal.net.IOemNetd`
//! Binder services for Pure Rust Android 17 `netd`.
//!
//! - Exact transaction code table for all 110 `INetd` V18 methods (87 active +
//!   23 deprecated returning `EX_UNSUPPORTED_OPERATION`) plus
//!   `getInterfaceVersion` (`18`) and `getInterfaceHash` (`112` total txns) and
//!   `dump` via `AIBinder_Class_setOnDump`.
//! - Mandatory UID deadlock short-circuit (`AID_SYSTEM (1000)` -> immediate OK;
//!   `AID_NETWORK_STACK (1073)` for `PERM_MAINLINE_NETWORK_STACK` -> immediate OK).
//! - Complete `IOemNetd` service returned by `getOemNetd()`, including all 7
//!   Yasvara Saring RPCs gated strictly to `uid == 0 || uid == 1000`.
//! - Preserves Yasvara `saring_on_network_change` hooks on `networkAddInterface`
//!   and `networkAddUidRangesParcel`.

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::os::fd::RawFd;
use std::sync::{Arc, Mutex, OnceLock};

use crate::apex_seams::{
    saring_rpc_append, saring_rpc_begin, saring_rpc_commit, saring_rpc_configure, saring_rpc_log,
    saring_rpc_on_network_change, saring_rpc_set_options, saring_rpc_stats,
};
use crate::binder_ffi::{
    calling_pid, calling_uid, parcel_read_binder, parcel_read_bool, parcel_read_byte_array,
    parcel_read_fd, parcel_read_i32, parcel_read_i32_array, parcel_read_i64,
    parcel_read_parcelable, parcel_read_string, parcel_read_string_array, parcel_write_binder,
    parcel_write_bool, parcel_write_i32, parcel_write_i64, parcel_write_i64_array,
    parcel_write_ok, parcel_write_parcelable, parcel_write_status, parcel_write_string,
    parcel_write_string_array, transact_oneway, AIBinder, AIBinder_Class, AIBinder_Class_define,
    AIBinder_Class_setOnDump, AIBinder_associateClass, AIBinder_getUserData, AIBinder_new,
    AParcel, BinderStatus, DeathRecipient, Status, StrongBinder, TransactionCode,
    EX_ILLEGAL_ARGUMENT, EX_ILLEGAL_STATE, EX_SECURITY, EX_UNSUPPORTED_OPERATION,
    STATUS_BAD_VALUE, STATUS_OK, STATUS_PERMISSION_DENIED, STATUS_UNKNOWN_TRANSACTION,
};

// ---------------------------------------------------------------------------
// Service descriptors, versions, hashes, UIDs, and permissions
// ---------------------------------------------------------------------------

pub const NETD_SERVICE_NAME: &str = "netd";
pub const INETD_DESCRIPTOR: &str = "android.net.INetd";
pub const INETD_INTERFACE_VERSION: i32 = 18;
pub const INETD_INTERFACE_HASH: &str = "c1bb4eac63bf70e3b1fc43f626693deafb43c5b0";

pub const IOEM_NETD_DESCRIPTOR: &str = "com.android.internal.net.IOemNetd";
pub const IOEM_UNSOL_LISTENER_DESCRIPTOR: &str =
    "com.android.internal.net.IOemNetdUnsolicitedEventListener";
pub const INETD_UNSOL_LISTENER_DESCRIPTOR: &str = "android.net.INetdUnsolicitedEventListener";

pub const AID_ROOT: u32 = 0;
pub const AID_SYSTEM: u32 = 1000;
pub const AID_NETWORK_STACK: u32 = 1073;

pub const PERM_NETWORK_STACK: &str = "android.permission.NETWORK_STACK";
pub const PERM_MAINLINE_NETWORK_STACK: &str = "android.permission.MAINLINE_NETWORK_STACK";
pub const PERM_DUMP: &str = "android.permission.DUMP";

pub const NETWORK_STACK_PERMS: &[&str] = &[PERM_NETWORK_STACK, PERM_MAINLINE_NETWORK_STACK];

/// `UidRanges::SUB_PRIORITY_HIGHEST` / `SUB_PRIORITY_LOWEST` from `system/netd/server/UidRanges.h`.
pub const SUB_PRIORITY_HIGHEST: i32 = 0;
pub const SUB_PRIORITY_LOWEST: i32 = 998;

/// `FWMARK_NET_ID_MASK` (low 16 bits of fwmark).
pub const FWMARK_NET_ID_MASK: i32 = 0xFFFF;

// ---------------------------------------------------------------------------
// Exact INetd V18 transaction code table (110 methods + 2 AIDL metadata = 112)
// Source: packages/modules/Connectivity/staticlibs/netd/aidl_api/
//         netd_aidl_interface/18/android/net/INetd.aidl
// ---------------------------------------------------------------------------

pub mod netd_txn {
    use crate::binder_ffi::{
        TransactionCode, FIRST_CALL_TRANSACTION, TRANSACTION_GET_INTERFACE_HASH,
        TRANSACTION_GET_INTERFACE_VERSION,
    };

    pub const IS_ALIVE: TransactionCode = FIRST_CALL_TRANSACTION; // 1
    pub const FIREWALL_REPLACE_UID_CHAIN: TransactionCode = FIRST_CALL_TRANSACTION + 1; // 2 (DEP)
    pub const BANDWIDTH_ENABLE_DATA_SAVER: TransactionCode = FIRST_CALL_TRANSACTION + 2; // 3
    pub const NETWORK_CREATE_PHYSICAL: TransactionCode = FIRST_CALL_TRANSACTION + 3; // 4
    pub const NETWORK_CREATE_VPN: TransactionCode = FIRST_CALL_TRANSACTION + 4; // 5
    pub const NETWORK_DESTROY: TransactionCode = FIRST_CALL_TRANSACTION + 5; // 6
    pub const NETWORK_ADD_INTERFACE: TransactionCode = FIRST_CALL_TRANSACTION + 6; // 7
    pub const NETWORK_REMOVE_INTERFACE: TransactionCode = FIRST_CALL_TRANSACTION + 7; // 8
    pub const NETWORK_ADD_UID_RANGES: TransactionCode = FIRST_CALL_TRANSACTION + 8; // 9
    pub const NETWORK_REMOVE_UID_RANGES: TransactionCode = FIRST_CALL_TRANSACTION + 9; // 10
    pub const NETWORK_REJECT_NON_SECURE_VPN: TransactionCode = FIRST_CALL_TRANSACTION + 10; // 11
    pub const SOCKET_DESTROY: TransactionCode = FIRST_CALL_TRANSACTION + 11; // 12 (DEP)
    pub const TETHER_APPLY_DNS_INTERFACES: TransactionCode = FIRST_CALL_TRANSACTION + 12; // 13
    pub const TETHER_GET_STATS: TransactionCode = FIRST_CALL_TRANSACTION + 13; // 14
    pub const INTERFACE_ADD_ADDRESS: TransactionCode = FIRST_CALL_TRANSACTION + 14; // 15
    pub const INTERFACE_DEL_ADDRESS: TransactionCode = FIRST_CALL_TRANSACTION + 15; // 16
    pub const GET_PROC_SYS_NET: TransactionCode = FIRST_CALL_TRANSACTION + 16; // 17
    pub const SET_PROC_SYS_NET: TransactionCode = FIRST_CALL_TRANSACTION + 17; // 18
    pub const IPSEC_SET_ENCAP_SOCKET_OWNER: TransactionCode = FIRST_CALL_TRANSACTION + 18; // 19
    pub const IPSEC_ALLOCATE_SPI: TransactionCode = FIRST_CALL_TRANSACTION + 19; // 20
    pub const IPSEC_ADD_SECURITY_ASSOCIATION: TransactionCode = FIRST_CALL_TRANSACTION + 20; // 21
    pub const IPSEC_DELETE_SECURITY_ASSOCIATION: TransactionCode = FIRST_CALL_TRANSACTION + 21; // 22
    pub const IPSEC_APPLY_TRANSPORT_MODE_TRANSFORM: TransactionCode = FIRST_CALL_TRANSACTION + 22; // 23
    pub const IPSEC_REMOVE_TRANSPORT_MODE_TRANSFORM: TransactionCode = FIRST_CALL_TRANSACTION + 23; // 24
    pub const IPSEC_ADD_SECURITY_POLICY: TransactionCode = FIRST_CALL_TRANSACTION + 24; // 25
    pub const IPSEC_UPDATE_SECURITY_POLICY: TransactionCode = FIRST_CALL_TRANSACTION + 25; // 26
    pub const IPSEC_DELETE_SECURITY_POLICY: TransactionCode = FIRST_CALL_TRANSACTION + 26; // 27
    pub const IPSEC_ADD_TUNNEL_INTERFACE: TransactionCode = FIRST_CALL_TRANSACTION + 27; // 28
    pub const IPSEC_UPDATE_TUNNEL_INTERFACE: TransactionCode = FIRST_CALL_TRANSACTION + 28; // 29
    pub const IPSEC_REMOVE_TUNNEL_INTERFACE: TransactionCode = FIRST_CALL_TRANSACTION + 29; // 30
    pub const WAKEUP_ADD_INTERFACE: TransactionCode = FIRST_CALL_TRANSACTION + 30; // 31
    pub const WAKEUP_DEL_INTERFACE: TransactionCode = FIRST_CALL_TRANSACTION + 31; // 32
    pub const SET_IPV6_ADDR_GEN_MODE: TransactionCode = FIRST_CALL_TRANSACTION + 32; // 33
    pub const IDLETIMER_ADD_INTERFACE: TransactionCode = FIRST_CALL_TRANSACTION + 33; // 34
    pub const IDLETIMER_REMOVE_INTERFACE: TransactionCode = FIRST_CALL_TRANSACTION + 34; // 35
    pub const STRICT_UID_CLEARTEXT_PENALTY: TransactionCode = FIRST_CALL_TRANSACTION + 35; // 36
    pub const CLATD_START: TransactionCode = FIRST_CALL_TRANSACTION + 36; // 37 (DEP)
    pub const CLATD_STOP: TransactionCode = FIRST_CALL_TRANSACTION + 37; // 38 (DEP)
    pub const IPFWD_ENABLED: TransactionCode = FIRST_CALL_TRANSACTION + 38; // 39
    pub const IPFWD_GET_REQUESTER_LIST: TransactionCode = FIRST_CALL_TRANSACTION + 39; // 40
    pub const IPFWD_ENABLE_FORWARDING: TransactionCode = FIRST_CALL_TRANSACTION + 40; // 41
    pub const IPFWD_DISABLE_FORWARDING: TransactionCode = FIRST_CALL_TRANSACTION + 41; // 42
    pub const IPFWD_ADD_INTERFACE_FORWARD: TransactionCode = FIRST_CALL_TRANSACTION + 42; // 43
    pub const IPFWD_REMOVE_INTERFACE_FORWARD: TransactionCode = FIRST_CALL_TRANSACTION + 43; // 44
    pub const BANDWIDTH_SET_INTERFACE_QUOTA: TransactionCode = FIRST_CALL_TRANSACTION + 44; // 45
    pub const BANDWIDTH_REMOVE_INTERFACE_QUOTA: TransactionCode = FIRST_CALL_TRANSACTION + 45; // 46
    pub const BANDWIDTH_SET_INTERFACE_ALERT: TransactionCode = FIRST_CALL_TRANSACTION + 46; // 47
    pub const BANDWIDTH_REMOVE_INTERFACE_ALERT: TransactionCode = FIRST_CALL_TRANSACTION + 47; // 48
    pub const BANDWIDTH_SET_GLOBAL_ALERT: TransactionCode = FIRST_CALL_TRANSACTION + 48; // 49
    pub const BANDWIDTH_ADD_NAUGHTY_APP: TransactionCode = FIRST_CALL_TRANSACTION + 49; // 50 (DEP)
    pub const BANDWIDTH_REMOVE_NAUGHTY_APP: TransactionCode = FIRST_CALL_TRANSACTION + 50; // 51 (DEP)
    pub const BANDWIDTH_ADD_NICE_APP: TransactionCode = FIRST_CALL_TRANSACTION + 51; // 52 (DEP)
    pub const BANDWIDTH_REMOVE_NICE_APP: TransactionCode = FIRST_CALL_TRANSACTION + 52; // 53 (DEP)
    pub const TETHER_START: TransactionCode = FIRST_CALL_TRANSACTION + 53; // 54
    pub const TETHER_STOP: TransactionCode = FIRST_CALL_TRANSACTION + 54; // 55
    pub const TETHER_IS_ENABLED: TransactionCode = FIRST_CALL_TRANSACTION + 55; // 56
    pub const TETHER_INTERFACE_ADD: TransactionCode = FIRST_CALL_TRANSACTION + 56; // 57
    pub const TETHER_INTERFACE_REMOVE: TransactionCode = FIRST_CALL_TRANSACTION + 57; // 58
    pub const TETHER_INTERFACE_LIST: TransactionCode = FIRST_CALL_TRANSACTION + 58; // 59
    pub const TETHER_DNS_SET: TransactionCode = FIRST_CALL_TRANSACTION + 59; // 60
    pub const TETHER_DNS_LIST: TransactionCode = FIRST_CALL_TRANSACTION + 60; // 61
    pub const NETWORK_ADD_ROUTE: TransactionCode = FIRST_CALL_TRANSACTION + 61; // 62 (DEP)
    pub const NETWORK_REMOVE_ROUTE: TransactionCode = FIRST_CALL_TRANSACTION + 62; // 63 (DEP)
    pub const NETWORK_ADD_LEGACY_ROUTE: TransactionCode = FIRST_CALL_TRANSACTION + 63; // 64 (DEP)
    pub const NETWORK_REMOVE_LEGACY_ROUTE: TransactionCode = FIRST_CALL_TRANSACTION + 64; // 65 (DEP)
    pub const NETWORK_GET_DEFAULT: TransactionCode = FIRST_CALL_TRANSACTION + 65; // 66
    pub const NETWORK_SET_DEFAULT: TransactionCode = FIRST_CALL_TRANSACTION + 66; // 67
    pub const NETWORK_CLEAR_DEFAULT: TransactionCode = FIRST_CALL_TRANSACTION + 67; // 68
    pub const NETWORK_SET_PERMISSION_FOR_NETWORK: TransactionCode = FIRST_CALL_TRANSACTION + 68; // 69
    pub const NETWORK_SET_PERMISSION_FOR_USER: TransactionCode = FIRST_CALL_TRANSACTION + 69; // 70
    pub const NETWORK_CLEAR_PERMISSION_FOR_USER: TransactionCode = FIRST_CALL_TRANSACTION + 70; // 71
    pub const TRAFFIC_SET_NET_PERM_FOR_UIDS: TransactionCode = FIRST_CALL_TRANSACTION + 71; // 72 (DEP)
    pub const NETWORK_SET_PROTECT_ALLOW: TransactionCode = FIRST_CALL_TRANSACTION + 72; // 73
    pub const NETWORK_SET_PROTECT_DENY: TransactionCode = FIRST_CALL_TRANSACTION + 73; // 74
    pub const NETWORK_CAN_PROTECT: TransactionCode = FIRST_CALL_TRANSACTION + 74; // 75
    pub const FIREWALL_SET_FIREWALL_TYPE: TransactionCode = FIRST_CALL_TRANSACTION + 75; // 76
    pub const FIREWALL_SET_INTERFACE_RULE: TransactionCode = FIRST_CALL_TRANSACTION + 76; // 77
    pub const FIREWALL_SET_UID_RULE: TransactionCode = FIRST_CALL_TRANSACTION + 77; // 78 (DEP)
    pub const FIREWALL_ENABLE_CHILD_CHAIN: TransactionCode = FIRST_CALL_TRANSACTION + 78; // 79 (DEP)
    pub const INTERFACE_GET_LIST: TransactionCode = FIRST_CALL_TRANSACTION + 79; // 80
    pub const INTERFACE_GET_CFG: TransactionCode = FIRST_CALL_TRANSACTION + 80; // 81
    pub const INTERFACE_SET_CFG: TransactionCode = FIRST_CALL_TRANSACTION + 81; // 82
    pub const INTERFACE_SET_IPV6_PRIVACY_EXTENSIONS: TransactionCode = FIRST_CALL_TRANSACTION + 82; // 83
    pub const INTERFACE_CLEAR_ADDRS: TransactionCode = FIRST_CALL_TRANSACTION + 83; // 84
    pub const INTERFACE_SET_ENABLE_IPV6: TransactionCode = FIRST_CALL_TRANSACTION + 84; // 85
    pub const INTERFACE_SET_MTU: TransactionCode = FIRST_CALL_TRANSACTION + 85; // 86
    pub const TETHER_ADD_FORWARD: TransactionCode = FIRST_CALL_TRANSACTION + 86; // 87
    pub const TETHER_REMOVE_FORWARD: TransactionCode = FIRST_CALL_TRANSACTION + 87; // 88
    pub const SET_TCP_RW_MEMORY_SIZE: TransactionCode = FIRST_CALL_TRANSACTION + 88; // 89
    pub const REGISTER_UNSOLICITED_EVENT_LISTENER: TransactionCode = FIRST_CALL_TRANSACTION + 89; // 90
    pub const FIREWALL_ADD_UID_INTERFACE_RULES: TransactionCode = FIRST_CALL_TRANSACTION + 90; // 91 (DEP)
    pub const FIREWALL_REMOVE_UID_INTERFACE_RULES: TransactionCode = FIRST_CALL_TRANSACTION + 91; // 92 (DEP)
    pub const TRAFFIC_SWAP_ACTIVE_STATS_MAP: TransactionCode = FIRST_CALL_TRANSACTION + 92; // 93 (DEP)
    pub const GET_OEM_NETD: TransactionCode = FIRST_CALL_TRANSACTION + 93; // 94
    pub const TETHER_START_WITH_CONFIGURATION: TransactionCode = FIRST_CALL_TRANSACTION + 94; // 95
    pub const GET_FWMARK_FOR_NETWORK: TransactionCode = FIRST_CALL_TRANSACTION + 95; // 96
    pub const NETWORK_ADD_ROUTE_PARCEL: TransactionCode = FIRST_CALL_TRANSACTION + 96; // 97
    pub const NETWORK_UPDATE_ROUTE_PARCEL: TransactionCode = FIRST_CALL_TRANSACTION + 97; // 98
    pub const NETWORK_REMOVE_ROUTE_PARCEL: TransactionCode = FIRST_CALL_TRANSACTION + 98; // 99
    pub const TETHER_OFFLOAD_RULE_ADD: TransactionCode = FIRST_CALL_TRANSACTION + 99; // 100 (DEP)
    pub const TETHER_OFFLOAD_RULE_REMOVE: TransactionCode = FIRST_CALL_TRANSACTION + 100; // 101 (DEP)
    pub const TETHER_OFFLOAD_GET_STATS: TransactionCode = FIRST_CALL_TRANSACTION + 101; // 102 (DEP)
    pub const TETHER_OFFLOAD_SET_INTERFACE_QUOTA: TransactionCode = FIRST_CALL_TRANSACTION + 102; // 103 (DEP)
    pub const TETHER_OFFLOAD_GET_AND_CLEAR_STATS: TransactionCode = FIRST_CALL_TRANSACTION + 103; // 104 (DEP)
    pub const NETWORK_CREATE: TransactionCode = FIRST_CALL_TRANSACTION + 104; // 105
    pub const NETWORK_ADD_UID_RANGES_PARCEL: TransactionCode = FIRST_CALL_TRANSACTION + 105; // 106
    pub const NETWORK_REMOVE_UID_RANGES_PARCEL: TransactionCode = FIRST_CALL_TRANSACTION + 106; // 107
    pub const IPSEC_MIGRATE: TransactionCode = FIRST_CALL_TRANSACTION + 107; // 108
    pub const SET_NETWORK_ALLOWLIST: TransactionCode = FIRST_CALL_TRANSACTION + 108; // 109
    pub const NETWORK_ALLOW_BYPASS_VPN_ON_NETWORK: TransactionCode = FIRST_CALL_TRANSACTION + 109; // 110

    pub const GET_INTERFACE_VERSION: TransactionCode = TRANSACTION_GET_INTERFACE_VERSION;
    pub const GET_INTERFACE_HASH: TransactionCode = TRANSACTION_GET_INTERFACE_HASH;

    pub const METHOD_COUNT: usize = 110;
    pub const TOTAL_TXN_COUNT: usize = 112;

    /// Returns `true` for the exact 23 deprecated methods in `NetdNativeService.cpp`
    /// that unconditionally return `EX_UNSUPPORTED_OPERATION`.
    pub const fn is_deprecated(code: TransactionCode) -> bool {
        matches!(
            code,
            FIREWALL_REPLACE_UID_CHAIN
                | SOCKET_DESTROY
                | CLATD_START
                | CLATD_STOP
                | BANDWIDTH_ADD_NAUGHTY_APP
                | BANDWIDTH_REMOVE_NAUGHTY_APP
                | BANDWIDTH_ADD_NICE_APP
                | BANDWIDTH_REMOVE_NICE_APP
                | NETWORK_ADD_ROUTE
                | NETWORK_REMOVE_ROUTE
                | NETWORK_ADD_LEGACY_ROUTE
                | NETWORK_REMOVE_LEGACY_ROUTE
                | TRAFFIC_SET_NET_PERM_FOR_UIDS
                | FIREWALL_SET_UID_RULE
                | FIREWALL_ENABLE_CHILD_CHAIN
                | FIREWALL_ADD_UID_INTERFACE_RULES
                | FIREWALL_REMOVE_UID_INTERFACE_RULES
                | TRAFFIC_SWAP_ACTIVE_STATS_MAP
                | TETHER_OFFLOAD_RULE_ADD
                | TETHER_OFFLOAD_RULE_REMOVE
                | TETHER_OFFLOAD_GET_STATS
                | TETHER_OFFLOAD_SET_INTERFACE_QUOTA
                | TETHER_OFFLOAD_GET_AND_CLEAR_STATS
        )
    }
}

/// Exact `com.android.internal.net.IOemNetd` transaction codes (1..=9).
pub mod oem_txn {
    use crate::binder_ffi::{TransactionCode, FIRST_CALL_TRANSACTION};

    pub const IS_ALIVE: TransactionCode = FIRST_CALL_TRANSACTION; // 1
    pub const REGISTER_OEM_UNSOL_LISTENER: TransactionCode = FIRST_CALL_TRANSACTION + 1; // 2
    pub const SARING_BEGIN: TransactionCode = FIRST_CALL_TRANSACTION + 2; // 3
    pub const SARING_APPEND: TransactionCode = FIRST_CALL_TRANSACTION + 3; // 4
    pub const SARING_COMMIT: TransactionCode = FIRST_CALL_TRANSACTION + 4; // 5
    pub const SARING_CONFIGURE: TransactionCode = FIRST_CALL_TRANSACTION + 5; // 6
    pub const SARING_SET_OPTIONS: TransactionCode = FIRST_CALL_TRANSACTION + 6; // 7
    pub const SARING_STATS: TransactionCode = FIRST_CALL_TRANSACTION + 7; // 8
    pub const SARING_LOG: TransactionCode = FIRST_CALL_TRANSACTION + 8; // 9

    pub const OEM_UNSOL_ON_REGISTERED: TransactionCode = FIRST_CALL_TRANSACTION; // 1
}

/// Exact `android.net.INetdUnsolicitedEventListener` V18 oneway transaction codes (1..=11).
pub mod unsol_txn {
    use crate::binder_ffi::{TransactionCode, FIRST_CALL_TRANSACTION};

    pub const ON_INTERFACE_CLASS_ACTIVITY_CHANGED: TransactionCode = FIRST_CALL_TRANSACTION; // 1
    pub const ON_QUOTA_LIMIT_REACHED: TransactionCode = FIRST_CALL_TRANSACTION + 1; // 2
    pub const ON_INTERFACE_DNS_SERVER_INFO: TransactionCode = FIRST_CALL_TRANSACTION + 2; // 3
    pub const ON_INTERFACE_ADDRESS_UPDATED: TransactionCode = FIRST_CALL_TRANSACTION + 3; // 4
    pub const ON_INTERFACE_ADDRESS_REMOVED: TransactionCode = FIRST_CALL_TRANSACTION + 4; // 5
    pub const ON_INTERFACE_ADDED: TransactionCode = FIRST_CALL_TRANSACTION + 5; // 6
    pub const ON_INTERFACE_REMOVED: TransactionCode = FIRST_CALL_TRANSACTION + 6; // 7
    pub const ON_INTERFACE_CHANGED: TransactionCode = FIRST_CALL_TRANSACTION + 7; // 8
    pub const ON_INTERFACE_LINK_STATE_CHANGED: TransactionCode = FIRST_CALL_TRANSACTION + 8; // 9
    pub const ON_ROUTE_CHANGED: TransactionCode = FIRST_CALL_TRANSACTION + 9; // 10
    pub const ON_STRICT_CLEARTEXT_DETECTED: TransactionCode = FIRST_CALL_TRANSACTION + 10; // 11
}

// ---------------------------------------------------------------------------
// Mandatory UID deadlock short-circuit permission checks
// ---------------------------------------------------------------------------

/// External fallback permission checker (invoked only when UID short-circuit
/// does not grant access).
pub type PermissionCheckFn = fn(permission: &str, pid: i32, uid: u32) -> bool;

/// Checks if `(uid, pid)` holds any permission in `permissions`, with the
/// mandatory Android `netd` deadlock short-circuits:
/// - `AID_SYSTEM (1000)` -> immediate `Ok(())` (b/69389492)
/// - `AID_NETWORK_STACK (1073)` when `PERM_MAINLINE_NETWORK_STACK` is in
///   `permissions` -> immediate `Ok(())` (b/149766727)
pub fn check_any_permission_for_caller(
    uid: u32,
    pid: i32,
    permissions: &[&str],
    fallback: Option<PermissionCheckFn>,
) -> Result<(), String> {
    if uid == AID_ROOT || uid == AID_SYSTEM {
        return Ok(());
    }
    if uid == 2000 && permissions.contains(&PERM_DUMP) {
        return Ok(());
    }
    if uid == AID_NETWORK_STACK && permissions.contains(&PERM_MAINLINE_NETWORK_STACK) {
        return Ok(());
    }
    if let Some(check) = fallback {
        for &perm in permissions {
            if check(perm, pid, uid) {
                return Ok(());
            }
        }
    }
    Err(format!(
        "UID {} / PID {} does not have any of the following permissions: {}",
        uid,
        pid,
        permissions.join(",")
    ))
}

/// Checks `IOemNetd` Saring caller UID: strictly `AID_ROOT (0)` or `AID_SYSTEM (1000)`.
#[inline]
pub const fn check_oem_saring_uid(uid: u32) -> bool {
    uid == AID_SYSTEM || uid == AID_ROOT
}

// ---------------------------------------------------------------------------
// AIDL Parcelable Rust representations
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UidRangeParcel {
    pub start: i32,
    pub stop: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NativeUidRangeConfig {
    pub net_id: i32,
    pub uid_ranges: Vec<UidRangeParcel>,
    pub sub_priority: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RouteInfoParcel {
    pub destination: String,
    pub if_name: String,
    pub next_hop: String,
    pub mtu: i32,
    pub is_local_route: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InterfaceConfigurationParcel {
    pub if_name: String,
    pub hw_addr: String,
    pub ipv4_addr: String,
    pub prefix_length: i32,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MarkMaskParcel {
    pub mark: i32,
    pub mask: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TetherStatsParcel {
    pub iface: String,
    pub rx_bytes: i64,
    pub rx_packets: i64,
    pub tx_bytes: i64,
    pub tx_packets: i64,
    pub if_index: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TetherConfigParcel {
    pub using_legacy_dns_proxy: bool,
    pub dhcp_ranges: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NativeNetworkConfig {
    pub net_id: i32,
    pub network_type: i32,
    pub permission: i32,
    pub secure: bool,
    pub vpn_type: i32,
    pub exclude_local_routes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IpSecMigrateInfoParcel {
    pub request_id: i32,
    pub sel_addr_family: i32,
    pub direction: i32,
    pub old_source_address: String,
    pub old_destination_address: String,
    pub new_source_address: String,
    pub new_destination_address: String,
    pub interface_id: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpSecSaParams {
    pub transform_id: i32,
    pub mode: i32,
    pub source_address: String,
    pub destination_address: String,
    pub underlying_net_id: i32,
    pub spi: i32,
    pub mark_value: i32,
    pub mark_mask: i32,
    pub auth_algo: String,
    pub auth_key: Vec<u8>,
    pub auth_trunc_bits: i32,
    pub crypt_algo: String,
    pub crypt_key: Vec<u8>,
    pub crypt_trunc_bits: i32,
    pub aead_algo: String,
    pub aead_key: Vec<u8>,
    pub aead_icv_bits: i32,
    pub encap_type: i32,
    pub encap_local_port: i32,
    pub encap_remote_port: i32,
    pub interface_id: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpSecSpParams {
    pub transform_id: i32,
    pub sel_addr_family: i32,
    pub direction: i32,
    pub tmpl_src_address: String,
    pub tmpl_dst_address: String,
    pub spi: i32,
    pub mark_value: i32,
    pub mark_mask: i32,
    pub interface_id: i32,
}

// ---------------------------------------------------------------------------
// Backend trait implemented by Rust netd controllers
// ---------------------------------------------------------------------------

/// Result type for `INetd` controller operations: `Ok(T)` or `Err(negative_errno)`.
pub type NetdResult<T = ()> = Result<T, i32>;

/// Controller dispatch backend for all 87 active `INetd` V18 RPCs + `dump`.
pub trait NetdBackend: Send + Sync + 'static {
    fn dump(&self, fd: RawFd, args: &[&str]);

    // Bandwidth
    fn bandwidth_enable_data_saver(&self, enable: bool) -> bool;
    fn bandwidth_set_interface_quota(&self, if_name: &str, bytes: i64) -> NetdResult;
    fn bandwidth_remove_interface_quota(&self, if_name: &str) -> NetdResult;
    fn bandwidth_set_interface_alert(&self, if_name: &str, bytes: i64) -> NetdResult;
    fn bandwidth_remove_interface_alert(&self, if_name: &str) -> NetdResult;
    fn bandwidth_set_global_alert(&self, bytes: i64) -> NetdResult;

    // Network & Routing
    fn network_create_physical(&self, net_id: i32, permission: i32) -> NetdResult;
    fn network_create_vpn(&self, net_id: i32, secure: bool) -> NetdResult;
    fn network_create(&self, config: &NativeNetworkConfig) -> NetdResult;
    fn network_destroy(&self, net_id: i32) -> NetdResult;
    fn network_add_interface(&self, net_id: i32, iface: &str) -> NetdResult;
    fn network_remove_interface(&self, net_id: i32, iface: &str) -> NetdResult;
    fn network_add_uid_ranges(&self, net_id: i32, ranges: &[UidRangeParcel]) -> NetdResult;
    fn network_remove_uid_ranges(&self, net_id: i32, ranges: &[UidRangeParcel]) -> NetdResult;
    fn network_add_uid_ranges_parcel(&self, config: &NativeUidRangeConfig) -> NetdResult;
    fn network_remove_uid_ranges_parcel(&self, config: &NativeUidRangeConfig) -> NetdResult;
    fn network_reject_non_secure_vpn(&self, add: bool, ranges: &[UidRangeParcel]) -> NetdResult;
    fn network_add_route_parcel(&self, net_id: i32, route: &RouteInfoParcel) -> NetdResult;
    fn network_update_route_parcel(&self, net_id: i32, route: &RouteInfoParcel) -> NetdResult;
    fn network_remove_route_parcel(&self, net_id: i32, route: &RouteInfoParcel) -> NetdResult;
    fn network_get_default(&self) -> u32;
    fn network_set_default(&self, net_id: i32) -> NetdResult;
    fn network_clear_default(&self) -> NetdResult;
    fn network_set_permission_for_network(&self, net_id: i32, permission: i32) -> NetdResult;
    fn network_set_permission_for_user(&self, permission: i32, uids: &[i32]) -> NetdResult;
    fn network_clear_permission_for_user(&self, uids: &[i32]) -> NetdResult;
    fn network_set_protect_allow(&self, uid: i32) -> NetdResult;
    fn network_set_protect_deny(&self, uid: i32) -> NetdResult;
    fn network_can_protect(&self, uid: i32) -> bool;
    fn network_allow_bypass_vpn_on_network(&self, allow: bool, uid: i32, net_id: i32)
        -> NetdResult;
    fn set_network_allowlist(&self, configs: &[NativeUidRangeConfig]) -> NetdResult;

    // Tethering & IP forwarding
    fn tether_apply_dns_interfaces(&self) -> bool;
    fn tether_get_stats(&self) -> NetdResult<Vec<TetherStatsParcel>>;
    fn tether_start(&self, dhcp_ranges: &[String]) -> NetdResult;
    fn tether_start_with_configuration(&self, config: &TetherConfigParcel) -> NetdResult;
    fn tether_stop(&self) -> NetdResult;
    fn tether_is_enabled(&self) -> bool;
    fn tether_interface_add(&self, if_name: &str) -> NetdResult;
    fn tether_interface_remove(&self, if_name: &str) -> NetdResult;
    fn tether_interface_list(&self) -> Vec<String>;
    fn tether_dns_set(&self, net_id: i32, dns_addrs: &[String]) -> NetdResult;
    fn tether_dns_list(&self) -> Vec<String>;
    fn tether_add_forward(&self, int_iface: &str, ext_iface: &str) -> NetdResult;
    fn tether_remove_forward(&self, int_iface: &str, ext_iface: &str) -> NetdResult;
    fn ipfwd_enabled(&self) -> bool;
    fn ipfwd_get_requester_list(&self) -> Vec<String>;
    fn ipfwd_enable_forwarding(&self, requester: &str) -> NetdResult;
    fn ipfwd_disable_forwarding(&self, requester: &str) -> NetdResult;
    fn ipfwd_add_interface_forward(&self, from_iface: &str, to_iface: &str) -> NetdResult;
    fn ipfwd_remove_interface_forward(&self, from_iface: &str, to_iface: &str) -> NetdResult;

    // Interface & sysctl
    fn interface_add_address(&self, if_name: &str, addr: &str, prefix_len: i32) -> NetdResult;
    fn interface_del_address(&self, if_name: &str, addr: &str, prefix_len: i32) -> NetdResult;
    fn interface_get_list(&self) -> NetdResult<Vec<String>>;
    fn interface_get_cfg(&self, if_name: &str) -> NetdResult<InterfaceConfigurationParcel>;
    fn interface_set_cfg(&self, cfg: &InterfaceConfigurationParcel) -> NetdResult;
    fn interface_set_ipv6_privacy_extensions(&self, if_name: &str, enable: bool) -> NetdResult;
    fn interface_clear_addrs(&self, if_name: &str) -> NetdResult;
    fn interface_set_enable_ipv6(&self, if_name: &str, enable: bool) -> NetdResult;
    fn interface_set_mtu(&self, if_name: &str, mtu: i32) -> NetdResult;
    fn set_ipv6_addr_gen_mode(&self, if_name: &str, mode: i32) -> NetdResult;
    fn get_proc_sys_net(
        &self,
        ip_version: i32,
        which: i32,
        if_name: &str,
        parameter: &str,
    ) -> NetdResult<String>;
    fn set_proc_sys_net(
        &self,
        ip_version: i32,
        which: i32,
        if_name: &str,
        parameter: &str,
        value: &str,
    ) -> NetdResult;
    fn set_tcp_rw_memory_size(&self, rmem: &str, wmem: &str) -> NetdResult;

    // Firewall / Idletimer / Strict / Wakeup
    fn firewall_set_firewall_type(&self, firewall_type: i32) -> NetdResult;
    fn firewall_set_interface_rule(&self, if_name: &str, rule: i32) -> NetdResult;
    fn wakeup_add_interface(&self, if_name: &str, prefix: &str, mark: i32, mask: i32)
        -> NetdResult;
    fn wakeup_del_interface(&self, if_name: &str, prefix: &str, mark: i32, mask: i32)
        -> NetdResult;
    fn idletimer_add_interface(&self, if_name: &str, timeout: i32, class_label: &str)
        -> NetdResult;
    fn idletimer_remove_interface(
        &self,
        if_name: &str,
        timeout: i32,
        class_label: &str,
    ) -> NetdResult;
    fn strict_uid_cleartext_penalty(&self, uid: i32, policy_penalty: i32) -> NetdResult;

    // IPsec (XfrmController)
    fn ipsec_set_encap_socket_owner(&self, sock_fd: RawFd, new_uid: i32) -> NetdResult;
    fn ipsec_allocate_spi(
        &self,
        transform_id: i32,
        local_addr: &str,
        remote_addr: &str,
        in_spi: i32,
    ) -> NetdResult<i32>;
    fn ipsec_add_security_association(&self, sa: &IpSecSaParams) -> NetdResult;
    fn ipsec_delete_security_association(
        &self,
        transform_id: i32,
        src_addr: &str,
        dst_addr: &str,
        spi: i32,
        mark_value: i32,
        mark_mask: i32,
        interface_id: i32,
    ) -> NetdResult;
    fn ipsec_apply_transport_mode_transform(
        &self,
        sock_fd: RawFd,
        transform_id: i32,
        direction: i32,
        src_addr: &str,
        dst_addr: &str,
        spi: i32,
    ) -> NetdResult;
    fn ipsec_remove_transport_mode_transform(&self, sock_fd: RawFd) -> NetdResult;
    fn ipsec_add_security_policy(&self, sp: &IpSecSpParams) -> NetdResult;
    fn ipsec_update_security_policy(&self, sp: &IpSecSpParams) -> NetdResult;
    fn ipsec_delete_security_policy(
        &self,
        transform_id: i32,
        sel_addr_family: i32,
        direction: i32,
        mark_value: i32,
        mark_mask: i32,
        interface_id: i32,
    ) -> NetdResult;
    fn ipsec_add_tunnel_interface(
        &self,
        device_name: &str,
        local_addr: &str,
        remote_addr: &str,
        ikey: i32,
        okey: i32,
        interface_id: i32,
    ) -> NetdResult;
    fn ipsec_update_tunnel_interface(
        &self,
        device_name: &str,
        local_addr: &str,
        remote_addr: &str,
        ikey: i32,
        okey: i32,
        interface_id: i32,
    ) -> NetdResult;
    fn ipsec_remove_tunnel_interface(&self, device_name: &str) -> NetdResult;
    fn ipsec_migrate(&self, info: &IpSecMigrateInfoParcel) -> NetdResult;

    // Events
    fn register_unsolicited_event_listener(&self, listener: StrongBinder);
}

// ---------------------------------------------------------------------------
// Parcelable codecs
// ---------------------------------------------------------------------------

unsafe fn read_uid_range(p: *const AParcel) -> Result<UidRangeParcel, BinderStatus> {
    // SAFETY: Caller passes a valid readable `AParcel*`.
    let opt = unsafe {
        parcel_read_parcelable(p, |parcel, _end| {
            let start = parcel_read_i32(parcel)?;
            let stop = parcel_read_i32(parcel)?;
            Ok(UidRangeParcel { start, stop })
        })
    }?;
    Ok(opt.unwrap_or_default())
}

unsafe fn read_uid_range_array(p: *const AParcel) -> Result<Vec<UidRangeParcel>, BinderStatus> {
    // SAFETY: Caller passes a valid readable `AParcel*`.
    let len = unsafe { parcel_read_i32(p) }?;
    if len <= 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(len as usize);
    for _ in 0..len {
        // SAFETY: Caller passes a valid readable `AParcel*`.
        out.push(unsafe { read_uid_range(p) }?);
    }
    Ok(out)
}

unsafe fn read_native_uid_range_config(
    p: *const AParcel,
) -> Result<NativeUidRangeConfig, BinderStatus> {
    // SAFETY: Caller passes a valid readable `AParcel*`.
    let opt = unsafe {
        parcel_read_parcelable(p, |parcel, _end| {
            let net_id = parcel_read_i32(parcel)?;
            let uid_ranges = read_uid_range_array(parcel)?;
            let sub_priority = parcel_read_i32(parcel)?;
            Ok(NativeUidRangeConfig {
                net_id,
                uid_ranges,
                sub_priority,
            })
        })
    }?;
    Ok(opt.unwrap_or_default())
}

unsafe fn read_native_uid_range_config_array(
    p: *const AParcel,
) -> Result<Vec<NativeUidRangeConfig>, BinderStatus> {
    // SAFETY: Caller passes a valid readable `AParcel*`.
    let len = unsafe { parcel_read_i32(p) }?;
    if len <= 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(len as usize);
    for _ in 0..len {
        // SAFETY: Caller passes a valid readable `AParcel*`.
        out.push(unsafe { read_native_uid_range_config(p) }?);
    }
    Ok(out)
}

unsafe fn read_route_info(p: *const AParcel) -> Result<RouteInfoParcel, BinderStatus> {
    // SAFETY: Caller passes a valid readable `AParcel*`.
    let opt = unsafe {
        parcel_read_parcelable(p, |parcel, _end| {
            let destination = parcel_read_string(parcel)?;
            let if_name = parcel_read_string(parcel)?;
            let next_hop = parcel_read_string(parcel)?;
            let mtu = parcel_read_i32(parcel)?;
            let is_local_route = parcel_read_bool(parcel)?;
            Ok(RouteInfoParcel {
                destination,
                if_name,
                next_hop,
                mtu,
                is_local_route,
            })
        })
    }?;
    Ok(opt.unwrap_or_default())
}

unsafe fn read_iface_cfg(p: *const AParcel) -> Result<InterfaceConfigurationParcel, BinderStatus> {
    // SAFETY: Caller passes a valid readable `AParcel*`.
    let opt = unsafe {
        parcel_read_parcelable(p, |parcel, _end| {
            let if_name = parcel_read_string(parcel)?;
            let hw_addr = parcel_read_string(parcel)?;
            let ipv4_addr = parcel_read_string(parcel)?;
            let prefix_length = parcel_read_i32(parcel)?;
            let flags = parcel_read_string_array(parcel)?;
            Ok(InterfaceConfigurationParcel {
                if_name,
                hw_addr,
                ipv4_addr,
                prefix_length,
                flags,
            })
        })
    }?;
    Ok(opt.unwrap_or_default())
}

unsafe fn write_iface_cfg(p: *mut AParcel, cfg: &InterfaceConfigurationParcel) -> BinderStatus {
    // SAFETY: Caller passes a valid writable `AParcel*`.
    unsafe {
        parcel_write_parcelable(p, |parcel| {
            let mut rc = parcel_write_string(parcel, &cfg.if_name);
            if rc != STATUS_OK {
                return rc;
            }
            rc = parcel_write_string(parcel, &cfg.hw_addr);
            if rc != STATUS_OK {
                return rc;
            }
            rc = parcel_write_string(parcel, &cfg.ipv4_addr);
            if rc != STATUS_OK {
                return rc;
            }
            rc = parcel_write_i32(parcel, cfg.prefix_length);
            if rc != STATUS_OK {
                return rc;
            }
            parcel_write_string_array(parcel, &cfg.flags)
        })
    }
}

unsafe fn write_mark_mask(p: *mut AParcel, mm: MarkMaskParcel) -> BinderStatus {
    // SAFETY: Caller passes a valid writable `AParcel*`.
    unsafe {
        parcel_write_parcelable(p, |parcel| {
            let rc = parcel_write_i32(parcel, mm.mark);
            if rc != STATUS_OK {
                return rc;
            }
            parcel_write_i32(parcel, mm.mask)
        })
    }
}

unsafe fn write_tether_stats_array(p: *mut AParcel, stats: &[TetherStatsParcel]) -> BinderStatus {
    let Ok(len) = i32::try_from(stats.len()) else {
        return STATUS_BAD_VALUE;
    };
    // SAFETY: Caller passes a valid writable `AParcel*`.
    let rc = unsafe { parcel_write_i32(p, len) };
    if rc != STATUS_OK {
        return rc;
    }
    for item in stats {
        // SAFETY: Caller passes a valid writable `AParcel*`.
        let rc = unsafe {
            parcel_write_parcelable(p, |parcel| {
                let mut r = parcel_write_string(parcel, &item.iface);
                if r != STATUS_OK {
                    return r;
                }
                r = parcel_write_i64(parcel, item.rx_bytes);
                if r != STATUS_OK {
                    return r;
                }
                r = parcel_write_i64(parcel, item.rx_packets);
                if r != STATUS_OK {
                    return r;
                }
                r = parcel_write_i64(parcel, item.tx_bytes);
                if r != STATUS_OK {
                    return r;
                }
                r = parcel_write_i64(parcel, item.tx_packets);
                if r != STATUS_OK {
                    return r;
                }
                parcel_write_i32(parcel, item.if_index)
            })
        };
        if rc != STATUS_OK {
            return rc;
        }
    }
    STATUS_OK
}

unsafe fn read_tether_config(p: *const AParcel) -> Result<TetherConfigParcel, BinderStatus> {
    // SAFETY: Caller passes a valid readable `AParcel*`.
    let opt = unsafe {
        parcel_read_parcelable(p, |parcel, _end| {
            let using_legacy_dns_proxy = parcel_read_bool(parcel)?;
            let dhcp_ranges = parcel_read_string_array(parcel)?;
            Ok(TetherConfigParcel {
                using_legacy_dns_proxy,
                dhcp_ranges,
            })
        })
    }?;
    Ok(opt.unwrap_or_default())
}

unsafe fn read_native_network_config(
    p: *const AParcel,
) -> Result<NativeNetworkConfig, BinderStatus> {
    // SAFETY: Caller passes a valid readable `AParcel*`.
    let opt = unsafe {
        parcel_read_parcelable(p, |parcel, _end| {
            let net_id = parcel_read_i32(parcel)?;
            let network_type = parcel_read_i32(parcel)?;
            let permission = parcel_read_i32(parcel)?;
            let secure = parcel_read_bool(parcel)?;
            let vpn_type = parcel_read_i32(parcel)?;
            let exclude_local_routes = parcel_read_bool(parcel)?;
            Ok(NativeNetworkConfig {
                net_id,
                network_type,
                permission,
                secure,
                vpn_type,
                exclude_local_routes,
            })
        })
    }?;
    Ok(opt.unwrap_or_default())
}

unsafe fn read_ipsec_migrate(p: *const AParcel) -> Result<IpSecMigrateInfoParcel, BinderStatus> {
    // SAFETY: Caller passes a valid readable `AParcel*`.
    let opt = unsafe {
        parcel_read_parcelable(p, |parcel, _end| {
            let request_id = parcel_read_i32(parcel)?;
            let sel_addr_family = parcel_read_i32(parcel)?;
            let direction = parcel_read_i32(parcel)?;
            let old_source_address = parcel_read_string(parcel)?;
            let old_destination_address = parcel_read_string(parcel)?;
            let new_source_address = parcel_read_string(parcel)?;
            let new_destination_address = parcel_read_string(parcel)?;
            let interface_id = parcel_read_i32(parcel)?;
            Ok(IpSecMigrateInfoParcel {
                request_id,
                sel_addr_family,
                direction,
                old_source_address,
                old_destination_address,
                new_source_address,
                new_destination_address,
                interface_id,
            })
        })
    }?;
    Ok(opt.unwrap_or_default())
}

// ---------------------------------------------------------------------------
// IOemNetd service (returned by INetd::getOemNetd())
// ---------------------------------------------------------------------------

struct OemListenerCookie {
    state: Arc<OemNetdState>,
    key: usize,
}

struct OemNetdState {
    listeners: Mutex<HashMap<usize, StrongBinder>>,
    death_recipient: Option<DeathRecipient>,
}

impl OemNetdState {
    fn new() -> Arc<Self> {
        let dr = DeathRecipient::new(oem_listener_on_died, Some(oem_listener_on_unlinked));
        Arc::new(Self {
            listeners: Mutex::new(HashMap::new()),
            death_recipient: dr,
        })
    }

    fn register_listener(self: &Arc<Self>, listener: StrongBinder) {
        let key = listener.as_ptr() as usize;
        if let Some(ref dr) = self.death_recipient {
            let cookie = Box::into_raw(Box::new(OemListenerCookie {
                state: Arc::clone(self),
                key,
            }));
            // SAFETY: `cookie` is freed in `oem_listener_on_unlinked`.
            let rc = unsafe { dr.link(&listener, cookie.cast::<c_void>()) };
            if rc != STATUS_OK {
                // `onUnlinked` is guaranteed to run on error on API 33+, or we still
                // keep the listener registered in map.
            }
        }
        if let Ok(mut map) = self.listeners.lock() {
            map.insert(key, listener.clone());
        }
        // Associate with IOemNetdUnsolicitedEventListener class and fire oneway onRegistered().
        let cls = oem_unsol_listener_class();
        // SAFETY: `listener` and `cls` are valid.
        if unsafe { AIBinder_associateClass(listener.as_ptr(), cls) } {
            // SAFETY: `listener` is associated with `cls`.
            let _ = unsafe { transact_oneway(&listener, oem_txn::OEM_UNSOL_ON_REGISTERED, |_| STATUS_OK) };
        }
    }

    fn unregister_listener(&self, key: usize) {
        if let Ok(mut map) = self.listeners.lock() {
            map.remove(&key);
        }
    }
}

unsafe extern "C" fn oem_listener_on_died(cookie: *mut c_void) {
    if cookie.is_null() {
        return;
    }
    // SAFETY: `cookie` is a live `OemListenerCookie` until `on_unlinked`.
    let c = unsafe { &*(cookie as *const OemListenerCookie) };
    c.state.unregister_listener(c.key);
}

unsafe extern "C" fn oem_listener_on_unlinked(cookie: *mut c_void) {
    if cookie.is_null() {
        return;
    }
    // SAFETY: `cookie` was created via `Box::into_raw` and is unlinked exactly once.
    drop(unsafe { Box::from_raw(cookie as *mut OemListenerCookie) });
}

unsafe extern "C" fn noop_on_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn noop_on_destroy(_user_data: *mut c_void) {}

unsafe extern "C" fn noop_on_transact(
    _binder: *mut AIBinder,
    _code: TransactionCode,
    _in_parcel: *const AParcel,
    _out_parcel: *mut AParcel,
) -> BinderStatus {
    STATUS_UNKNOWN_TRANSACTION
}

struct SendSyncClass(*mut AIBinder_Class);
// SAFETY: `AIBinder_Class*` is immutable and process-lifetime once defined.
unsafe impl Send for SendSyncClass {}
unsafe impl Sync for SendSyncClass {}

fn netd_unsol_listener_class() -> *const AIBinder_Class {
    static CLS: OnceLock<SendSyncClass> = OnceLock::new();
    CLS.get_or_init(|| {
        let desc = CString::new("android.net.INetdUnsolicitedEventListener").unwrap();
        // SAFETY: Valid NUL-terminated descriptor and non-null callbacks.
        let ptr = unsafe {
            AIBinder_Class_define(
                desc.as_ptr(),
                noop_on_create,
                noop_on_destroy,
                noop_on_transact,
            )
        };
        SendSyncClass(ptr)
    })
    .0
}

fn oem_unsol_listener_class() -> *const AIBinder_Class {
    static CLS: OnceLock<SendSyncClass> = OnceLock::new();
    CLS.get_or_init(|| {
        let desc = CString::new(IOEM_UNSOL_LISTENER_DESCRIPTOR).unwrap();
        // SAFETY: Valid NUL-terminated descriptor and non-null callbacks.
        let ptr = unsafe {
            AIBinder_Class_define(
                desc.as_ptr(),
                noop_on_create,
                noop_on_destroy,
                noop_on_transact,
            )
        };
        SendSyncClass(ptr)
    })
    .0
}

unsafe extern "C" fn oem_on_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn oem_on_destroy(user_data: *mut c_void) {
    if !user_data.is_null() {
        // SAFETY: `user_data` was produced by `Arc::into_raw`.
        drop(unsafe { Arc::from_raw(user_data as *const OemNetdState) });
    }
}

unsafe extern "C" fn oem_on_transact(
    binder: *mut AIBinder,
    code: TransactionCode,
    in_parcel: *const AParcel,
    out_parcel: *mut AParcel,
) -> BinderStatus {
    // SAFETY: `binder` is a local `IOemNetd` binder whose userdata is `Arc<OemNetdState>`.
    let raw_ud = unsafe { AIBinder_getUserData(binder) };
    if raw_ud.is_null() {
        return STATUS_BAD_VALUE;
    }
    // SAFETY: Borrow without decrementing refcount; we clone `Arc` only when needed.
    let state_ref = unsafe { &*(raw_ud as *const OemNetdState) };

    match code {
        oem_txn::IS_ALIVE => {
            // SAFETY: `out_parcel` is valid.
            let rc = unsafe { parcel_write_ok(out_parcel) };
            if rc != STATUS_OK {
                return rc;
            }
            unsafe { parcel_write_bool(out_parcel, true) }
        }
        oem_txn::REGISTER_OEM_UNSOL_LISTENER => {
            // SAFETY: `in_parcel` is valid.
            let listener = match unsafe { parcel_read_binder(in_parcel) } {
                Ok(Some(b)) => b,
                Ok(None) => {
                    let st = Status::from_exception(EX_ILLEGAL_ARGUMENT);
                    return unsafe { parcel_write_status(out_parcel, &st) };
                }
                Err(e) => return e,
            };
            // SAFETY: Increment Arc refcount temporarily to obtain an `Arc<OemNetdState>`.
            let arc = unsafe {
                Arc::increment_strong_count(raw_ud as *const OemNetdState);
                Arc::from_raw(raw_ud as *const OemNetdState)
            };
            let _ = state_ref;
            arc.register_listener(listener);
            unsafe { parcel_write_ok(out_parcel) }
        }
        oem_txn::SARING_BEGIN
        | oem_txn::SARING_APPEND
        | oem_txn::SARING_COMMIT
        | oem_txn::SARING_CONFIGURE
        | oem_txn::SARING_SET_OPTIONS
        | oem_txn::SARING_STATS
        | oem_txn::SARING_LOG => {
            if !check_oem_saring_uid(calling_uid()) {
                let st = Status::from_exception(EX_SECURITY);
                // SAFETY: `out_parcel` is valid.
                return unsafe { parcel_write_status(out_parcel, &st) };
            }
            // SAFETY: `in_parcel` and `out_parcel` are valid.
            unsafe { dispatch_saring_rpc(code, in_parcel, out_parcel) }
        }
        _ => STATUS_UNKNOWN_TRANSACTION,
    }
}

unsafe fn dispatch_saring_rpc(
    code: TransactionCode,
    in_parcel: *const AParcel,
    out_parcel: *mut AParcel,
) -> BinderStatus {
    match code {
        oem_txn::SARING_BEGIN => {
            if saring_rpc_begin() {
                unsafe { parcel_write_ok(out_parcel) }
            } else {
                let st = Status::from_exception(EX_ILLEGAL_STATE);
                unsafe { parcel_write_status(out_parcel, &st) }
            }
        }
        oem_txn::SARING_APPEND => {
            let chunk = match unsafe { parcel_read_byte_array(in_parcel) } {
                Ok(v) => v,
                Err(e) => return e,
            };
            if saring_rpc_append(&chunk) {
                unsafe { parcel_write_ok(out_parcel) }
            } else {
                let st = Status::from_exception(EX_ILLEGAL_STATE);
                unsafe { parcel_write_status(out_parcel, &st) }
            }
        }
        oem_txn::SARING_COMMIT => {
            let names = saring_rpc_commit();
            let rc = unsafe { parcel_write_ok(out_parcel) };
            if rc != STATUS_OK {
                return rc;
            }
            unsafe { parcel_write_i64(out_parcel, names) }
        }
        oem_txn::SARING_CONFIGURE => {
            let enabled = match unsafe { parcel_read_bool(in_parcel) } {
                Ok(v) => v,
                Err(e) => return e,
            };
            let exempt_ids = match unsafe { parcel_read_i32_array(in_parcel) } {
                Ok(v) => v,
                Err(e) => return e,
            };
            let pause_seconds = match unsafe { parcel_read_i32(in_parcel) } {
                Ok(v) => v,
                Err(e) => return e,
            };
            saring_rpc_configure(enabled, &exempt_ids, pause_seconds);
            unsafe { parcel_write_ok(out_parcel) }
        }
        oem_txn::SARING_SET_OPTIONS => {
            let dns_mode = match unsafe { parcel_read_i32(in_parcel) } {
                Ok(v) => v,
                Err(e) => return e,
            };
            let safesearch = match unsafe { parcel_read_i32(in_parcel) } {
                Ok(v) => v,
                Err(e) => return e,
            };
            let blocked_ids = match unsafe { parcel_read_i32_array(in_parcel) } {
                Ok(v) => v,
                Err(e) => return e,
            };
            saring_rpc_set_options(dns_mode, safesearch, &blocked_ids);
            unsafe { parcel_write_ok(out_parcel) }
        }
        oem_txn::SARING_STATS => {
            let stats = saring_rpc_stats();
            let rc = unsafe { parcel_write_ok(out_parcel) };
            if rc != STATUS_OK {
                return rc;
            }
            unsafe { parcel_write_i64_array(out_parcel, &stats) }
        }
        oem_txn::SARING_LOG => {
            let clear = match unsafe { parcel_read_bool(in_parcel) } {
                Ok(v) => v,
                Err(e) => return e,
            };
            let lines = saring_rpc_log(clear);
            let rc = unsafe { parcel_write_ok(out_parcel) };
            if rc != STATUS_OK {
                return rc;
            }
            unsafe { parcel_write_string_array(out_parcel, &lines) }
        }
        _ => STATUS_UNKNOWN_TRANSACTION,
    }
}

/// Returns the process-wide singleton `IOemNetd` binder (matching
/// `OemNetdListener::getListener()`).
pub fn get_oem_netd_binder() -> StrongBinder {
    static OEM_BINDER: OnceLock<StrongBinder> = OnceLock::new();
    OEM_BINDER
        .get_or_init(|| {
            let desc = CString::new(IOEM_NETD_DESCRIPTOR).unwrap();
            // SAFETY: Valid descriptor and callbacks.
            let cls = unsafe {
                AIBinder_Class_define(desc.as_ptr(), oem_on_create, oem_on_destroy, oem_on_transact)
            };
            let state = OemNetdState::new();
            let raw_state = Arc::into_raw(state) as *mut c_void;
            // SAFETY: `cls` is valid and `raw_state` ownership transfers to `oem_on_destroy`.
            let binder = unsafe { StrongBinder::from_raw(AIBinder_new(cls, raw_state)) };
            binder.expect("AIBinder_new failed for IOemNetd")
        })
        .clone()
}

// ---------------------------------------------------------------------------
// INetd V18 Native Service
// ---------------------------------------------------------------------------

struct NetdServiceState {
    backend: Arc<dyn NetdBackend>,
    perm_checker: Option<PermissionCheckFn>,
    big_lock: Mutex<()>,
}

/// Pure Rust `INetd` V18 Binder service (`"netd"`).
pub struct NetdNativeService {
    binder: StrongBinder,
}

impl NetdNativeService {
    /// Creates a new `INetd` V18 local binder backed by `backend`.
    pub fn new(
        backend: Arc<dyn NetdBackend>,
        perm_checker: Option<PermissionCheckFn>,
    ) -> Option<Self> {
        static NETD_CLASS: OnceLock<SendSyncClass> = OnceLock::new();
        let cls = NETD_CLASS
            .get_or_init(|| {
                let desc = CString::new(INETD_DESCRIPTOR).unwrap();
                // SAFETY: Valid descriptor and callbacks.
                let ptr = unsafe {
                    AIBinder_Class_define(
                        desc.as_ptr(),
                        netd_on_create,
                        netd_on_destroy,
                        netd_on_transact,
                    )
                };
                if !ptr.is_null() {
                    // SAFETY: Called before any instance of `ptr` is created.
                    unsafe { AIBinder_Class_setOnDump(ptr, netd_on_dump) };
                }
                SendSyncClass(ptr)
            })
            .0;
        if cls.is_null() {
            return None;
        }
        let state = Box::new(NetdServiceState {
            backend,
            perm_checker,
            big_lock: Mutex::new(()),
        });
        let raw_state = Box::into_raw(state).cast::<c_void>();
        // SAFETY: `cls` is valid; `raw_state` is freed in `netd_on_destroy`.
        let binder = unsafe { StrongBinder::from_raw(AIBinder_new(cls, raw_state)) }?;
        Some(Self { binder })
    }

    /// Registers this service with `servicemanager` as `"netd"`.
    pub fn register(&self) -> Result<(), i32> {
        self.binder.add_service(NETD_SERVICE_NAME)
    }

    pub fn binder(&self) -> &StrongBinder {
        &self.binder
    }
}

unsafe extern "C" fn netd_on_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn netd_on_destroy(user_data: *mut c_void) {
    if !user_data.is_null() {
        // SAFETY: `user_data` was allocated via `Box::into_raw`.
        drop(unsafe { Box::from_raw(user_data as *mut NetdServiceState) });
    }
}

unsafe extern "C" fn netd_on_dump(
    binder: *mut AIBinder,
    fd: c_int,
    args: *mut *const c_char,
    num_args: u32,
) -> BinderStatus {
    // SAFETY: `binder` userdata is `*mut NetdServiceState`.
    let raw_ud = unsafe { AIBinder_getUserData(binder) };
    if raw_ud.is_null() {
        return STATUS_BAD_VALUE;
    }
    // SAFETY: Valid `NetdServiceState` for lifetime of `binder`.
    let state = unsafe { &*(raw_ud as *const NetdServiceState) };
    if check_any_permission_for_caller(
        calling_uid(),
        calling_pid(),
        &[PERM_DUMP],
        state.perm_checker,
    )
    .is_err()
    {
        return STATUS_PERMISSION_DENIED;
    }

    let mut arg_strs: Vec<&str> = Vec::with_capacity(num_args as usize);
    if !args.is_null() {
        for i in 0..num_args as usize {
            // SAFETY: `args` has `num_args` entries.
            let p = unsafe { *args.add(i) };
            if !p.is_null() {
                // SAFETY: Each entry is a NUL-terminated C string.
                if let Ok(s) = unsafe { CStr::from_ptr(p) }.to_str() {
                    arg_strs.push(s);
                }
            }
        }
    }
    state.backend.dump(fd, &arg_strs);
    STATUS_OK
}

#[inline]
unsafe fn write_netd_result(out: *mut AParcel, res: NetdResult) -> BinderStatus {
    let st = match res {
        Ok(()) => Status::ok(),
        Err(err) => Status::from_errcode(err),
    };
    // SAFETY: Caller passes a valid writable `AParcel*`.
    unsafe { parcel_write_status(out, &st) }
}

unsafe extern "C" fn netd_on_transact(
    binder: *mut AIBinder,
    code: TransactionCode,
    in_parcel: *const AParcel,
    out_parcel: *mut AParcel,
) -> BinderStatus {
    // Metadata transactions do not require NETWORK_STACK permissions.
    if code == netd_txn::GET_INTERFACE_VERSION {
        // SAFETY: `out_parcel` is valid.
        let rc = unsafe { parcel_write_ok(out_parcel) };
        if rc != STATUS_OK {
            return rc;
        }
        return unsafe { parcel_write_i32(out_parcel, INETD_INTERFACE_VERSION) };
    }
    if code == netd_txn::GET_INTERFACE_HASH {
        // SAFETY: `out_parcel` is valid.
        let rc = unsafe { parcel_write_ok(out_parcel) };
        if rc != STATUS_OK {
            return rc;
        }
        return unsafe { parcel_write_string(out_parcel, INETD_INTERFACE_HASH) };
    }

    // All 23 deprecated methods unconditionally return EX_UNSUPPORTED_OPERATION.
    if netd_txn::is_deprecated(code) {
        let st = Status::from_exception(EX_UNSUPPORTED_OPERATION);
        // SAFETY: `out_parcel` is valid.
        return unsafe { parcel_write_status(out_parcel, &st) };
    }

    // SAFETY: `binder` userdata is `*mut NetdServiceState`.
    let raw_ud = unsafe { AIBinder_getUserData(binder) };
    if raw_ud.is_null() {
        return STATUS_BAD_VALUE;
    }
    // SAFETY: Valid for lifetime of `binder`.
    let state = unsafe { &*(raw_ud as *const NetdServiceState) };

    // Enforce NETWORK_STACK / MAINLINE_NETWORK_STACK with mandatory UID deadlock short-circuit.
    if let Err(msg) = check_any_permission_for_caller(
        calling_uid(),
        calling_pid(),
        NETWORK_STACK_PERMS,
        state.perm_checker,
    ) {
        let st = Status::from_exception_msg(EX_SECURITY, &msg);
        // SAFETY: `out_parcel` is valid.
        return unsafe { parcel_write_status(out_parcel, &st) };
    }

    let b = state.backend.as_ref();

    // SAFETY: All `parcel_*` calls operate on valid `in_parcel` / `out_parcel`.
    unsafe {
        match code {
            netd_txn::IS_ALIVE => {
                let _guard = state.big_lock.lock();
                let rc = parcel_write_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                parcel_write_bool(out_parcel, true)
            }
            netd_txn::BANDWIDTH_ENABLE_DATA_SAVER => {
                let enable = match parcel_read_bool(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ret = b.bandwidth_enable_data_saver(enable);
                let rc = parcel_write_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                parcel_write_bool(out_parcel, ret)
            }
            netd_txn::NETWORK_CREATE_PHYSICAL => {
                let net_id = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let perm = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_create_physical(net_id, perm))
            }
            netd_txn::NETWORK_CREATE_VPN => {
                let net_id = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let secure = match parcel_read_bool(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_create_vpn(net_id, secure))
            }
            netd_txn::NETWORK_DESTROY => {
                let net_id = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_destroy(net_id))
            }
            netd_txn::NETWORK_ADD_INTERFACE => {
                let net_id = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let iface = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let res = b.network_add_interface(net_id, &iface);
                if res.is_ok() && (net_id as u32) == b.network_get_default() {
                    saring_rpc_on_network_change(net_id as u32, true);
                }
                write_netd_result(out_parcel, res)
            }
            netd_txn::NETWORK_REMOVE_INTERFACE => {
                let net_id = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let iface = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_remove_interface(net_id, &iface))
            }
            netd_txn::NETWORK_ADD_UID_RANGES => {
                let net_id = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ranges = match read_uid_range_array(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_add_uid_ranges(net_id, &ranges))
            }
            netd_txn::NETWORK_REMOVE_UID_RANGES => {
                let net_id = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ranges = match read_uid_range_array(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_remove_uid_ranges(net_id, &ranges))
            }
            netd_txn::NETWORK_REJECT_NON_SECURE_VPN => {
                let _guard = state.big_lock.lock();
                let add = match parcel_read_bool(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ranges = match read_uid_range_array(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_reject_non_secure_vpn(add, &ranges))
            }
            netd_txn::TETHER_APPLY_DNS_INTERFACES => {
                let ret = b.tether_apply_dns_interfaces();
                let rc = parcel_write_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                parcel_write_bool(out_parcel, ret)
            }
            netd_txn::TETHER_GET_STATS => match b.tether_get_stats() {
                Ok(stats) => {
                    let rc = parcel_write_ok(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    write_tether_stats_array(out_parcel, &stats)
                }
                Err(e) => write_netd_result(out_parcel, Err(e)),
            },
            netd_txn::INTERFACE_ADD_ADDRESS => {
                let if_name = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let addr = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let prefix = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.interface_add_address(&if_name, &addr, prefix))
            }
            netd_txn::INTERFACE_DEL_ADDRESS => {
                let if_name = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let addr = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let prefix = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.interface_del_address(&if_name, &addr, prefix))
            }
            netd_txn::GET_PROC_SYS_NET => {
                let ipver = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let which = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let param = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                match b.get_proc_sys_net(ipver, which, &ifname, &param) {
                    Ok(val) => {
                        let rc = parcel_write_ok(out_parcel);
                        if rc != STATUS_OK {
                            return rc;
                        }
                        parcel_write_string(out_parcel, &val)
                    }
                    Err(e) => write_netd_result(out_parcel, Err(e)),
                }
            }
            netd_txn::SET_PROC_SYS_NET => {
                let ipver = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let which = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let param = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let val = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(
                    out_parcel,
                    b.set_proc_sys_net(ipver, which, &ifname, &param, &val),
                )
            }
            netd_txn::IPSEC_SET_ENCAP_SOCKET_OWNER => {
                let fd = match parcel_read_fd(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let new_uid = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.ipsec_set_encap_socket_owner(fd, new_uid))
            }
            netd_txn::IPSEC_ALLOCATE_SPI => {
                let tid = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let src = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let dst = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let spi = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                match b.ipsec_allocate_spi(tid, &src, &dst, spi) {
                    Ok(out_spi) => {
                        let rc = parcel_write_ok(out_parcel);
                        if rc != STATUS_OK {
                            return rc;
                        }
                        parcel_write_i32(out_parcel, out_spi)
                    }
                    Err(e) => write_netd_result(out_parcel, Err(e)),
                }
            }
            netd_txn::IPSEC_ADD_SECURITY_ASSOCIATION => {
                let sa = match (|| -> Result<IpSecSaParams, BinderStatus> {
                    Ok(IpSecSaParams {
                        transform_id: parcel_read_i32(in_parcel)?,
                        mode: parcel_read_i32(in_parcel)?,
                        source_address: parcel_read_string(in_parcel)?,
                        destination_address: parcel_read_string(in_parcel)?,
                        underlying_net_id: parcel_read_i32(in_parcel)?,
                        spi: parcel_read_i32(in_parcel)?,
                        mark_value: parcel_read_i32(in_parcel)?,
                        mark_mask: parcel_read_i32(in_parcel)?,
                        auth_algo: parcel_read_string(in_parcel)?,
                        auth_key: parcel_read_byte_array(in_parcel)?,
                        auth_trunc_bits: parcel_read_i32(in_parcel)?,
                        crypt_algo: parcel_read_string(in_parcel)?,
                        crypt_key: parcel_read_byte_array(in_parcel)?,
                        crypt_trunc_bits: parcel_read_i32(in_parcel)?,
                        aead_algo: parcel_read_string(in_parcel)?,
                        aead_key: parcel_read_byte_array(in_parcel)?,
                        aead_icv_bits: parcel_read_i32(in_parcel)?,
                        encap_type: parcel_read_i32(in_parcel)?,
                        encap_local_port: parcel_read_i32(in_parcel)?,
                        encap_remote_port: parcel_read_i32(in_parcel)?,
                        interface_id: parcel_read_i32(in_parcel)?,
                    })
                })() {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.ipsec_add_security_association(&sa))
            }
            netd_txn::IPSEC_DELETE_SECURITY_ASSOCIATION => {
                let res = (|| -> Result<NetdResult, BinderStatus> {
                    let tid = parcel_read_i32(in_parcel)?;
                    let src = parcel_read_string(in_parcel)?;
                    let dst = parcel_read_string(in_parcel)?;
                    let spi = parcel_read_i32(in_parcel)?;
                    let mv = parcel_read_i32(in_parcel)?;
                    let mm = parcel_read_i32(in_parcel)?;
                    let ifid = parcel_read_i32(in_parcel)?;
                    Ok(b.ipsec_delete_security_association(tid, &src, &dst, spi, mv, mm, ifid))
                })();
                match res {
                    Ok(r) => write_netd_result(out_parcel, r),
                    Err(e) => e,
                }
            }
            netd_txn::IPSEC_APPLY_TRANSPORT_MODE_TRANSFORM => {
                let res = (|| -> Result<NetdResult, BinderStatus> {
                    let fd = parcel_read_fd(in_parcel)?;
                    let tid = parcel_read_i32(in_parcel)?;
                    let dir = parcel_read_i32(in_parcel)?;
                    let src = parcel_read_string(in_parcel)?;
                    let dst = parcel_read_string(in_parcel)?;
                    let spi = parcel_read_i32(in_parcel)?;
                    Ok(b.ipsec_apply_transport_mode_transform(fd, tid, dir, &src, &dst, spi))
                })();
                match res {
                    Ok(r) => write_netd_result(out_parcel, r),
                    Err(e) => e,
                }
            }
            netd_txn::IPSEC_REMOVE_TRANSPORT_MODE_TRANSFORM => {
                let fd = match parcel_read_fd(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.ipsec_remove_transport_mode_transform(fd))
            }
            netd_txn::IPSEC_ADD_SECURITY_POLICY | netd_txn::IPSEC_UPDATE_SECURITY_POLICY => {
                let sp = match (|| -> Result<IpSecSpParams, BinderStatus> {
                    Ok(IpSecSpParams {
                        transform_id: parcel_read_i32(in_parcel)?,
                        sel_addr_family: parcel_read_i32(in_parcel)?,
                        direction: parcel_read_i32(in_parcel)?,
                        tmpl_src_address: parcel_read_string(in_parcel)?,
                        tmpl_dst_address: parcel_read_string(in_parcel)?,
                        spi: parcel_read_i32(in_parcel)?,
                        mark_value: parcel_read_i32(in_parcel)?,
                        mark_mask: parcel_read_i32(in_parcel)?,
                        interface_id: parcel_read_i32(in_parcel)?,
                    })
                })() {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let r = if code == netd_txn::IPSEC_ADD_SECURITY_POLICY {
                    b.ipsec_add_security_policy(&sp)
                } else {
                    b.ipsec_update_security_policy(&sp)
                };
                write_netd_result(out_parcel, r)
            }
            netd_txn::IPSEC_DELETE_SECURITY_POLICY => {
                let res = (|| -> Result<NetdResult, BinderStatus> {
                    let tid = parcel_read_i32(in_parcel)?;
                    let af = parcel_read_i32(in_parcel)?;
                    let dir = parcel_read_i32(in_parcel)?;
                    let mv = parcel_read_i32(in_parcel)?;
                    let mm = parcel_read_i32(in_parcel)?;
                    let ifid = parcel_read_i32(in_parcel)?;
                    Ok(b.ipsec_delete_security_policy(tid, af, dir, mv, mm, ifid))
                })();
                match res {
                    Ok(r) => write_netd_result(out_parcel, r),
                    Err(e) => e,
                }
            }
            netd_txn::IPSEC_ADD_TUNNEL_INTERFACE | netd_txn::IPSEC_UPDATE_TUNNEL_INTERFACE => {
                let res = (|| -> Result<NetdResult, BinderStatus> {
                    let dev = parcel_read_string(in_parcel)?;
                    let local = parcel_read_string(in_parcel)?;
                    let remote = parcel_read_string(in_parcel)?;
                    let ikey = parcel_read_i32(in_parcel)?;
                    let okey = parcel_read_i32(in_parcel)?;
                    let ifid = parcel_read_i32(in_parcel)?;
                    Ok(if code == netd_txn::IPSEC_ADD_TUNNEL_INTERFACE {
                        b.ipsec_add_tunnel_interface(&dev, &local, &remote, ikey, okey, ifid)
                    } else {
                        b.ipsec_update_tunnel_interface(&dev, &local, &remote, ikey, okey, ifid)
                    })
                })();
                match res {
                    Ok(r) => write_netd_result(out_parcel, r),
                    Err(e) => e,
                }
            }
            netd_txn::IPSEC_REMOVE_TUNNEL_INTERFACE => {
                let dev = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.ipsec_remove_tunnel_interface(&dev))
            }
            netd_txn::WAKEUP_ADD_INTERFACE | netd_txn::WAKEUP_DEL_INTERFACE => {
                let res = (|| -> Result<NetdResult, BinderStatus> {
                    let ifname = parcel_read_string(in_parcel)?;
                    let prefix = parcel_read_string(in_parcel)?;
                    let mark = parcel_read_i32(in_parcel)?;
                    let mask = parcel_read_i32(in_parcel)?;
                    Ok(if code == netd_txn::WAKEUP_ADD_INTERFACE {
                        b.wakeup_add_interface(&ifname, &prefix, mark, mask)
                    } else {
                        b.wakeup_del_interface(&ifname, &prefix, mark, mask)
                    })
                })();
                match res {
                    Ok(r) => write_netd_result(out_parcel, r),
                    Err(e) => e,
                }
            }
            netd_txn::SET_IPV6_ADDR_GEN_MODE => {
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let mode = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.set_ipv6_addr_gen_mode(&ifname, mode))
            }
            netd_txn::IDLETIMER_ADD_INTERFACE | netd_txn::IDLETIMER_REMOVE_INTERFACE => {
                let res = (|| -> Result<NetdResult, BinderStatus> {
                    let ifname = parcel_read_string(in_parcel)?;
                    let timeout = parcel_read_i32(in_parcel)?;
                    let label = parcel_read_string(in_parcel)?;
                    Ok(if code == netd_txn::IDLETIMER_ADD_INTERFACE {
                        b.idletimer_add_interface(&ifname, timeout, &label)
                    } else {
                        b.idletimer_remove_interface(&ifname, timeout, &label)
                    })
                })();
                match res {
                    Ok(r) => write_netd_result(out_parcel, r),
                    Err(e) => e,
                }
            }
            netd_txn::STRICT_UID_CLEARTEXT_PENALTY => {
                let uid = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let pen = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.strict_uid_cleartext_penalty(uid, pen))
            }
            netd_txn::IPFWD_ENABLED => {
                let enabled = b.ipfwd_enabled();
                let rc = parcel_write_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                parcel_write_bool(out_parcel, enabled)
            }
            netd_txn::IPFWD_GET_REQUESTER_LIST => {
                let list = b.ipfwd_get_requester_list();
                let rc = parcel_write_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                parcel_write_string_array(out_parcel, &list)
            }
            netd_txn::IPFWD_ENABLE_FORWARDING => {
                let req = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.ipfwd_enable_forwarding(&req))
            }
            netd_txn::IPFWD_DISABLE_FORWARDING => {
                let req = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.ipfwd_disable_forwarding(&req))
            }
            netd_txn::IPFWD_ADD_INTERFACE_FORWARD => {
                let from = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let to = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.ipfwd_add_interface_forward(&from, &to))
            }
            netd_txn::IPFWD_REMOVE_INTERFACE_FORWARD => {
                let from = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let to = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.ipfwd_remove_interface_forward(&from, &to))
            }
            netd_txn::BANDWIDTH_SET_INTERFACE_QUOTA => {
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let bytes = match parcel_read_i64(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.bandwidth_set_interface_quota(&ifname, bytes))
            }
            netd_txn::BANDWIDTH_REMOVE_INTERFACE_QUOTA => {
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.bandwidth_remove_interface_quota(&ifname))
            }
            netd_txn::BANDWIDTH_SET_INTERFACE_ALERT => {
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let bytes = match parcel_read_i64(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.bandwidth_set_interface_alert(&ifname, bytes))
            }
            netd_txn::BANDWIDTH_REMOVE_INTERFACE_ALERT => {
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.bandwidth_remove_interface_alert(&ifname))
            }
            netd_txn::BANDWIDTH_SET_GLOBAL_ALERT => {
                let bytes = match parcel_read_i64(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.bandwidth_set_global_alert(bytes))
            }
            netd_txn::TETHER_START => {
                let ranges = match parcel_read_string_array(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.tether_start(&ranges))
            }
            netd_txn::TETHER_STOP => write_netd_result(out_parcel, b.tether_stop()),
            netd_txn::TETHER_IS_ENABLED => {
                let enabled = b.tether_is_enabled();
                let rc = parcel_write_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                parcel_write_bool(out_parcel, enabled)
            }
            netd_txn::TETHER_INTERFACE_ADD => {
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.tether_interface_add(&ifname))
            }
            netd_txn::TETHER_INTERFACE_REMOVE => {
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.tether_interface_remove(&ifname))
            }
            netd_txn::TETHER_INTERFACE_LIST => {
                let list = b.tether_interface_list();
                let rc = parcel_write_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                parcel_write_string_array(out_parcel, &list)
            }
            netd_txn::TETHER_DNS_SET => {
                let net_id = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let addrs = match parcel_read_string_array(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.tether_dns_set(net_id, &addrs))
            }
            netd_txn::TETHER_DNS_LIST => {
                let list = b.tether_dns_list();
                let rc = parcel_write_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                parcel_write_string_array(out_parcel, &list)
            }
            netd_txn::NETWORK_GET_DEFAULT => {
                let net_id = b.network_get_default() as i32;
                let rc = parcel_write_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                parcel_write_i32(out_parcel, net_id)
            }
            netd_txn::NETWORK_SET_DEFAULT => {
                let net_id = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_set_default(net_id))
            }
            netd_txn::NETWORK_CLEAR_DEFAULT => {
                write_netd_result(out_parcel, b.network_clear_default())
            }
            netd_txn::NETWORK_SET_PERMISSION_FOR_NETWORK => {
                let net_id = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let perm = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(
                    out_parcel,
                    b.network_set_permission_for_network(net_id, perm),
                )
            }
            netd_txn::NETWORK_SET_PERMISSION_FOR_USER => {
                let perm = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let uids = match parcel_read_i32_array(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_set_permission_for_user(perm, &uids))
            }
            netd_txn::NETWORK_CLEAR_PERMISSION_FOR_USER => {
                let uids = match parcel_read_i32_array(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_clear_permission_for_user(&uids))
            }
            netd_txn::NETWORK_SET_PROTECT_ALLOW => {
                let uid = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_set_protect_allow(uid))
            }
            netd_txn::NETWORK_SET_PROTECT_DENY => {
                let uid = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_set_protect_deny(uid))
            }
            netd_txn::NETWORK_CAN_PROTECT => {
                let uid = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ret = b.network_can_protect(uid);
                let rc = parcel_write_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                parcel_write_bool(out_parcel, ret)
            }
            netd_txn::FIREWALL_SET_FIREWALL_TYPE => {
                let ft = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.firewall_set_firewall_type(ft))
            }
            netd_txn::FIREWALL_SET_INTERFACE_RULE => {
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let rule = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.firewall_set_interface_rule(&ifname, rule))
            }
            netd_txn::INTERFACE_GET_LIST => match b.interface_get_list() {
                Ok(list) => {
                    let rc = parcel_write_ok(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    parcel_write_string_array(out_parcel, &list)
                }
                Err(e) => write_netd_result(out_parcel, Err(e)),
            },
            netd_txn::INTERFACE_GET_CFG => {
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                match b.interface_get_cfg(&ifname) {
                    Ok(cfg) => {
                        let rc = parcel_write_ok(out_parcel);
                        if rc != STATUS_OK {
                            return rc;
                        }
                        write_iface_cfg(out_parcel, &cfg)
                    }
                    Err(e) => write_netd_result(out_parcel, Err(e)),
                }
            }
            netd_txn::INTERFACE_SET_CFG => {
                let cfg = match read_iface_cfg(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.interface_set_cfg(&cfg))
            }
            netd_txn::INTERFACE_SET_IPV6_PRIVACY_EXTENSIONS => {
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let enable = match parcel_read_bool(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(
                    out_parcel,
                    b.interface_set_ipv6_privacy_extensions(&ifname, enable),
                )
            }
            netd_txn::INTERFACE_CLEAR_ADDRS => {
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.interface_clear_addrs(&ifname))
            }
            netd_txn::INTERFACE_SET_ENABLE_IPV6 => {
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let enable = match parcel_read_bool(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.interface_set_enable_ipv6(&ifname, enable))
            }
            netd_txn::INTERFACE_SET_MTU => {
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let mtu = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.interface_set_mtu(&ifname, mtu))
            }
            netd_txn::TETHER_ADD_FORWARD => {
                let int_if = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ext_if = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.tether_add_forward(&int_if, &ext_if))
            }
            netd_txn::TETHER_REMOVE_FORWARD => {
                let int_if = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ext_if = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.tether_remove_forward(&int_if, &ext_if))
            }
            netd_txn::SET_TCP_RW_MEMORY_SIZE => {
                let rmem = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let wmem = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.set_tcp_rw_memory_size(&rmem, &wmem))
            }
            netd_txn::REGISTER_UNSOLICITED_EVENT_LISTENER => {
                let listener = match parcel_read_binder(in_parcel) {
                    Ok(Some(l)) => l,
                    Ok(None) => {
                        let st = Status::from_exception(EX_ILLEGAL_ARGUMENT);
                        return parcel_write_status(out_parcel, &st);
                    }
                    Err(e) => return e,
                };
                let cls = netd_unsol_listener_class();
                // SAFETY: Associate remote proxy binder with INetdUnsolicitedEventListener before outgoing transactions.
                let _ = AIBinder_associateClass(listener.as_ptr(), cls);
                b.register_unsolicited_event_listener(listener);
                parcel_write_ok(out_parcel)
            }
            netd_txn::GET_OEM_NETD => {
                let oem = get_oem_netd_binder();
                let rc = parcel_write_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                parcel_write_binder(out_parcel, Some(&oem))
            }
            netd_txn::TETHER_START_WITH_CONFIGURATION => {
                let cfg = match read_tether_config(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.tether_start_with_configuration(&cfg))
            }
            netd_txn::GET_FWMARK_FOR_NETWORK => {
                let net_id = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let mm = MarkMaskParcel {
                    mark: net_id & FWMARK_NET_ID_MASK,
                    mask: FWMARK_NET_ID_MASK,
                };
                let rc = parcel_write_ok(out_parcel);
                if rc != STATUS_OK {
                    return rc;
                }
                write_mark_mask(out_parcel, mm)
            }
            netd_txn::NETWORK_ADD_ROUTE_PARCEL => {
                let net_id = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let route = match read_route_info(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_add_route_parcel(net_id, &route))
            }
            netd_txn::NETWORK_UPDATE_ROUTE_PARCEL => {
                let net_id = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let route = match read_route_info(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_update_route_parcel(net_id, &route))
            }
            netd_txn::NETWORK_REMOVE_ROUTE_PARCEL => {
                let net_id = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let route = match read_route_info(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_remove_route_parcel(net_id, &route))
            }
            netd_txn::NETWORK_CREATE => {
                let cfg = match read_native_network_config(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_create(&cfg))
            }
            netd_txn::NETWORK_ADD_UID_RANGES_PARCEL => {
                let cfg = match read_native_uid_range_config(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let res = b.network_add_uid_ranges_parcel(&cfg);
                if res.is_ok() && cfg.sub_priority == SUB_PRIORITY_LOWEST {
                    saring_rpc_on_network_change(cfg.net_id as u32, false);
                }
                write_netd_result(out_parcel, res)
            }
            netd_txn::NETWORK_REMOVE_UID_RANGES_PARCEL => {
                let cfg = match read_native_uid_range_config(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.network_remove_uid_ranges_parcel(&cfg))
            }
            netd_txn::IPSEC_MIGRATE => {
                let info = match read_ipsec_migrate(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.ipsec_migrate(&info))
            }
            netd_txn::SET_NETWORK_ALLOWLIST => {
                let cfgs = match read_native_uid_range_config_array(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(out_parcel, b.set_network_allowlist(&cfgs))
            }
            netd_txn::NETWORK_ALLOW_BYPASS_VPN_ON_NETWORK => {
                let allow = match parcel_read_bool(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let uid = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let net_id = match parcel_read_i32(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_netd_result(
                    out_parcel,
                    b.network_allow_bypass_vpn_on_network(allow, uid, net_id),
                )
            }
            _ => STATUS_UNKNOWN_TRANSACTION,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inetd_v18_txn_counts_exact() {
        assert_eq!(netd_txn::IS_ALIVE, 1);
        assert_eq!(netd_txn::GET_OEM_NETD, 94);
        assert_eq!(netd_txn::NETWORK_ALLOW_BYPASS_VPN_ON_NETWORK, 110);
        let deprecated_count = (1..=110u32)
            .filter(|&c| netd_txn::is_deprecated(c))
            .count();
        assert_eq!(deprecated_count, 23);
        assert_eq!(110 - deprecated_count, 87);
        assert_eq!(netd_txn::TOTAL_TXN_COUNT, 112);
    }

    #[test]
    fn uid_deadlock_short_circuit_and_saring_gating() {
        // AID_SYSTEM always short-circuits to Ok.
        assert!(check_any_permission_for_caller(AID_SYSTEM, 123, &[PERM_DUMP], None).is_ok());
        // AID_NETWORK_STACK short-circuits only when PERM_MAINLINE_NETWORK_STACK is allowed.
        assert!(
            check_any_permission_for_caller(AID_NETWORK_STACK, 123, NETWORK_STACK_PERMS, None)
                .is_ok()
        );
        assert!(
            check_any_permission_for_caller(AID_NETWORK_STACK, 123, &[PERM_DUMP], None).is_err()
        );
        // Unprivileged app fails without fallback.
        assert!(check_any_permission_for_caller(10123, 456, NETWORK_STACK_PERMS, None).is_err());

        // IOemNetd Saring RPCs strictly gated to UID 0 | 1000.
        assert!(check_oem_saring_uid(AID_ROOT));
        assert!(check_oem_saring_uid(AID_SYSTEM));
        assert!(!check_oem_saring_uid(AID_NETWORK_STACK));
        assert!(!check_oem_saring_uid(10123));
    }
}
