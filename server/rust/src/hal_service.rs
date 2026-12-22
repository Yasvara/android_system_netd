// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Complete Vendor HAL V1 service (`"android.system.net.netd.INetd/default"`)
//! for Pure Rust Android 17 `netd`.
//!
//! - Exact `@VintfStability` AIDL V1 transaction table (`1..=8`) plus
//!   `getInterfaceVersion` (`1`) and `getInterfaceHash`
//!   (`"df6b978ed394ebbb7970a8d4110e4b29c9b8736b"`).
//! - Preserves verbatim the **Yasvara `rmnet_data*` rejection guard** in
//!   `addInterfaceToOemNetwork`, preventing vendor daemons (e.g.
//!   `nicmd`/`libnicm_modemproxy`) from hijacking ConnectivityService-managed
//!   cellular `rmnet_data*` interfaces into OEM NetId `1..=50`.
//! - Enforces OEM NetId bounds (`1..=50`), `netIdToNetHandle`/`netHandleToNetId`
//!   (`0xcafed00d`), `isValidForwardingPair`, and `NetdHwAidlService` forwarding
//!   requester refcounting.
//! - Also exposes `getFwmarkForOemNetwork` and IPsec helper methods on the
//!   service/backend for unified Rust HAL integration.

use std::ffi::{c_void, CString};
use std::os::fd::RawFd;
use std::sync::{Arc, Mutex, OnceLock};

use crate::binder_ffi::{
    parcel_read_bool, parcel_read_i64, parcel_read_string, parcel_write_i32, parcel_write_i64,
    parcel_write_ok, parcel_write_parcelable, parcel_write_status, parcel_write_string, AIBinder,
    AIBinder_Class, AIBinder_Class_define, AIBinder_getUserData, AIBinder_new, AParcel,
    BinderStatus, Status, StrongBinder, TransactionCode, STATUS_BAD_VALUE, STATUS_OK,
    STATUS_UNKNOWN_TRANSACTION,
};
use crate::fwmark_bits::{fwmark_encode, FwmarkFields};
use crate::service::{IpSecSaParams, IpSecSpParams, MarkMaskParcel, FWMARK_NET_ID_MASK};

// ---------------------------------------------------------------------------
// HAL V1 constants (android.system.net.netd.INetd)
// ---------------------------------------------------------------------------

pub const HAL_DESCRIPTOR: &str = "android.system.net.netd.INetd";
pub const HAL_SERVICE_INSTANCE: &str = "android.system.net.netd.INetd/default";
pub const HAL_INTERFACE_VERSION: i32 = 1;
pub const HAL_INTERFACE_HASH: &str = "df6b978ed394ebbb7970a8d4110e4b29c9b8736b";

/// Forwarding requester tag matching `NetdHwAidlService.cpp`.
pub const FORWARDING_REQUESTER: &str = "NetdHwAidlService";

/// OEM NetId range (`NetworkController::MIN_OEM_ID..=MAX_OEM_ID`).
pub const MIN_OEM_ID: u32 = 1;
pub const MAX_OEM_ID: u32 = 50;

/// Magic low-32-bit cookie for `net_handle_t` (`NetworkController.h`).
pub const HANDLE_MAGIC: u64 = 0xcafe_d00d;
pub const NETWORK_UNSPECIFIED: i64 = 0;

/// `Permission::PERMISSION_SYSTEM` (bitfield value 0x3 in `Fwmark`, includes `PERMISSION_NETWORK`).
pub const PERMISSION_SYSTEM: u8 = 3;

/// IPsec tunnel interface prefix (`INetd::IPSEC_INTERFACE_PREFIX`).
pub const IPSEC_IFACE_PREFIX: &str = "ipsec";

/// Yasvara cellular interface prefix blocked from OEM network hijacking.
pub const YASVARA_BLOCKED_CELLULAR_PREFIX: &str = "rmnet_data";

// Service-specific HAL status codes from `android.system.net.netd.INetd.aidl`.
pub const HAL_STATUS_OK: i32 = 0;
pub const STATUS_INVALID_ARGUMENTS: i32 = 1;
pub const STATUS_NO_NETWORK: i32 = 2;
pub const STATUS_ALREADY_EXISTS: i32 = 3;
pub const STATUS_PERMISSION_DENIED: i32 = 4;
pub const STATUS_UNKNOWN_ERROR: i32 = 5;

// Linux errno constants used in `toHalStatus`.
const EINVAL: i32 = 22;
const EEXIST: i32 = 17;
const ENONET: i32 = 64;
const EPERM: i32 = 1;

// ---------------------------------------------------------------------------
// Exact Vendor HAL V1 transaction codes (1..=8 + version/hash)
// Source: system/hardware/interfaces/net/netd/aidl/aidl_api/
//         android.system.net.netd/1/android/system/net/netd/INetd.aidl
// ---------------------------------------------------------------------------

pub mod hal_txn {
    use crate::binder_ffi::{
        TransactionCode, FIRST_CALL_TRANSACTION, TRANSACTION_GET_INTERFACE_HASH,
        TRANSACTION_GET_INTERFACE_VERSION,
    };

    pub const ADD_INTERFACE_TO_OEM_NETWORK: TransactionCode = FIRST_CALL_TRANSACTION; // 1
    pub const ADD_ROUTE_TO_OEM_NETWORK: TransactionCode = FIRST_CALL_TRANSACTION + 1; // 2
    pub const CREATE_OEM_NETWORK: TransactionCode = FIRST_CALL_TRANSACTION + 2; // 3
    pub const DESTROY_OEM_NETWORK: TransactionCode = FIRST_CALL_TRANSACTION + 3; // 4
    pub const REMOVE_INTERFACE_FROM_OEM_NETWORK: TransactionCode = FIRST_CALL_TRANSACTION + 4; // 5
    pub const REMOVE_ROUTE_FROM_OEM_NETWORK: TransactionCode = FIRST_CALL_TRANSACTION + 5; // 6
    pub const SET_FORWARDING_BETWEEN_INTERFACES: TransactionCode = FIRST_CALL_TRANSACTION + 6; // 7
    pub const SET_IP_FORWARD_ENABLE: TransactionCode = FIRST_CALL_TRANSACTION + 7; // 8

    pub const GET_INTERFACE_VERSION: TransactionCode = TRANSACTION_GET_INTERFACE_VERSION;
    pub const GET_INTERFACE_HASH: TransactionCode = TRANSACTION_GET_INTERFACE_HASH;

    pub const METHOD_COUNT: usize = 8;
}

// ---------------------------------------------------------------------------
// Pure-Rust HAL helpers & Yasvara rmnet_data* guard
// ---------------------------------------------------------------------------

/// Maps a negative POSIX errno (or 0) to an `android.system.net.netd.INetd`
/// service-specific status code (mirrors `toHalStatus()` in `NetdHwAidlService.cpp`).
#[inline]
pub const fn to_hal_status(ret: i32) -> i32 {
    match ret {
        0 => HAL_STATUS_OK,
        x if x == -EINVAL => STATUS_INVALID_ARGUMENTS,
        x if x == -EEXIST => STATUS_ALREADY_EXISTS,
        x if x == -ENONET => STATUS_NO_NETWORK,
        x if x == -EPERM => STATUS_PERMISSION_DENIED,
        _ => STATUS_UNKNOWN_ERROR,
    }
}

/// Returns `true` iff `net_id` is in the OEM network range `1..=50`.
#[inline]
pub const fn is_oem_net_id(net_id: u32) -> bool {
    net_id >= MIN_OEM_ID && net_id <= MAX_OEM_ID
}

/// Converts a `net_id` to an Android `net_handle_t` (`NetworkController.h`).
#[inline]
pub const fn net_id_to_net_handle(net_id: u32) -> i64 {
    if net_id == 0 {
        NETWORK_UNSPECIFIED
    } else {
        (((net_id as u64) << 32) | HANDLE_MAGIC) as i64
    }
}

/// Converts an Android `net_handle_t` back to a `net_id` (`NetworkController.h`).
#[inline]
pub const fn net_handle_to_net_id(net_handle: i64) -> u32 {
    let raw = net_handle as u64;
    if net_handle != NETWORK_UNSPECIFIED && (raw & 0xFFFF_FFFF) != HANDLE_MAGIC {
        return 0;
    }
    ((raw >> 32) & 0xFFFF_FFFF) as u32
}

/// Yasvara guard: returns `true` if `ifname` is a cellular `rmnet_data*`
/// interface that vendor daemons MUST NOT hijack into an OEM network.
#[inline]
pub fn is_blocked_cellular_oem_iface(ifname: &str) -> bool {
    ifname.starts_with(YASVARA_BLOCKED_CELLULAR_PREFIX)
}

/// Returns `true` if `iface` is a valid non-OEM forwarding peer (`ipsec*` or `dummy*`),
/// matching `NetdHwUtils.h::isValidOtherIface`.
#[inline]
pub fn is_valid_other_iface(iface: &str) -> bool {
    iface.starts_with(IPSEC_IFACE_PREFIX) || iface.starts_with("dummy")
}

/// Validates a `(input_if, output_if)` forwarding pair per `NetdHwUtils.h::isValidForwardingPair`.
pub fn is_valid_forwarding_pair(
    input_if: &str,
    output_if: &str,
    get_net_for_if: impl Fn(&str) -> u32,
) -> bool {
    let input_oem = is_oem_net_id(get_net_for_if(input_if));
    let output_oem = is_oem_net_id(get_net_for_if(output_if));
    if !input_oem && !output_oem {
        return false;
    }
    (input_oem || is_valid_other_iface(input_if))
        && (output_oem || is_valid_other_iface(output_if))
}

/// Computes the `Fwmark` for a newly created OEM network.
#[inline]
pub fn make_oem_fwmark(net_id: u32) -> i32 {
    fwmark_encode(FwmarkFields {
        net_id: net_id as u16,
        explicitly_selected: 1,
        protected_from_vpn: 1,
        permission: PERMISSION_SYSTEM,
        uid_billing_done: 0,
        _pad: 0,
    }) as i32
}

/// `android.system.net.netd.INetd.OemNetwork` parcelable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OemNetwork {
    pub network_handle: i64,
    pub packet_mark: i32,
}

// ---------------------------------------------------------------------------
// HAL Backend trait
// ---------------------------------------------------------------------------

/// Controller backend for the Vendor HAL service.
pub trait HalBackend: Send + Sync + 'static {
    fn create_physical_oem_network(&self, permission: u8) -> Result<u32, i32>;
    fn destroy_network(&self, net_id: u32) -> Result<(), i32>;
    fn add_route(
        &self,
        net_id: u32,
        ifname: &str,
        destination: &str,
        nexthop: Option<&str>,
    ) -> Result<(), i32>;
    fn remove_route(
        &self,
        net_id: u32,
        ifname: &str,
        destination: &str,
        nexthop: Option<&str>,
    ) -> Result<(), i32>;
    fn add_interface_to_network(&self, net_id: u32, ifname: &str) -> Result<(), i32>;
    fn remove_interface_from_network(&self, net_id: u32, ifname: &str) -> Result<(), i32>;
    fn get_network_for_interface(&self, ifname: &str) -> u32;
    fn enable_forwarding(&self, requester: &str) -> bool;
    fn disable_forwarding(&self, requester: &str) -> bool;
    fn enable_tethering(&self, input_if: &str, output_if: &str) -> Result<(), i32>;
    fn disable_tethering(&self, input_if: &str, output_if: &str) -> Result<(), i32>;

    // IPsec helpers exposed alongside the OEM network operations.
    fn ipsec_set_encap_socket_owner(&self, sock_fd: RawFd, new_uid: i32) -> Result<(), i32>;
    fn ipsec_allocate_spi(
        &self,
        transform_id: i32,
        local_addr: &str,
        remote_addr: &str,
        in_spi: i32,
    ) -> Result<i32, i32>;
    fn ipsec_add_security_association(&self, sa: &IpSecSaParams) -> Result<(), i32>;
    fn ipsec_delete_security_association(
        &self,
        transform_id: i32,
        src_addr: &str,
        dst_addr: &str,
        spi: i32,
        mark_value: i32,
        mark_mask: i32,
        interface_id: i32,
    ) -> Result<(), i32>;
    fn ipsec_apply_transport_mode_transform(
        &self,
        sock_fd: RawFd,
        transform_id: i32,
        direction: i32,
        src_addr: &str,
        dst_addr: &str,
        spi: i32,
    ) -> Result<(), i32>;
    fn ipsec_remove_transport_mode_transform(&self, sock_fd: RawFd) -> Result<(), i32>;
    fn ipsec_add_security_policy(&self, sp: &IpSecSpParams) -> Result<(), i32>;
    fn ipsec_update_security_policy(&self, sp: &IpSecSpParams) -> Result<(), i32>;
    fn ipsec_delete_security_policy(
        &self,
        transform_id: i32,
        sel_addr_family: i32,
        direction: i32,
        mark_value: i32,
        mark_mask: i32,
        interface_id: i32,
    ) -> Result<(), i32>;
}

// ---------------------------------------------------------------------------
// Core HAL service logic (callable directly or via Binder onTransact)
// ---------------------------------------------------------------------------

pub struct HalServiceCore {
    backend: Arc<dyn HalBackend>,
    tether_lock: Mutex<()>,
}

impl HalServiceCore {
    pub fn new(backend: Arc<dyn HalBackend>) -> Self {
        Self {
            backend,
            tether_lock: Mutex::new(()),
        }
    }

    pub fn create_oem_network(&self) -> Result<OemNetwork, i32> {
        let net_id = self
            .backend
            .create_physical_oem_network(PERMISSION_SYSTEM)
            .map_err(to_hal_status)?;
        Ok(OemNetwork {
            network_handle: net_id_to_net_handle(net_id),
            packet_mark: make_oem_fwmark(net_id),
        })
    }

    pub fn destroy_oem_network(&self, net_handle: i64) -> Result<(), i32> {
        let net_id = net_handle_to_net_id(net_handle);
        if !is_oem_net_id(net_id) {
            return Err(STATUS_INVALID_ARGUMENTS);
        }
        self.backend.destroy_network(net_id).map_err(to_hal_status)
    }

    pub fn add_route_to_oem_network(
        &self,
        network_handle: i64,
        ifname: &str,
        destination: &str,
        nexthop: &str,
    ) -> Result<(), i32> {
        let net_id = net_handle_to_net_id(network_handle);
        if !is_oem_net_id(net_id) {
            return Err(STATUS_INVALID_ARGUMENTS);
        }
        let nh = if nexthop.is_empty() { None } else { Some(nexthop) };
        self.backend
            .add_route(net_id, ifname, destination, nh)
            .map_err(to_hal_status)
    }

    pub fn remove_route_from_oem_network(
        &self,
        network_handle: i64,
        ifname: &str,
        destination: &str,
        nexthop: &str,
    ) -> Result<(), i32> {
        let net_id = net_handle_to_net_id(network_handle);
        if !is_oem_net_id(net_id) {
            return Err(STATUS_INVALID_ARGUMENTS);
        }
        let nh = if nexthop.is_empty() { None } else { Some(nexthop) };
        self.backend
            .remove_route(net_id, ifname, destination, nh)
            .map_err(to_hal_status)
    }

    /// Adds `ifname` to OEM network `network_handle`.
    ///
    /// Preserves the mandatory **Yasvara `rmnet_data*` rejection guard**:
    /// rejects any cellular `rmnet_data*` interface with `STATUS_PERMISSION_DENIED`.
    pub fn add_interface_to_oem_network(
        &self,
        network_handle: i64,
        ifname: &str,
    ) -> Result<(), i32> {
        let net_id = net_handle_to_net_id(network_handle);
        if !is_oem_net_id(net_id) {
            return Err(STATUS_INVALID_ARGUMENTS);
        }

        // Prevent vendor daemons (e.g., nicmd/libnicm_modemproxy) from hijacking
        // ConnectivityService-managed cellular rmnet_data* interfaces into OEM NetId 1..50.
        if is_blocked_cellular_oem_iface(ifname) {
            return Err(STATUS_PERMISSION_DENIED);
        }

        self.backend
            .add_interface_to_network(net_id, ifname)
            .map_err(to_hal_status)
    }

    pub fn remove_interface_from_oem_network(
        &self,
        network_handle: i64,
        ifname: &str,
    ) -> Result<(), i32> {
        let net_id = net_handle_to_net_id(network_handle);
        if !is_oem_net_id(net_id) {
            return Err(STATUS_INVALID_ARGUMENTS);
        }
        self.backend
            .remove_interface_from_network(net_id, ifname)
            .map_err(to_hal_status)
    }

    pub fn set_ip_forward_enable(&self, enable: bool) -> Result<(), i32> {
        let _guard = self.tether_lock.lock();
        let ok = if enable {
            self.backend.enable_forwarding(FORWARDING_REQUESTER)
        } else {
            self.backend.disable_forwarding(FORWARDING_REQUESTER)
        };
        if ok { Ok(()) } else { Err(STATUS_UNKNOWN_ERROR) }
    }

    pub fn set_forwarding_between_interfaces(
        &self,
        input_if: &str,
        output_if: &str,
        enable: bool,
    ) -> Result<(), i32> {
        let _guard = self.tether_lock.lock();
        if !is_valid_forwarding_pair(input_if, output_if, |ifn| {
            self.backend.get_network_for_interface(ifn)
        }) {
            return Err(STATUS_INVALID_ARGUMENTS);
        }
        let res = if enable {
            self.backend.enable_tethering(input_if, output_if)
        } else {
            self.backend.disable_tethering(input_if, output_if)
        };
        res.map_err(to_hal_status)
    }

    pub fn get_fwmark_for_oem_network(&self, network_handle: i64) -> Result<MarkMaskParcel, i32> {
        let net_id = net_handle_to_net_id(network_handle);
        if !is_oem_net_id(net_id) {
            return Err(STATUS_INVALID_ARGUMENTS);
        }
        Ok(MarkMaskParcel {
            mark: make_oem_fwmark(net_id),
            mask: FWMARK_NET_ID_MASK,
        })
    }

    pub fn ipsec_set_encap_socket_owner(&self, sock_fd: RawFd, new_uid: i32) -> Result<(), i32> {
        self.backend
            .ipsec_set_encap_socket_owner(sock_fd, new_uid)
            .map_err(to_hal_status)
    }

    pub fn ipsec_allocate_spi(
        &self,
        transform_id: i32,
        local_addr: &str,
        remote_addr: &str,
        in_spi: i32,
    ) -> Result<i32, i32> {
        self.backend
            .ipsec_allocate_spi(transform_id, local_addr, remote_addr, in_spi)
            .map_err(to_hal_status)
    }

    pub fn ipsec_add_security_association(&self, sa: &IpSecSaParams) -> Result<(), i32> {
        self.backend
            .ipsec_add_security_association(sa)
            .map_err(to_hal_status)
    }

    pub fn ipsec_delete_security_association(
        &self,
        transform_id: i32,
        src_addr: &str,
        dst_addr: &str,
        spi: i32,
        mark_value: i32,
        mark_mask: i32,
        interface_id: i32,
    ) -> Result<(), i32> {
        self.backend
            .ipsec_delete_security_association(
                transform_id,
                src_addr,
                dst_addr,
                spi,
                mark_value,
                mark_mask,
                interface_id,
            )
            .map_err(to_hal_status)
    }

    pub fn ipsec_apply_transport_mode_transform(
        &self,
        sock_fd: RawFd,
        transform_id: i32,
        direction: i32,
        src_addr: &str,
        dst_addr: &str,
        spi: i32,
    ) -> Result<(), i32> {
        self.backend
            .ipsec_apply_transport_mode_transform(
                sock_fd,
                transform_id,
                direction,
                src_addr,
                dst_addr,
                spi,
            )
            .map_err(to_hal_status)
    }

    pub fn ipsec_remove_transport_mode_transform(&self, sock_fd: RawFd) -> Result<(), i32> {
        self.backend
            .ipsec_remove_transport_mode_transform(sock_fd)
            .map_err(to_hal_status)
    }

    pub fn ipsec_add_security_policy(&self, sp: &IpSecSpParams) -> Result<(), i32> {
        self.backend
            .ipsec_add_security_policy(sp)
            .map_err(to_hal_status)
    }

    pub fn ipsec_update_security_policy(&self, sp: &IpSecSpParams) -> Result<(), i32> {
        self.backend
            .ipsec_update_security_policy(sp)
            .map_err(to_hal_status)
    }

    pub fn ipsec_delete_security_policy(
        &self,
        transform_id: i32,
        sel_addr_family: i32,
        direction: i32,
        mark_value: i32,
        mark_mask: i32,
        interface_id: i32,
    ) -> Result<(), i32> {
        self.backend
            .ipsec_delete_security_policy(
                transform_id,
                sel_addr_family,
                direction,
                mark_value,
                mark_mask,
                interface_id,
            )
            .map_err(to_hal_status)
    }
}

// ---------------------------------------------------------------------------
// Binder NDK registration (`@VintfStability`)
// ---------------------------------------------------------------------------

struct SendSyncClass(*mut AIBinder_Class);
// SAFETY: `AIBinder_Class*` is immutable and process-lifetime once defined.
unsafe impl Send for SendSyncClass {}
unsafe impl Sync for SendSyncClass {}

/// Pure Rust Vendor HAL V1 Binder service (`"android.system.net.netd.INetd/default"`).
pub struct NetdHwAidlService {
    binder: StrongBinder,
}

impl NetdHwAidlService {
    pub fn new(backend: Arc<dyn HalBackend>) -> Option<Self> {
        static HAL_CLASS: OnceLock<SendSyncClass> = OnceLock::new();
        let cls = HAL_CLASS
            .get_or_init(|| {
                let desc = CString::new(HAL_DESCRIPTOR).unwrap();
                // SAFETY: Valid descriptor and callbacks.
                let ptr = unsafe {
                    AIBinder_Class_define(
                        desc.as_ptr(),
                        hal_on_create,
                        hal_on_destroy,
                        hal_on_transact,
                    )
                };
                SendSyncClass(ptr)
            })
            .0;
        if cls.is_null() {
            return None;
        }
        let core = Box::new(HalServiceCore::new(backend));
        let raw_core = Box::into_raw(core).cast::<c_void>();
        // SAFETY: `cls` is valid; `raw_core` is freed in `hal_on_destroy`.
        let binder = unsafe { StrongBinder::from_raw(AIBinder_new(cls, raw_core)) }?;
        // `@VintfStability` interface required for Vendor HAL clients.
        binder.mark_vintf_stability();
        Some(Self { binder })
    }

    /// Registers this HAL service as `"android.system.net.netd.INetd/default"`.
    pub fn register(&self) -> Result<(), i32> {
        self.binder.add_service(HAL_SERVICE_INSTANCE)
    }

    pub fn binder(&self) -> &StrongBinder {
        &self.binder
    }
}

unsafe extern "C" fn hal_on_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn hal_on_destroy(user_data: *mut c_void) {
    if !user_data.is_null() {
        // SAFETY: `user_data` was allocated via `Box::into_raw`.
        drop(unsafe { Box::from_raw(user_data as *mut HalServiceCore) });
    }
}

#[inline]
unsafe fn write_hal_result(out: *mut AParcel, res: Result<(), i32>) -> BinderStatus {
    let st = match res {
        Ok(()) => Status::ok(),
        Err(hal_code) => Status::from_service_specific(hal_code),
    };
    // SAFETY: Caller passes a valid writable `AParcel*`.
    unsafe { parcel_write_status(out, &st) }
}

unsafe extern "C" fn hal_on_transact(
    binder: *mut AIBinder,
    code: TransactionCode,
    in_parcel: *const AParcel,
    out_parcel: *mut AParcel,
) -> BinderStatus {
    if code == hal_txn::GET_INTERFACE_VERSION {
        // SAFETY: `out_parcel` is valid.
        let rc = unsafe { parcel_write_ok(out_parcel) };
        if rc != STATUS_OK {
            return rc;
        }
        return unsafe { parcel_write_i32(out_parcel, HAL_INTERFACE_VERSION) };
    }
    if code == hal_txn::GET_INTERFACE_HASH {
        // SAFETY: `out_parcel` is valid.
        let rc = unsafe { parcel_write_ok(out_parcel) };
        if rc != STATUS_OK {
            return rc;
        }
        return unsafe { parcel_write_string(out_parcel, HAL_INTERFACE_HASH) };
    }

    // SAFETY: `binder` userdata is `*mut HalServiceCore`.
    let raw_ud = unsafe { AIBinder_getUserData(binder) };
    if raw_ud.is_null() {
        return STATUS_BAD_VALUE;
    }
    // SAFETY: Valid for lifetime of `binder`.
    let core = unsafe { &*(raw_ud as *const HalServiceCore) };

    // SAFETY: All `parcel_*` calls operate on valid `in_parcel` / `out_parcel`.
    unsafe {
        match code {
            hal_txn::ADD_INTERFACE_TO_OEM_NETWORK => {
                let handle = match parcel_read_i64(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_hal_result(out_parcel, core.add_interface_to_oem_network(handle, &ifname))
            }
            hal_txn::ADD_ROUTE_TO_OEM_NETWORK => {
                let handle = match parcel_read_i64(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let dst = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let nh = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_hal_result(
                    out_parcel,
                    core.add_route_to_oem_network(handle, &ifname, &dst, &nh),
                )
            }
            hal_txn::CREATE_OEM_NETWORK => match core.create_oem_network() {
                Ok(net) => {
                    let rc = parcel_write_ok(out_parcel);
                    if rc != STATUS_OK {
                        return rc;
                    }
                    parcel_write_parcelable(out_parcel, |p| {
                        let r = parcel_write_i64(p, net.network_handle);
                        if r != STATUS_OK {
                            return r;
                        }
                        parcel_write_i32(p, net.packet_mark)
                    })
                }
                Err(code) => write_hal_result(out_parcel, Err(code)),
            },
            hal_txn::DESTROY_OEM_NETWORK => {
                let handle = match parcel_read_i64(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_hal_result(out_parcel, core.destroy_oem_network(handle))
            }
            hal_txn::REMOVE_INTERFACE_FROM_OEM_NETWORK => {
                let handle = match parcel_read_i64(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_hal_result(
                    out_parcel,
                    core.remove_interface_from_oem_network(handle, &ifname),
                )
            }
            hal_txn::REMOVE_ROUTE_FROM_OEM_NETWORK => {
                let handle = match parcel_read_i64(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ifname = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let dst = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let nh = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_hal_result(
                    out_parcel,
                    core.remove_route_from_oem_network(handle, &ifname, &dst, &nh),
                )
            }
            hal_txn::SET_FORWARDING_BETWEEN_INTERFACES => {
                let in_if = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let out_if = match parcel_read_string(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let enable = match parcel_read_bool(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_hal_result(
                    out_parcel,
                    core.set_forwarding_between_interfaces(&in_if, &out_if, enable),
                )
            }
            hal_txn::SET_IP_FORWARD_ENABLE => {
                let enable = match parcel_read_bool(in_parcel) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                write_hal_result(out_parcel, core.set_ip_forward_enable(enable))
            }
            _ => STATUS_UNKNOWN_TRANSACTION,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockHalBackend;
    impl HalBackend for MockHalBackend {
        fn create_physical_oem_network(&self, _permission: u8) -> Result<u32, i32> {
            Ok(1)
        }
        fn destroy_network(&self, _net_id: u32) -> Result<(), i32> {
            Ok(())
        }
        fn add_route(&self, _: u32, _: &str, _: &str, _: Option<&str>) -> Result<(), i32> {
            Ok(())
        }
        fn remove_route(&self, _: u32, _: &str, _: &str, _: Option<&str>) -> Result<(), i32> {
            Ok(())
        }
        fn add_interface_to_network(&self, _: u32, _: &str) -> Result<(), i32> {
            Ok(())
        }
        fn remove_interface_from_network(&self, _: u32, _: &str) -> Result<(), i32> {
            Ok(())
        }
        fn get_network_for_interface(&self, ifname: &str) -> u32 {
            if ifname == "oem0" { 1 } else { 100 }
        }
        fn enable_forwarding(&self, _: &str) -> bool {
            true
        }
        fn disable_forwarding(&self, _: &str) -> bool {
            true
        }
        fn enable_tethering(&self, _: &str, _: &str) -> Result<(), i32> {
            Ok(())
        }
        fn disable_tethering(&self, _: &str, _: &str) -> Result<(), i32> {
            Ok(())
        }
        fn ipsec_set_encap_socket_owner(&self, _: RawFd, _: i32) -> Result<(), i32> {
            Ok(())
        }
        fn ipsec_allocate_spi(&self, _: i32, _: &str, _: &str, spi: i32) -> Result<i32, i32> {
            Ok(spi)
        }
        fn ipsec_add_security_association(&self, _: &IpSecSaParams) -> Result<(), i32> {
            Ok(())
        }
        fn ipsec_delete_security_association(
            &self,
            _: i32,
            _: &str,
            _: &str,
            _: i32,
            _: i32,
            _: i32,
            _: i32,
        ) -> Result<(), i32> {
            Ok(())
        }
        fn ipsec_apply_transport_mode_transform(
            &self,
            _: RawFd,
            _: i32,
            _: i32,
            _: &str,
            _: &str,
            _: i32,
        ) -> Result<(), i32> {
            Ok(())
        }
        fn ipsec_remove_transport_mode_transform(&self, _: RawFd) -> Result<(), i32> {
            Ok(())
        }
        fn ipsec_add_security_policy(&self, _: &IpSecSpParams) -> Result<(), i32> {
            Ok(())
        }
        fn ipsec_update_security_policy(&self, _: &IpSecSpParams) -> Result<(), i32> {
            Ok(())
        }
        fn ipsec_delete_security_policy(
            &self,
            _: i32,
            _: i32,
            _: i32,
            _: i32,
            _: i32,
            _: i32,
        ) -> Result<(), i32> {
            Ok(())
        }
    }

    #[test]
    fn yasvara_rmnet_data_guard_rejects_cellular_hijack() {
        let core = HalServiceCore::new(Arc::new(MockHalBackend));
        let oem_handle = net_id_to_net_handle(1);

        assert_eq!(
            core.add_interface_to_oem_network(oem_handle, "rmnet_data0"),
            Err(STATUS_PERMISSION_DENIED)
        );
        assert_eq!(
            core.add_interface_to_oem_network(oem_handle, "rmnet_data12"),
            Err(STATUS_PERMISSION_DENIED)
        );
        // Non-rmnet_data interface on valid OEM netId succeeds.
        assert_eq!(core.add_interface_to_oem_network(oem_handle, "oem0"), Ok(()));
        // Non-OEM netId rejected with STATUS_INVALID_ARGUMENTS.
        let non_oem = net_id_to_net_handle(100);
        assert_eq!(
            core.add_interface_to_oem_network(non_oem, "oem0"),
            Err(STATUS_INVALID_ARGUMENTS)
        );
    }

    #[test]
    fn net_handle_roundtrip_and_forwarding_pair() {
        for id in [1u32, 25, 50, 100] {
            let h = net_id_to_net_handle(id);
            assert_eq!(net_handle_to_net_id(h), id);
        }
        assert_eq!(net_handle_to_net_id(0x1234), 0);

        let lookup = |ifn: &str| if ifn == "oem0" { 1 } else { 100 };
        assert!(is_valid_forwarding_pair("oem0", "ipsec0", lookup));
        assert!(is_valid_forwarding_pair("dummy0", "oem0", lookup));
        assert!(!is_valid_forwarding_pair("wlan0", "rmnet_data0", lookup));
        assert!(!is_valid_forwarding_pair("oem0", "wlan0", lookup));
    }
}
