// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! APEX FFI seams and Yasvara Saring integration for Pure Rust `netd`.
//!
//! Bridges the platform `netd` daemon across the three native boundaries:
//! 1. `libnetd_updatable.so` (`com.android.tethering` APEX) — cgroup v2 BPF
//!    initialization and socket tagging (`libnetd_updatable_init`,
//!    `libnetd_updatable_tagSocket`, `libnetd_updatable_untagSocket`).
//! 2. `libnetd_resolv.so` (`com.android.resolv` APEX) — `ResolverNetdCallbacks`
//!    with all 5 non-null `extern "C"` callbacks, `TAG_SYSTEM_DNS -> AID_DNS`
//!    remap (b/159994981), and the one-shot Yasvara `0x53524E47` ("SRNG")
//!    `SaringDnsOps` handshake.
//! 3. `libsaring_ffi` (`vendor/yasvara/saring/src/ffi.rs`) — DNS domain
//!    filtering, network change notification, and all 7 `IOemNetd` Saring RPCs.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

/// `TAG_SYSTEM_DNS` from `packages/modules/DnsResolver/include/netd_resolv/resolv.h`.
pub const TAG_SYSTEM_DNS: u32 = 0xFFFF_FF82;

/// `AID_DNS` from `private/android_filesystem_config.h`.
pub const AID_DNS: u32 = 1051;

/// `NETID_UNSET` from `resolv.h`.
pub const NETID_UNSET: u32 = 0;

/// `MARK_UNSET` from `resolv.h`.
pub const MARK_UNSET: u32 = 0;

/// Uninitialized UID sentinel in `android_net_context`.
pub const NET_CONTEXT_INVALID_UID: u32 = u32::MAX;

/// Uninitialized PID sentinel in `android_net_context`.
pub const NET_CONTEXT_INVALID_PID: i32 = -1;

/// `android_net_context.flags` bitmasks from `resolv.h`.
pub const NET_CONTEXT_FLAG_USE_LOCAL_NAMESERVERS: u32 = 0x0000_0001;
pub const NET_CONTEXT_FLAG_USE_EDNS: u32 = 0x0000_0002;
pub const NET_CONTEXT_FLAG_USE_DNS_OVER_TLS: u32 = 0x0000_0004;

/// Magic value `"SRNG"` passed in `android_net_context.{app_netid, uid}` during
/// `resolv_init` to hand `SaringDnsOps` into `libnetd_resolv.so` without
/// changing `ResolverNetdCallbacks` or `libnetd_resolv.map.txt`.
pub const SARING_OPS_MAGIC: u32 = 0x5352_4E47;

/// Number of `i64` counters returned by `saring_stats`:
/// `[checked, refused, entries, created, cache_hits, poison_blocked]`.
pub const SARING_STATS_COUNT: usize = 6;

/// Buffer size for `saring_log` (256 entries * ~280 bytes fits in 96 KiB).
const SARING_LOG_BUF_CAP: usize = 96 * 1024;

// ---------------------------------------------------------------------------
// Exact C ABI structs
// ---------------------------------------------------------------------------

/// Exact C layout of `struct android_net_context` from `netd_resolv/resolv.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AndroidNetContext {
    pub app_netid: u32,
    pub app_mark: u32,
    pub dns_netid: u32,
    pub dns_mark: u32,
    pub uid: u32,
    pub flags: u32,
    pub pid: i32,
}

impl Default for AndroidNetContext {
    fn default() -> Self {
        Self {
            app_netid: NETID_UNSET,
            app_mark: MARK_UNSET,
            dns_netid: NETID_UNSET,
            dns_mark: MARK_UNSET,
            uid: NET_CONTEXT_INVALID_UID,
            flags: 0,
            pid: NET_CONTEXT_INVALID_PID,
        }
    }
}

/// Exact C layout of `struct ResolverNetdCallbacks` from `netd_resolv/resolv.h`.
///
/// All 5 function pointers are guaranteed non-null on Android R+.
/// In AArch64 C++ ABI, `const android_net_context&` is passed identically to
/// `*const AndroidNetContext`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ResolverNetdCallbacks {
    pub check_calling_permission: unsafe extern "C" fn(permission: *const c_char) -> bool,
    pub get_network_context:
        unsafe extern "C" fn(netid: u32, uid: u32, netcontext: *mut AndroidNetContext),
    pub log: unsafe extern "C" fn(msg: *const c_char),
    pub tag_socket: unsafe extern "C" fn(sock_fd: c_int, tag: u32, uid: u32, pid: i32) -> c_int,
    pub evaluate_domain_name:
        unsafe extern "C" fn(netcontext: *const AndroidNetContext, host: *const c_char) -> bool,
}

/// Exact C layout of `SaringDnsOps` from `vendor/yasvara/saring/src/ffi.rs`.
#[repr(C)]
pub struct SaringDnsOps {
    pub version: u32,
    pub resolve: unsafe extern "C" fn(
        netid: u32,
        mark: u32,
        uid: u32,
        flags: u32,
        query: *const u8,
        query_len: usize,
        answer: *mut u8,
        answer_cap: usize,
        rcode: *mut i32,
    ) -> isize,
    pub inspect_answer: unsafe extern "C" fn(
        netid: u32,
        mark: u32,
        query: *const u8,
        query_len: usize,
        answer: *mut u8,
        answer_len: usize,
        answer_cap: usize,
        rcode: *mut i32,
    ) -> isize,
    pub flush_net: extern "C" fn(netid: u32),
}

// ---------------------------------------------------------------------------
// Raw extern "C" FFI declarations (zero external crates)
// ---------------------------------------------------------------------------

unsafe extern "C" {
    // POSIX libc
    fn getpid() -> i32;

    // libnetd_updatable.so (NetdUpdatablePublic.h)
    pub fn libnetd_updatable_init(cg2_path: *const c_char) -> c_int;
    pub fn libnetd_updatable_tagSocket(
        sock_fd: c_int,
        tag: u32,
        charge_uid: u32,
        real_uid: u32,
    ) -> c_int;
    pub fn libnetd_updatable_untagSocket(sock_fd: c_int) -> c_int;

    // libnetd_resolv.so (netd_resolv/resolv.h)
    pub fn resolv_init(callbacks: *const ResolverNetdCallbacks) -> bool;
    pub fn resolv_has_nameservers(netid: u32) -> bool;
    pub fn resolv_gethostbyaddr_from_cache(
        net_id: u32,
        domain_name: *mut c_char,
        domain_name_size: usize,
        ip_address: *const c_char,
        af: c_int,
    ) -> bool;

    // libsaring_ffi (vendor/yasvara/saring/src/ffi.rs)
    pub fn saring_init();
    pub fn saring_dns_ops() -> *const SaringDnsOps;
    pub fn saring_evaluate_domain(uid: u32, name: *const c_char) -> bool;
    pub fn saring_on_network_change(netid: u32, force: bool);
    pub fn saring_begin() -> bool;
    pub fn saring_append(chunk: *const u8, len: usize) -> bool;
    pub fn saring_commit() -> i64;
    pub fn saring_configure(
        enabled: bool,
        exempt_ids: *const i32,
        exempt_len: usize,
        pause_seconds: i32,
    );
    pub fn saring_set_options(
        dns_mode: u8,
        safesearch: u8,
        blocked_ids: *const i32,
        blocked_len: usize,
    );
    pub fn saring_stats(out: *mut i64, cap: usize) -> usize;
    pub fn saring_log(clear: bool, out: *mut u8, cap: usize) -> usize;
}

// ---------------------------------------------------------------------------
// libnetd_updatable.so safe wrappers
// ---------------------------------------------------------------------------

/// Initializes `libnetd_updatable.so` with the cgroup v2 mount root `cg2_path`.
/// Returns `Ok(())` on 0 or `Err(errno)` on negative POSIX error code.
pub fn updatable_init(cg2_path: &str) -> Result<(), i32> {
    let c_path = CString::new(cg2_path).map_err(|_| -22)?; // -EINVAL
    // SAFETY: `c_path` is a valid NUL-terminated C string for the duration of the call.
    let rc = unsafe { libnetd_updatable_init(c_path.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(rc)
    }
}

/// Tags `sock_fd` with `(tag, charge_uid)` using `real_uid` for permission check.
pub fn updatable_tag_socket(
    sock_fd: RawFd,
    tag: u32,
    charge_uid: u32,
    real_uid: u32,
) -> Result<(), i32> {
    // SAFETY: `libnetd_updatable_tagSocket` validates `sock_fd` and returns negative errno on error.
    let rc = unsafe { libnetd_updatable_tagSocket(sock_fd, tag, charge_uid, real_uid) };
    if rc == 0 {
        Ok(())
    } else {
        Err(rc)
    }
}

/// Removes any traffic tag from `sock_fd`.
pub fn updatable_untag_socket(sock_fd: RawFd) -> Result<(), i32> {
    // SAFETY: `libnetd_updatable_untagSocket` validates `sock_fd` and returns negative errno on error.
    let rc = unsafe { libnetd_updatable_untagSocket(sock_fd) };
    if rc == 0 {
        Ok(())
    } else {
        Err(rc)
    }
}

/// Pure-Rust helper implementing the `TAG_SYSTEM_DNS -> AID_DNS` remap (b/159994981).
#[inline]
pub const fn remap_dns_tag_uid(tag: u32, uid: u32) -> u32 {
    if tag == TAG_SYSTEM_DNS {
        AID_DNS
    } else {
        uid
    }
}

// ---------------------------------------------------------------------------
// Resolver callback hooks + 5 extern "C" callbacks
// ---------------------------------------------------------------------------

/// Platform hooks supplied by the Rust `netd` controllers before calling
/// [`init_dns_resolver`].
pub trait ResolverHooks: Send + Sync + 'static {
    fn check_calling_permission(&self, permission: &str) -> bool;
    fn get_network_context(&self, net_id: u32, uid: u32) -> AndroidNetContext;
    fn is_uid_allowed(&self, net_id: u32, uid: u32) -> bool;
    fn log(&self, msg: &str);
}

static RESOLVER_HOOKS: OnceLock<Box<dyn ResolverHooks>> = OnceLock::new();
static SARING_OPS_HANDED: AtomicBool = AtomicBool::new(false);

/// Registers the platform controller hooks used by `libnetd_resolv.so` callbacks.
/// Returns `Err` if hooks were already installed.
pub fn install_resolver_hooks(hooks: Box<dyn ResolverHooks>) -> Result<(), Box<dyn ResolverHooks>> {
    RESOLVER_HOOKS.set(hooks)
}

unsafe extern "C" fn check_calling_permission_cb(permission: *const c_char) -> bool {
    if permission.is_null() {
        return false;
    }
    // SAFETY: Caller passes a valid NUL-terminated permission string.
    let Ok(perm) = unsafe { CStr::from_ptr(permission) }.to_str() else {
        return false;
    };
    match RESOLVER_HOOKS.get() {
        Some(hooks) => hooks.check_calling_permission(perm),
        None => false,
    }
}

unsafe extern "C" fn get_network_context_cb(
    net_id: u32,
    uid: u32,
    netcontext: *mut AndroidNetContext,
) {
    if netcontext.is_null() {
        return;
    }
    let ctx = match RESOLVER_HOOKS.get() {
        Some(hooks) => hooks.get_network_context(net_id, uid),
        None => AndroidNetContext::default(),
    };
    // SAFETY: `netcontext` is non-null and owned by the caller for writing.
    unsafe {
        netcontext.write(ctx);
    }
}

unsafe extern "C" fn log_cb(msg: *const c_char) {
    if msg.is_null() {
        return;
    }
    // SAFETY: Caller passes a valid NUL-terminated log line.
    let bytes = unsafe { CStr::from_ptr(msg) }.to_bytes();
    let text = String::from_utf8_lossy(bytes);
    if let Some(hooks) = RESOLVER_HOOKS.get() {
        hooks.log(&text);
    }
}

unsafe extern "C" fn tag_socket_cb(sock_fd: c_int, tag: u32, uid: u32, _pid: i32) -> c_int {
    // Workaround for secureVPN with VpnIsolation enabled (b/159994981).
    let effective_uid = remap_dns_tag_uid(tag, uid);
    // SAFETY: Forwards directly to `libnetd_updatable_tagSocket` with `AID_DNS` as realUid.
    unsafe { libnetd_updatable_tagSocket(sock_fd, tag, effective_uid, AID_DNS) }
}

/// Core one-shot Yasvara Saring handshake helper, factored for deterministic unit testing.
///
/// Returns `Some(true)` if the handshake matched and wrote `ops_ptr` into `name_slot`,
/// `Some(false)` if the handshake matched but was already claimed once, or `None` if
/// this is a normal domain-evaluation call.
#[inline]
unsafe fn try_saring_handshake(
    ctx: &AndroidNetContext,
    name: *const c_char,
    current_pid: i32,
    handed_flag: &AtomicBool,
    ops_fn: impl FnOnce() -> *const c_void,
) -> Option<bool> {
    if ctx.app_netid == SARING_OPS_MAGIC
        && ctx.uid == SARING_OPS_MAGIC
        && ctx.pid == current_pid
        && !name.is_null()
    {
        if handed_flag
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            // SAFETY: During the one-shot handshake from `libnetd_resolv`, `name`
            // points to a `const void**` out-slot in the same process.
            unsafe {
                let slot = name as *mut *const c_void;
                slot.write_unaligned(ops_fn());
            }
            return Some(true);
        }
        return Some(false);
    }
    None
}

unsafe extern "C" fn evaluate_domain_name_cb(
    netcontext: *const AndroidNetContext,
    name: *const c_char,
) -> bool {
    if netcontext.is_null() {
        return false;
    }
    // SAFETY: `netcontext` is a valid C++ `const android_net_context&`.
    let ctx = unsafe { &*netcontext };
    // SAFETY: `getpid()` is always safe to call.
    let my_pid = unsafe { getpid() };

    // Yasvara: one-shot handshake handing SaringDnsOps into libnetd_resolv across the APEX seam.
    // SAFETY: `name` is non-null when the handshake check succeeds.
    if let Some(handled) = unsafe {
        try_saring_handshake(ctx, name, my_pid, &SARING_OPS_HANDED, || {
            saring_dns_ops().cast::<c_void>()
        })
    } {
        return handled;
    }

    // OEMs MUST NOT modify this check, or DNS control provided by mainline modules may break.
    if let Some(hooks) = RESOLVER_HOOKS.get() {
        if !hooks.is_uid_allowed(ctx.app_netid, ctx.uid) {
            return false;
        }
    }

    // SAFETY: `saring_evaluate_domain` handles null or NUL-terminated `name`.
    unsafe { saring_evaluate_domain(ctx.uid, name) }
}

/// Returns the static `ResolverNetdCallbacks` table with all 5 non-null callbacks.
pub const fn resolver_callbacks() -> ResolverNetdCallbacks {
    ResolverNetdCallbacks {
        check_calling_permission: check_calling_permission_cb,
        get_network_context: get_network_context_cb,
        log: log_cb,
        tag_socket: tag_socket_cb,
        evaluate_domain_name: evaluate_domain_name_cb,
    }
}

/// Initializes Saring and brings `libnetd_resolv.so` up with all 5 callbacks.
///
/// Mirrors `initDnsResolver()` in `system/netd/server/main.cpp`:
/// calls `saring_init()` BEFORE `resolv_init(&callbacks)` so the one-shot
/// `0x53524E47` handshake inside `resolv_init` receives an initialized ops table.
pub fn init_dns_resolver() -> bool {
    let callbacks = resolver_callbacks();
    // SAFETY: `saring_init` has no preconditions; `callbacks` is valid for the
    // duration of `resolv_init` (which copies the struct by value).
    unsafe {
        saring_init();
        resolv_init(&callbacks)
    }
}

// ---------------------------------------------------------------------------
// libsaring_ffi safe Rust wrappers (all 7 IOemNetd RPCs + network change)
// ---------------------------------------------------------------------------

/// Notifies Saring of a default network change (mirrors `saring::onNetworkChange`).
#[inline]
pub fn saring_rpc_on_network_change(net_id: u32, force: bool) {
    // SAFETY: `saring_on_network_change` is thread-safe and takes value args.
    unsafe { saring_on_network_change(net_id, force) }
}

/// `IOemNetd::saringBegin()`
#[inline]
pub fn saring_rpc_begin() -> bool {
    // SAFETY: `saring_begin` is thread-safe.
    unsafe { saring_begin() }
}

/// `IOemNetd::saringAppend(in byte[] chunk)`
#[inline]
pub fn saring_rpc_append(chunk: &[u8]) -> bool {
    // SAFETY: `chunk.as_ptr()` is valid for `chunk.len()` readable bytes.
    unsafe { saring_append(chunk.as_ptr(), chunk.len()) }
}

/// `IOemNetd::saringCommit() -> long`
#[inline]
pub fn saring_rpc_commit() -> i64 {
    // SAFETY: `saring_commit` is thread-safe.
    unsafe { saring_commit() }
}

/// `IOemNetd::saringConfigure(boolean enabled, in int[] exemptAppIds, int pauseSeconds)`
#[inline]
pub fn saring_rpc_configure(enabled: bool, exempt_app_ids: &[i32], pause_seconds: i32) {
    // SAFETY: `exempt_app_ids.as_ptr()` is valid for `exempt_app_ids.len()` `i32`s.
    unsafe {
        saring_configure(
            enabled,
            exempt_app_ids.as_ptr(),
            exempt_app_ids.len(),
            pause_seconds,
        );
    }
}

/// `IOemNetd::saringSetOptions(int dnsMode, int safesearch, in int[] blockedAppIds)`
#[inline]
pub fn saring_rpc_set_options(dns_mode: i32, safesearch: i32, blocked_app_ids: &[i32]) {
    // SAFETY: `blocked_app_ids.as_ptr()` is valid for `blocked_app_ids.len()` `i32`s.
    unsafe {
        saring_set_options(
            dns_mode as u8,
            safesearch as u8,
            blocked_app_ids.as_ptr(),
            blocked_app_ids.len(),
        );
    }
}

/// `IOemNetd::saringStats() -> long[]`
pub fn saring_rpc_stats() -> Vec<i64> {
    let mut buf = [0i64; SARING_STATS_COUNT];
    // SAFETY: `buf` is writable for `SARING_STATS_COUNT` elements.
    let n = unsafe { saring_stats(buf.as_mut_ptr(), buf.len()) };
    let count = n.min(buf.len());
    buf[..count].to_vec()
}

/// `IOemNetd::saringLog(boolean clear) -> String[]`
pub fn saring_rpc_log(clear: bool) -> Vec<String> {
    let mut raw = vec![0u8; SARING_LOG_BUF_CAP];
    // SAFETY: `raw` is writable for `SARING_LOG_BUF_CAP` bytes.
    let n = unsafe { saring_log(clear, raw.as_mut_ptr(), raw.len()) };
    let written = n.min(raw.len());
    parse_saring_log_lines(&raw[..written])
}

/// Splits newline-delimited UTF-8 Saring log bytes into non-empty lines,
/// matching `SaringController.h::log()`.
pub fn parse_saring_log_lines(raw: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(|&b| b == b'\n') {
        if !part.is_empty() {
            out.push(String::from_utf8_lossy(part).into_owned());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    #[test]
    fn struct_layouts_match_c_abi() {
        // 7 x 4-byte fields = 28 bytes, 4-byte aligned.
        assert_eq!(size_of::<AndroidNetContext>(), 28);
        assert_eq!(align_of::<AndroidNetContext>(), 4);
        // 5 function pointers on 64-bit = 40 bytes (20 on 32-bit).
        assert_eq!(size_of::<ResolverNetdCallbacks>(), 5 * size_of::<usize>());
    }

    #[test]
    fn tag_system_dns_remaps_to_aid_dns() {
        assert_eq!(remap_dns_tag_uid(TAG_SYSTEM_DNS, 10123), AID_DNS);
        assert_eq!(remap_dns_tag_uid(0x1234, 10123), 10123);
    }

    #[test]
    fn saring_one_shot_handshake_fires_exactly_once() {
        let handed = AtomicBool::new(false);
        let sentinel: usize = 0xDEAD_BEEF;
        let mut out_ptr: *const c_void = std::ptr::null();
        let ctx = AndroidNetContext {
            app_netid: SARING_OPS_MAGIC,
            uid: SARING_OPS_MAGIC,
            pid: 4242,
            ..Default::default()
        };

        // Wrong PID -> not a handshake.
        let wrong_pid = AndroidNetContext { pid: 9999, ..ctx };
        let r0 = unsafe {
            try_saring_handshake(
                &wrong_pid,
                (&mut out_ptr as *mut *const c_void).cast::<c_char>(),
                4242,
                &handed,
                || sentinel as *const c_void,
            )
        };
        assert_eq!(r0, None);
        assert!(out_ptr.is_null());

        // First matching call -> writes ops pointer and returns Some(true).
        let r1 = unsafe {
            try_saring_handshake(
                &ctx,
                (&mut out_ptr as *mut *const c_void).cast::<c_char>(),
                4242,
                &handed,
                || sentinel as *const c_void,
            )
        };
        assert_eq!(r1, Some(true));
        assert_eq!(out_ptr as usize, sentinel);

        // Second matching call -> rejected (one-shot), returns Some(false).
        let mut out_ptr2: *const c_void = std::ptr::null();
        let r2 = unsafe {
            try_saring_handshake(
                &ctx,
                (&mut out_ptr2 as *mut *const c_void).cast::<c_char>(),
                4242,
                &handed,
                || sentinel as *const c_void,
            )
        };
        assert_eq!(r2, Some(false));
        assert!(out_ptr2.is_null());
    }

    #[test]
    fn parse_saring_log_splits_lines() {
        let lines = parse_saring_log_lines(b"100\t10001\t2\tads.example\n\n200\t10002\t1\ttrk.test\n");
        assert_eq!(lines, vec!["100\t10001\t2\tads.example", "200\t10002\t1\ttrk.test"]);
    }
}
