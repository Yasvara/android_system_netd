// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust implementation of Android 17 `EventReporter`.
//!
//! Zero external crate dependencies (`std` only; target `aarch64-linux-android`,
//! zero SVE/SVE2). Manages:
//! - Registered `INetdUnsolicitedEventListener` binders with `DeathRecipient`
//!   auto-unregistration on remote process death
//! - All 11 oneway unsolicited notifications matching `INetdUnsolicitedEventListener.aidl`:
//!   1. `onInterfaceClassActivityChanged`
//!   2. `onQuotaLimitReached`
//!   3. `onInterfaceDnsServerInfo`
//!   4. `onInterfaceAddressUpdated`
//!   5. `onInterfaceAddressRemoved`
//!   6. `onInterfaceAdded`
//!   7. `onInterfaceRemoved`
//!   8. `onInterfaceChanged`
//!   9. `onInterfaceLinkStateChanged`
//!   10. `onRouteChanged`
//!   11. `onStrictCleartextDetected`
//! - 2x 100ms retry policy on `STATUS_DEAD_OBJECT` (`-32`) or
//!   `EX_TRANSACTION_FAILED` (`-129`)
//! - Lazy `INetdEventListener` (`netd_listener`) handle lookup
//! - Thread-safe unsolicited event ring-buffer log for `dumpsys netd`

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};

// ============================================================================
// Binder Status & Retry Constants (Matching AOSP NetlinkHandler / Binder)
// ============================================================================

/// Android `STATUS_OK`
pub const STATUS_OK: i32 = 0;
/// Android `STATUS_DEAD_OBJECT` (`-EPIPE` = -32)
pub const STATUS_DEAD_OBJECT: i32 = -32;
/// Android `binder::Status::EX_TRANSACTION_FAILED`
pub const EX_TRANSACTION_FAILED: i32 = -129;

/// Number of retries after the initial attempt (total 3 attempts = 1 + 2 retries).
pub const RETRY_ATTEMPTS: usize = 2;
/// Delay between retries (100ms, matching `RETRY_INTERVAL_MICRO_S = 100000`).
pub const RETRY_INTERVAL: Duration = Duration::from_millis(100);

const MAX_UNSOLICITED_LOG_ENTRIES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinderStatus {
    Ok,
    DeadObject,
    TransactionFailed,
    Other(i32),
}

impl BinderStatus {
    pub fn from_code(code: i32) -> Self {
        match code {
            STATUS_OK => Self::Ok,
            STATUS_DEAD_OBJECT => Self::DeadObject,
            EX_TRANSACTION_FAILED => Self::TransactionFailed,
            other => Self::Other(other),
        }
    }

    #[inline]
    pub fn is_ok(self) -> bool {
        self == Self::Ok
    }

    #[inline]
    pub fn is_retryable(self) -> bool {
        matches!(self, Self::DeadObject | Self::TransactionFailed)
    }
}

/// Unique identifier for a registered `INetdUnsolicitedEventListener`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ListenerId(pub u64);

// ============================================================================
// Listener & DeathRecipient Abstractions
// ============================================================================

/// Opaque handle representing a `DeathRecipient` bound to a specific listener.
///
/// Calling `binder_died()` automatically unregisters the associated listener
/// from its owning `EventReporter`.
pub struct DeathRecipient {
    reporter: Weak<EventReporterInner>,
    listener_id: ListenerId,
}

impl DeathRecipient {
    /// Invoked by the Binder driver when the remote listener process dies.
    pub fn binder_died(&self) {
        if let Some(inner) = self.reporter.upgrade() {
            inner.unregister_by_id(self.listener_id);
        }
    }

    pub fn listener_id(&self) -> ListenerId {
        self.listener_id
    }
}

/// Trait representing a remote `INetdUnsolicitedEventListener` Binder proxy.
///
/// All 11 methods are oneway notifications returning `BinderStatus`.
pub trait UnsolicitedEventListener: Send + Sync {
    /// Registers a `DeathRecipient` with the underlying remote `IBinder`.
    fn link_to_death(&self, _recipient: Arc<DeathRecipient>) -> BinderStatus {
        BinderStatus::Ok
    }

    fn on_interface_class_activity_changed(
        &self,
        is_active: bool,
        label: i32,
        timestamp: i64,
        uid: i32,
    ) -> BinderStatus;

    fn on_quota_limit_reached(&self, alert_name: &str, if_name: &str) -> BinderStatus;

    fn on_interface_dns_server_info(
        &self,
        if_name: &str,
        lifetime: i64,
        servers: &[String],
    ) -> BinderStatus;

    fn on_interface_address_updated(
        &self,
        addr: &str,
        if_name: &str,
        flags: i32,
        scope: i32,
    ) -> BinderStatus;

    fn on_interface_address_removed(
        &self,
        addr: &str,
        if_name: &str,
        flags: i32,
        scope: i32,
    ) -> BinderStatus;

    fn on_interface_added(&self, if_name: &str) -> BinderStatus;

    fn on_interface_removed(&self, if_name: &str) -> BinderStatus;

    fn on_interface_changed(&self, if_name: &str, up: bool) -> BinderStatus;

    fn on_interface_link_state_changed(&self, if_name: &str, up: bool) -> BinderStatus;

    fn on_route_changed(
        &self,
        updated: bool,
        route: &str,
        gateway: &str,
        if_name: &str,
    ) -> BinderStatus;

    fn on_strict_cleartext_detected(&self, uid: i32, hex: &str) -> BinderStatus;
}

/// Trait representing the `netd_listener` (`INetdEventListener`) metrics service.
pub trait NetdEventListener: Send + Sync {
    fn as_any_tag(&self) -> &'static str {
        "INetdEventListener"
    }
}

/// Service-manager lookup callback for lazy `checkService("netd_listener")`.
pub type NetdEventListenerLookup =
    Box<dyn Fn() -> Option<Arc<dyn NetdEventListener>> + Send + Sync>;

// ============================================================================
// EventReporter Implementation
// ============================================================================

struct ListenerEntry {
    listener: Arc<dyn UnsolicitedEventListener>,
    _death_recipient: Arc<DeathRecipient>,
}

struct EventReporterInner {
    next_id: AtomicU64,
    unsol_listeners: Mutex<BTreeMap<ListenerId, ListenerEntry>>,
    event_listener: Mutex<Option<Arc<dyn NetdEventListener>>>,
    event_listener_lookup: Option<NetdEventListenerLookup>,
    retry_attempts: usize,
    retry_interval: Duration,
    unsolicited_log: Mutex<VecDeque<String>>,
}

impl EventReporterInner {
    fn unregister_by_id(&self, id: ListenerId) -> bool {
        let mut map = self.unsol_listeners.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&id).is_some()
    }

    fn snapshot_listeners(&self) -> Vec<(ListenerId, Arc<dyn UnsolicitedEventListener>)> {
        let map = self.unsol_listeners.lock().unwrap_or_else(|e| e.into_inner());
        map.iter()
            .map(|(&id, entry)| (id, Arc::clone(&entry.listener)))
            .collect()
    }

    fn log_event(&self, entry: String) {
        let mut log = self.unsolicited_log.lock().unwrap_or_else(|e| e.into_inner());
        if log.len() >= MAX_UNSOLICITED_LOG_ENTRIES {
            log.pop_front();
        }
        log.push_back(entry);
    }

    fn invoke_with_retry<F>(&self, mut f: F) -> bool
    where
        F: FnMut() -> BinderStatus,
    {
        for attempt in 0..=self.retry_attempts {
            let rc = f();
            // Do not sleep synchronously on an already-dead binder object; wait for DeathRecipient.
            if rc == BinderStatus::DeadObject {
                return false;
            }
            if rc.is_retryable() && attempt < self.retry_attempts {
                if !self.retry_interval.is_zero() {
                    thread::sleep(self.retry_interval);
                }
                continue;
            }
            return rc.is_ok();
        }
        false
    }

    fn notify_all<F>(&self, func_name: &str, args_desc: impl FnOnce() -> String, call: F) -> usize
    where
        F: Fn(&dyn UnsolicitedEventListener) -> BinderStatus,
    {
        let listeners = self.snapshot_listeners();
        let mut delivered = 0usize;
        let mut args_desc = Some(args_desc);

        for (_id, listener) in listeners {
            let start = Instant::now();
            let ok = self.invoke_with_retry(|| call(listener.as_ref()));
            if ok {
                delivered += 1;
                if let Some(build_args) = args_desc.take() {
                    let args_str = build_args();
                    let us = start.elapsed().as_micros();
                    self.log_event(format!("{func_name}({args_str}) ({us}us)"));
                }
            }
        }
        delivered
    }
}

/// Thread-safe Pure-Rust `EventReporter`.
#[derive(Clone)]
pub struct EventReporter {
    inner: Arc<EventReporterInner>,
}

impl EventReporter {
    pub fn new() -> Self {
        Self::with_options(None, RETRY_ATTEMPTS, RETRY_INTERVAL)
    }

    pub fn with_lookup(lookup: NetdEventListenerLookup) -> Self {
        Self::with_options(Some(lookup), RETRY_ATTEMPTS, RETRY_INTERVAL)
    }

    pub fn with_options(
        lookup: Option<NetdEventListenerLookup>,
        retry_attempts: usize,
        retry_interval: Duration,
    ) -> Self {
        Self {
            inner: Arc::new(EventReporterInner {
                next_id: AtomicU64::new(1),
                unsol_listeners: Mutex::new(BTreeMap::new()),
                event_listener: Mutex::new(None),
                event_listener_lookup: lookup,
                retry_attempts,
                retry_interval,
                unsolicited_log: Mutex::new(VecDeque::with_capacity(64)),
            }),
        }
    }

    /// Returns the cached `INetdEventListener` (`netd_listener`), lazily querying
    /// the service manager if not yet bound.
    pub fn get_netd_event_listener(&self) -> Option<Arc<dyn NetdEventListener>> {
        let mut guard = self
            .inner
            .event_listener
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            if let Some(ref lookup) = self.inner.event_listener_lookup {
                *guard = lookup();
            }
        }
        guard.clone()
    }

    /// Registers an `INetdUnsolicitedEventListener`, attaches a `DeathRecipient`,
    /// and returns `(ListenerId, Arc<DeathRecipient>)`.
    pub fn register_unsol_event_listener(
        &self,
        listener: Arc<dyn UnsolicitedEventListener>,
    ) -> (ListenerId, Arc<DeathRecipient>) {
        let id = ListenerId(self.inner.next_id.fetch_add(1, Ordering::Relaxed));
        let death_recipient = Arc::new(DeathRecipient {
            reporter: Arc::downgrade(&self.inner),
            listener_id: id,
        });

        let link_status = listener.link_to_death(Arc::clone(&death_recipient));
        if link_status == BinderStatus::DeadObject {
            // Binder already died before registration completed.
            return (id, death_recipient);
        }

        let mut map = self
            .inner
            .unsol_listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.insert(
            id,
            ListenerEntry {
                listener,
                _death_recipient: Arc::clone(&death_recipient),
            },
        );
        (id, death_recipient)
    }

    /// Unregisters a previously registered `INetdUnsolicitedEventListener`.
    pub fn unregister_unsol_event_listener(&self, id: ListenerId) -> bool {
        self.inner.unregister_by_id(id)
    }

    /// Returns the number of currently registered unsolicited event listeners.
    pub fn listener_count(&self) -> usize {
        self.inner
            .unsol_listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Returns a snapshot of recent unsolicited event log entries.
    pub fn dump_unsolicited_log(&self) -> Vec<String> {
        self.inner
            .unsolicited_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    // ------------------------------------------------------------------------
    // 11 Oneway Unsolicited Notifications (with 2x 100ms Retry)
    // ------------------------------------------------------------------------

    pub fn on_interface_class_activity_changed(
        &self,
        is_active: bool,
        label: i32,
        timestamp: i64,
        uid: i32,
    ) -> usize {
        self.inner.notify_all(
            "onInterfaceClassActivityChanged",
            || format!("{is_active}, {label}, {timestamp}, {uid}"),
            |l| l.on_interface_class_activity_changed(is_active, label, timestamp, uid),
        )
    }

    pub fn on_quota_limit_reached(&self, alert_name: &str, if_name: &str) -> usize {
        self.inner.notify_all(
            "onQuotaLimitReached",
            || format!("{alert_name}, {if_name}"),
            |l| l.on_quota_limit_reached(alert_name, if_name),
        )
    }

    pub fn on_interface_dns_server_info(
        &self,
        if_name: &str,
        lifetime: i64,
        servers: &[String],
    ) -> usize {
        self.inner.notify_all(
            "onInterfaceDnsServerInfo",
            || format!("{if_name}, {lifetime}, [{}]", servers.join(", ")),
            |l| l.on_interface_dns_server_info(if_name, lifetime, servers),
        )
    }

    pub fn on_interface_address_updated(
        &self,
        addr: &str,
        if_name: &str,
        flags: i32,
        scope: i32,
    ) -> usize {
        self.inner.notify_all(
            "onInterfaceAddressUpdated",
            || format!("{addr}, {if_name}, {flags}, {scope}"),
            |l| l.on_interface_address_updated(addr, if_name, flags, scope),
        )
    }

    pub fn on_interface_address_removed(
        &self,
        addr: &str,
        if_name: &str,
        flags: i32,
        scope: i32,
    ) -> usize {
        self.inner.notify_all(
            "onInterfaceAddressRemoved",
            || format!("{addr}, {if_name}, {flags}, {scope}"),
            |l| l.on_interface_address_removed(addr, if_name, flags, scope),
        )
    }

    pub fn on_interface_added(&self, if_name: &str) -> usize {
        self.inner.notify_all(
            "onInterfaceAdded",
            || if_name.to_string(),
            |l| l.on_interface_added(if_name),
        )
    }

    pub fn on_interface_removed(&self, if_name: &str) -> usize {
        self.inner.notify_all(
            "onInterfaceRemoved",
            || if_name.to_string(),
            |l| l.on_interface_removed(if_name),
        )
    }

    pub fn on_interface_changed(&self, if_name: &str, up: bool) -> usize {
        self.inner.notify_all(
            "onInterfaceChanged",
            || format!("{if_name}, {up}"),
            |l| l.on_interface_changed(if_name, up),
        )
    }

    pub fn on_interface_link_state_changed(&self, if_name: &str, up: bool) -> usize {
        self.inner.notify_all(
            "onInterfaceLinkStateChanged",
            || format!("{if_name}, {up}"),
            |l| l.on_interface_link_state_changed(if_name, up),
        )
    }

    pub fn on_route_changed(
        &self,
        updated: bool,
        route: &str,
        gateway: &str,
        if_name: &str,
    ) -> usize {
        self.inner.notify_all(
            "onRouteChanged",
            || format!("{updated}, {route}, {gateway}, {if_name}"),
            |l| l.on_route_changed(updated, route, gateway, if_name),
        )
    }

    pub fn on_strict_cleartext_detected(&self, uid: i32, hex: &str) -> usize {
        self.inner.notify_all(
            "onStrictCleartextDetected",
            || format!("{uid}, {hex}"),
            |l| l.on_strict_cleartext_detected(uid, hex),
        )
    }
}

impl Default for EventReporter {
    fn default() -> Self {
        Self::new()
    }
}

/// C FFI trampoline for native `AIBinder_DeathRecipient` callbacks.
///
/// # Safety
/// `cookie` must be a valid non-null pointer obtained from `Arc::into_raw` on an
/// `Arc<DeathRecipient>` (borrowed without consuming ownership).
#[no_mangle]
pub unsafe extern "C" fn netd_rs_event_reporter_binder_died(cookie: *const core::ffi::c_void) {
    if cookie.is_null() {
        return;
    }
    let recipient = unsafe { &*(cookie as *const DeathRecipient) };
    recipient.binder_died();
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct FlakyListener {
        fail_times: AtomicUsize,
        calls: AtomicUsize,
        fail_status: BinderStatus,
        log: Mutex<Vec<String>>,
    }

    impl FlakyListener {
        fn new(fail_times: usize, fail_status: BinderStatus) -> Self {
            Self {
                fail_times: AtomicUsize::new(fail_times),
                calls: AtomicUsize::new(0),
                fail_status,
                log: Mutex::new(Vec::new()),
            }
        }

        fn record(&self, msg: String) -> BinderStatus {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n < self.fail_times.load(Ordering::SeqCst) {
                return self.fail_status;
            }
            self.log.lock().unwrap().push(msg);
            BinderStatus::Ok
        }
    }

    impl UnsolicitedEventListener for FlakyListener {
        fn on_interface_class_activity_changed(
            &self,
            is_active: bool,
            label: i32,
            ts: i64,
            uid: i32,
        ) -> BinderStatus {
            self.record(format!("class:{is_active}:{label}:{ts}:{uid}"))
        }
        fn on_quota_limit_reached(&self, alert: &str, ifn: &str) -> BinderStatus {
            self.record(format!("quota:{alert}:{ifn}"))
        }
        fn on_interface_dns_server_info(
            &self,
            ifn: &str,
            lt: i64,
            servers: &[String],
        ) -> BinderStatus {
            self.record(format!("dns:{ifn}:{lt}:{}", servers.join(",")))
        }
        fn on_interface_address_updated(
            &self,
            addr: &str,
            ifn: &str,
            flags: i32,
            scope: i32,
        ) -> BinderStatus {
            self.record(format!("addr+:{addr}:{ifn}:{flags}:{scope}"))
        }
        fn on_interface_address_removed(
            &self,
            addr: &str,
            ifn: &str,
            flags: i32,
            scope: i32,
        ) -> BinderStatus {
            self.record(format!("addr-:{addr}:{ifn}:{flags}:{scope}"))
        }
        fn on_interface_added(&self, ifn: &str) -> BinderStatus {
            self.record(format!("add:{ifn}"))
        }
        fn on_interface_removed(&self, ifn: &str) -> BinderStatus {
            self.record(format!("rm:{ifn}"))
        }
        fn on_interface_changed(&self, ifn: &str, up: bool) -> BinderStatus {
            self.record(format!("chg:{ifn}:{up}"))
        }
        fn on_interface_link_state_changed(&self, ifn: &str, up: bool) -> BinderStatus {
            self.record(format!("link:{ifn}:{up}"))
        }
        fn on_route_changed(
            &self,
            updated: bool,
            route: &str,
            gw: &str,
            ifn: &str,
        ) -> BinderStatus {
            self.record(format!("route:{updated}:{route}:{gw}:{ifn}"))
        }
        fn on_strict_cleartext_detected(&self, uid: i32, hex: &str) -> BinderStatus {
            self.record(format!("strict:{uid}:{hex}"))
        }
    }

    #[test]
    fn test_retry_succeeds_on_third_attempt_and_death_recipient_unregisters() {
        let reporter = EventReporter::with_options(None, RETRY_ATTEMPTS, Duration::ZERO);
        let listener = Arc::new(FlakyListener::new(2, BinderStatus::TransactionFailed));
        let (_id, death) = reporter.register_unsol_event_listener(listener.clone());
        assert_eq!(reporter.listener_count(), 1);

        let delivered = reporter.on_interface_added("wlan0");
        assert_eq!(delivered, 1);
        assert_eq!(listener.calls.load(Ordering::SeqCst), 3);

        // Fire all remaining 10 notifications
        assert_eq!(reporter.on_interface_removed("wlan0"), 1);
        assert_eq!(reporter.on_interface_changed("wlan0", true), 1);
        assert_eq!(reporter.on_interface_link_state_changed("wlan0", false), 1);
        assert_eq!(reporter.on_quota_limit_reached("globalAlert", "rmnet0"), 1);
        assert_eq!(reporter.on_interface_class_activity_changed(true, 1, 99, 1000), 1);
        assert_eq!(reporter.on_interface_address_updated("10.0.0.2/24", "wlan0", 0, 0), 1);
        assert_eq!(reporter.on_interface_address_removed("10.0.0.2/24", "wlan0", 0, 0), 1);
        assert_eq!(
            reporter.on_interface_dns_server_info("wlan0", 3600, &["2001:4860:4860::8888".into()]),
            1
        );
        assert_eq!(reporter.on_route_changed(true, "::/0", "fe80::1", "wlan0"), 1);
        assert_eq!(reporter.on_strict_cleartext_detected(10100, "4500003c"), 1);
        assert_eq!(reporter.dump_unsolicited_log().len(), 11);

        // Trigger DeathRecipient auto-unregister
        death.binder_died();
        assert_eq!(reporter.listener_count(), 0);
        assert_eq!(reporter.on_interface_added("wlan0"), 0);
    }

    #[test]
    fn test_dead_object_retries_exhausted() {
        let reporter = EventReporter::with_options(None, RETRY_ATTEMPTS, Duration::ZERO);
        let listener = Arc::new(FlakyListener::new(5, BinderStatus::DeadObject));
        let (_id, _death) = reporter.register_unsol_event_listener(listener.clone());

        assert_eq!(reporter.on_interface_added("rmnet0"), 0);
        assert_eq!(listener.calls.load(Ordering::SeqCst), 3);
    }
}
