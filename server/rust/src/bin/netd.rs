// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Pure Rust Android 17 `netd` daemon entry point.
//!
//! Mirrors the exact startup sequence of `system/netd/server/main.cpp`:
//! 1. `oneshot` arg check -> `NETD_ONESHOT=1` + `libnetd_updatable_init("/sys/fs/cgroup")` + exit
//! 2. Unlink `/data/misc/net/netd_pid`, ignore `SIGPIPE`, set `FD_CLOEXEC` on init sockets
//!    `dnsproxyd` and `fwmarkd` BEFORE any `fork()`
//! 3. `libnetd_updatable_init` on cgroup v2 root
//! 4. `Controllers::new()` -> `NetlinkManager::new()` -> `Controllers::init()` -> `NetlinkManager::start()`
//! 5. `NFLogListener::start()` + `WakeupController::init()`
//! 6. `ANDROID_DNS_MODE=local` -> `saring_init()` -> `resolv_init(&callbacks)`
//! 7. `FwmarkServer` listener thread on `ANDROID_SOCKET_fwmarkd`
//! 8. `ABinderProcess_startThreadPool()` -> publish `"netd"` (`INetd` V18) ->
//!    write `/data/misc/net/netd_pid` -> publish `"android.system.net.netd.INetd/default"`
//!    (Vendor HAL V1) -> `ABinderProcess_joinThreadPool()`

use std::env;
use std::ffi::{c_char, c_int, CString};
use std::fs;
use std::os::fd::RawFd;
use std::process;
use std::sync::Arc;
use std::thread;

// Force-link `libsaring_netd` so its `#[no_mangle] extern "C" fn saring_*`
// symbols are included in the final `netd` binary.
extern crate saring as _;

use netd_rs::apex_seams::{
    init_dns_resolver, install_resolver_hooks, libnetd_updatable_init, updatable_init,
};
use netd_rs::binder_ffi::{
    disable_background_scheduling, join_thread_pool, set_thread_pool_max_threads, start_thread_pool,
};
use netd_rs::controllers::{
    Controllers, ControllersResolverHooks, EventReporterNetlinkSink, NetlinkControllerCallbacks,
    UpdatableSocketTagger,
};
use netd_rs::fwmark_server::FwmarkServer;
use netd_rs::hal_service::NetdHwAidlService;
use netd_rs::netlink_mgr::NetlinkManager;
use netd_rs::nflog_wakeup::NFLogListener;
use netd_rs::service::NetdNativeService;

const PID_FILE_PATH: &str = "/data/misc/net/netd_pid";
const DEFAULT_CGROUPV2_PATH: &str = "/sys/fs/cgroup";
const INIT_SOCKET_NAMES: [&str; 3] = ["dnsproxyd", "fwmarkd", "mdns"];

const SIGPIPE: c_int = 13;
const SIG_IGN: usize = 1;
const F_GETFD: c_int = 1;
const F_SETFD: c_int = 2;
const FD_CLOEXEC: c_int = 1;

const ANDROID_LOG_INFO: c_int = 4;
const ANDROID_LOG_ERROR: c_int = 6;

unsafe extern "C" {
    fn signal(sig: c_int, handler: usize) -> usize;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn setenv(name: *const c_char, value: *const c_char, overwrite: c_int) -> c_int;
    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

fn log_android(prio: c_int, msg: &str) {
    if let (Ok(tag), Ok(text)) = (CString::new("Netd"), CString::new(msg)) {
        // SAFETY: Both CStrings are NUL-terminated and live across the call.
        unsafe {
            __android_log_write(prio, tag.as_ptr(), text.as_ptr());
        }
    }
}

#[inline]
fn log_info(msg: &str) {
    log_android(ANDROID_LOG_INFO, msg);
}

#[inline]
fn log_error(msg: &str) {
    log_android(ANDROID_LOG_ERROR, msg);
}

fn set_env_var(key: &str, val: &str) {
    if let (Ok(k), Ok(v)) = (CString::new(key), CString::new(val)) {
        // SAFETY: Called on main thread during single-threaded startup before spawning threads.
        unsafe {
            setenv(k.as_ptr(), v.as_ptr(), 1);
        }
    }
}

fn block_sigpipe() {
    // SAFETY: Setting SIGPIPE to SIG_IGN is async-signal-safe and standard for Unix daemons.
    unsafe {
        signal(SIGPIPE, SIG_IGN);
    }
}

fn set_close_on_exec(sock_name: &str) {
    let env_key = format!("ANDROID_SOCKET_{sock_name}");
    if let Ok(raw) = env::var(&env_key) {
        if let Ok(fd) = raw.parse::<RawFd>() {
            if fd >= 0 {
                // SAFETY: `fd` is an init-inherited socket descriptor.
                let flags = unsafe { fcntl(fd, F_GETFD) };
                if flags >= 0 {
                    let _ = unsafe { fcntl(fd, F_SETFD, flags | FD_CLOEXEC) };
                }
            }
        }
    }
}

/// Discovers the cgroup v2 mount root from `/proc/mounts`, defaulting to `/sys/fs/cgroup`.
fn find_cgroup_v2_path() -> String {
    if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
        for line in mounts.lines() {
            let mut parts = line.split_whitespace();
            let _dev = parts.next();
            let mount_point = parts.next();
            let fs_type = parts.next();
            if fs_type == Some("cgroup2") {
                if let Some(mp) = mount_point {
                    return mp.to_owned();
                }
            }
        }
    }
    DEFAULT_CGROUPV2_PATH.to_owned()
}

struct ScopedPidFile {
    path: &'static str,
}

impl ScopedPidFile {
    fn create(path: &'static str) -> Self {
        let pid = process::id();
        let _ = fs::write(path, format!("{pid}\n"));
        Self { path }
    }
}

impl Drop for ScopedPidFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.path);
    }
}

fn main() {
    // 1) `oneshot` self-test mode (netd1shot service in netd.rc)
    let args: Vec<String> = env::args().collect();
    if args.len() == 2 && args[1] == "oneshot" {
        set_env_var("NETD_ONESHOT", "1");
        let cg2 = CString::new(DEFAULT_CGROUPV2_PATH).expect("valid cgroup path");
        // SAFETY: `cg2` is a valid NUL-terminated C string.
        let rc = unsafe { libnetd_updatable_init(cg2.as_ptr()) };
        process::exit(rc);
    }

    log_info("netd (Pure Rust) starting");

    // 2) Unlink stale PID file, ignore SIGPIPE, mark init sockets FD_CLOEXEC BEFORE any fork()
    let _ = fs::remove_file(PID_FILE_PATH);
    block_sigpipe();
    for sock in INIT_SOCKET_NAMES {
        set_close_on_exec(sock);
    }

    // 3) cgroup v2 BPF initialization via libnetd_updatable.so
    let cg2_path = find_cgroup_v2_path();
    if let Err(rc) = updatable_init(&cg2_path) {
        log_error(&format!("libnetd_updatable_init({cg2_path}) failed: {rc}"));
        process::exit(1);
    }
    log_info("libnetd_updatable_init success");

    // 4) Instantiate Controllers & NetlinkManager -> Controllers::init() -> NetlinkManager::start()
    let controllers = Controllers::new();
    let nl_sink = Arc::new(EventReporterNetlinkSink(Arc::clone(
        &controllers.event_reporter,
    )));
    let nl_callbacks = Arc::new(NetlinkControllerCallbacks::new(Arc::clone(
        &controllers.net_ctrl,
    )));
    let nm = NetlinkManager::new(nl_sink, nl_callbacks);
    log_info("NetlinkManager instanced");

    if let Err((code, reason)) = controllers.init() {
        log_error(reason);
        process::exit(code);
    }

    if let Err(e) = nm.start() {
        log_error(&format!("Unable to start NetlinkManager: {e}"));
        process::exit(1);
    }

    // 5) NFLogListener + WakeupController
    let _nflog_listener = match NFLogListener::start() {
        Ok(listener) => {
            let listener = Arc::new(listener);
            if let Err(e) = controllers.init_wakeup(Arc::clone(&listener) as _) {
                // Non-fatal: continue without wakeup packet logging (matches main.cpp).
                log_error(&format!("Unable to init WakeupController: {e}"));
            }
            Some(listener)
        }
        Err(e) => {
            log_error(&format!("Unable to create NFLogListener: {e}"));
            process::exit(1);
        }
    };

    // 6) Local DNS mode + Saring + libnetd_resolv.so
    set_env_var("ANDROID_DNS_MODE", "local");
    let _ = install_resolver_hooks(Box::new(ControllersResolverHooks::new(Arc::clone(
        &controllers.net_ctrl,
    ))));
    if !init_dns_resolver() {
        log_error("Unable to init resolver");
        process::exit(1);
    }

    // 7) FwmarkServer on init-inherited ANDROID_SOCKET_fwmarkd
    let fwmark_server = match FwmarkServer::from_android_env(Arc::clone(&controllers.net_ctrl)) {
        Ok(srv) => Arc::new(srv.with_tagger(Arc::new(UpdatableSocketTagger))),
        Err(rc) => {
            log_error(&format!("Unable to open FwmarkServer socket: {rc}"));
            process::exit(1);
        }
    };
    let fwmark_thread_srv = Arc::clone(&fwmark_server);
    if let Err(e) = thread::Builder::new()
        .name("FwmarkServer".to_owned())
        .spawn(move || {
            if let Err(rc) = fwmark_thread_srv.run() {
                log_error(&format!("FwmarkServer exited with error: {rc}"));
            }
        })
    {
        log_error(&format!("Unable to spawn FwmarkServer thread: {e}"));
        process::exit(1);
    }

    // 8) Start Binder NDK thread pool -> publish INetd V18 -> write PID -> publish Vendor HAL V1 -> join
    let _ = set_thread_pool_max_threads(15);
    disable_background_scheduling(true);
    start_thread_pool();

    let netd_service = match NetdNativeService::new(Arc::clone(&controllers) as _, None) {
        Some(svc) => svc,
        None => {
            log_error("Unable to instantiate NetdNativeService");
            process::exit(1);
        }
    };
    if let Err(rc) = netd_service.register() {
        log_error(&format!("Unable to register NetdNativeService: {rc}"));
        process::exit(1);
    }
    log_info("Registered NetdNativeService (netd / INetd V18)");

    let _pid_file = ScopedPidFile::create(PID_FILE_PATH);

    let hal_service = match NetdHwAidlService::new(Arc::clone(&controllers) as _) {
        Some(svc) => svc,
        None => {
            log_error("Unable to instantiate NetdHwAidlService");
            process::exit(1);
        }
    };
    if let Err(rc) = hal_service.register() {
        log_error(&format!("Unable to register NetdHwAidlService: {rc}"));
        process::exit(1);
    }
    log_info("Registered NetdHwAidlService (android.system.net.netd.INetd/default)");

    log_info("Netd (Pure Rust) started");
    join_thread_pool();
    log_info("netd exiting");
}
