// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust implementation of Android 17 `TetherController`.
//!
//! Zero external crate dependencies (`std` + raw POSIX syscalls only; target
//! `aarch64-linux-android`, no SVE/SVE2). Manages:
//! - IPv4/IPv6 kernel forwarding (`/proc/sys/net/ipv4/ip_forward`,
//!   `/proc/sys/net/ipv6/conf/all/forwarding`) and conntrack TCP liberal mode
//! - `dnsmasq` child process lifecycle with a stdin control pipe (`update_ifaces`,
//!   `update_dns`)
//! - Downstream interface IPv6 router/client sysctl configuration
//! - NAT / FORWARD / RAW / MANGLE / counter iptables rules via `iptables-restore`
//! - `tetherctrl_counters` packet/byte counter parsing (`get_tether_stats`)

use std::collections::{BTreeSet, HashMap};
use std::ffi::c_int;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::io::{FromRawFd, RawFd};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

// ============================================================================
// POSIX / Linux Constants & Raw Syscalls (no `libc` crate)
// ============================================================================

const O_CLOEXEC: c_int = 0o2000000;
const SIGTERM: c_int = 15;
const SIGKILL: c_int = 9;
const WNOHANG: c_int = 1;

pub const ENOENT: i32 = 2;
pub const EBUSY: i32 = 16;
pub const ENODEV: i32 = 19;
pub const EINVAL: i32 = 22;
pub const EREMOTEIO: i32 = 121;

extern "C" {
    fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn write(fd: c_int, buf: *const core::ffi::c_void, count: usize) -> isize;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
}

// ============================================================================
// AOSP Constants
// ============================================================================

pub const LOCAL_FORWARD: &str = "tetherctrl_FORWARD";
pub const LOCAL_MANGLE_FORWARD: &str = "tetherctrl_mangle_FORWARD";
pub const LOCAL_NAT_POSTROUTING: &str = "tetherctrl_nat_POSTROUTING";
pub const LOCAL_RAW_PREROUTING: &str = "tetherctrl_raw_PREROUTING";
pub const LOCAL_TETHER_COUNTERS_CHAIN: &str = "tetherctrl_counters";
pub const LOCAL_GLOBAL_ALERT: &str = "bw_global_alert";

const IPV4_FORWARDING_PROC_FILE: &str = "/proc/sys/net/ipv4/ip_forward";
const IPV6_FORWARDING_PROC_FILE: &str = "/proc/sys/net/ipv6/conf/all/forwarding";
const TCP_BE_LIBERAL_PROC_FILE: &str = "/proc/sys/net/netfilter/nf_conntrack_tcp_be_liberal";
const DNSMASQ_BIN: &str = "/system/bin/dnsmasq";
const DNSMASQ_USERNAME: &str = "dns_tether";
const SEPARATOR: char = '|';

/// dnsmasq reads up to 1023 bytes from its Android control pipe.
const MAX_CMD_SIZE: usize = 1023;
const IFNAMSIZ: usize = 16;

/// `NetworkController::LOCAL_NET_ID`
const LOCAL_NET_ID: u32 = 99;
/// `PERMISSION_SYSTEM` (PERMISSION_NETWORK | PERMISSION_SYSTEM = 0x3)
const PERMISSION_SYSTEM: u32 = 0x3;

/// Encodes an AOSP `Fwmark` bitfield matching `Fwmark.h`.
#[inline]
pub const fn encode_fwmark(
    net_id: u32,
    explicitly_selected: bool,
    protected_from_vpn: bool,
    permission: u32,
) -> u32 {
    (net_id & 0xFFFF)
        | ((explicitly_selected as u32) << 16)
        | ((protected_from_vpn as u32) << 17)
        | ((permission & 0x3) << 18)
}

// ============================================================================
// Types & Traits
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IptablesTarget {
    V4,
    V6,
    V4V6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TetherError {
    pub errno: i32,
    pub message: String,
}

impl TetherError {
    pub fn new(errno: i32, message: impl Into<String>) -> Self {
        Self {
            errno,
            message: message.into(),
        }
    }
}

impl fmt::Display for TetherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TetherError(errno={}): {}", self.errno, self.message)
    }
}

impl std::error::Error for TetherError {}

/// Per-interface-pair tethering traffic statistics parsed from `tetherctrl_counters`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TetherStats {
    pub int_iface: String,
    pub ext_iface: String,
    pub rx_bytes: i64,
    pub rx_packets: i64,
    pub tx_bytes: i64,
    pub tx_packets: i64,
}

impl Default for TetherStats {
    fn default() -> Self {
        Self {
            int_iface: String::new(),
            ext_iface: String::new(),
            rx_bytes: -1,
            rx_packets: -1,
            tx_bytes: -1,
            tx_packets: -1,
        }
    }
}

impl TetherStats {
    pub fn new(
        int_iface: impl Into<String>,
        ext_iface: impl Into<String>,
        rx_bytes: i64,
        rx_packets: i64,
        tx_bytes: i64,
        tx_packets: i64,
    ) -> Self {
        Self {
            int_iface: int_iface.into(),
            ext_iface: ext_iface.into(),
            rx_bytes,
            rx_packets,
            tx_bytes,
            tx_packets,
        }
    }

    pub fn add_stats_if_match(&mut self, other: &Self) -> bool {
        if self.int_iface == other.int_iface && self.ext_iface == other.ext_iface {
            self.rx_bytes = self.rx_bytes.saturating_add(other.rx_bytes);
            self.rx_packets = self.rx_packets.saturating_add(other.rx_packets);
            self.tx_bytes = self.tx_bytes.saturating_add(other.tx_bytes);
            self.tx_packets = self.tx_packets.saturating_add(other.tx_packets);
            true
        } else {
            false
        }
    }
}

/// Abstraction over `iptables-restore` / `ip6tables-restore` execution.
pub trait IptablesExecutor: Send + Sync {
    /// Executes an `iptables-restore` command block against `target`.
    /// Returns `Ok(output)` on exit code 0, or `Err(negated_or_positive_errno)`.
    fn execute(&self, target: IptablesTarget, commands: &str) -> Result<String, i32>;
}

/// Production executor invoking `/system/bin/iptables-restore` and `/system/bin/ip6tables-restore`.
pub struct SystemIptablesExecutor;

impl SystemIptablesExecutor {
    fn run_one(bin: &str, commands: &str) -> Result<String, i32> {
        let mut child = Command::new(bin)
            .arg("--noflush")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| e.raw_os_error().unwrap_or(EREMOTEIO))?;

        if let Some(mut stdin) = child.stdin.take() {
            if let Err(e) = stdin.write_all(commands.as_bytes()) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e.raw_os_error().unwrap_or(EREMOTEIO));
            }
        }

        let output = child
            .wait_with_output()
            .map_err(|e| e.raw_os_error().unwrap_or(EREMOTEIO))?;

        if !output.status.success() {
            return Err(EREMOTEIO);
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

impl IptablesExecutor for SystemIptablesExecutor {
    fn execute(&self, target: IptablesTarget, commands: &str) -> Result<String, i32> {
        match target {
            IptablesTarget::V4 => Self::run_one("/system/bin/iptables-restore", commands),
            IptablesTarget::V6 => Self::run_one("/system/bin/ip6tables-restore", commands),
            IptablesTarget::V4V6 => {
                let out4 = Self::run_one("/system/bin/iptables-restore", commands)?;
                let out6 = Self::run_one("/system/bin/ip6tables-restore", commands)?;
                Ok(format!("{out4}{out6}"))
            }
        }
    }
}

/// Abstraction for kernel sysctl writes (enables clean host unit testing).
pub trait SysctlBackend: Send + Sync {
    fn write_sysctl(&self, path: &str, value: &str) -> bool;
    fn disable_icmp_redirects(&self) -> bool;
}

/// Production sysctl writer targeting `/proc/sys/net/...`.
pub struct ProcSysctlBackend;

impl SysctlBackend for ProcSysctlBackend {
    fn write_sysctl(&self, path: &str, value: &str) -> bool {
        match OpenOptions::new().write(true).open(path) {
            Ok(mut f) => f.write_all(value.as_bytes()).is_ok(),
            Err(_) => false,
        }
    }

    fn disable_icmp_redirects(&self) -> bool {
        let mut ok = true;
        for base in [
            "/proc/sys/net/ipv4/conf",
            "/proc/sys/net/ipv6/conf",
        ] {
            if let Ok(entries) = fs::read_dir(base) {
                for entry in entries.flatten() {
                    let path = entry.path().join("accept_redirects");
                    if let Some(p) = path.to_str() {
                        if !self.write_sysctl(p, "0") {
                            ok = false;
                        }
                    }
                }
            }
        }
        ok
    }
}

// ============================================================================
// Validation Helpers
// ============================================================================

/// Validates a Linux network interface name (`NetdConstants::isIfaceName` semantics).
pub fn is_iface_name(name: &str) -> bool {
    if name.is_empty() || name.len() >= IFNAMSIZ {
        return false;
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes.iter().all(|&b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')
    })
}

fn write_all_fd(fd: RawFd, data: &[u8]) -> Result<(), i32> {
    let mut written = 0usize;
    while written < data.len() {
        let n = unsafe {
            write(
                fd,
                data[written..].as_ptr().cast(),
                data.len() - written,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EREMOTEIO);
            if err == 4 {
                // EINTR
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(EREMOTEIO);
        }
        written += n as usize;
    }
    Ok(())
}

fn stop_process(pid: i32) {
    if pid <= 0 {
        return;
    }
    unsafe {
        let _ = kill(pid as c_int, SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let mut status: c_int = 0;
        let rc = unsafe { waitpid(pid as c_int, &mut status, WNOHANG) };
        if rc == pid || rc < 0 {
            return;
        }
        if Instant::now() >= deadline {
            unsafe {
                let _ = kill(pid as c_int, SIGKILL);
                let _ = waitpid(pid as c_int, &mut status, 0);
            }
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

// ============================================================================
// Internal State
// ============================================================================

#[derive(Debug, Clone)]
struct ForwardingDownstream {
    iface: String,
    active: bool,
}

#[derive(Debug, Default)]
struct DnsmasqState {
    update_ifaces_cmd: String,
    update_dns_cmd: String,
}

impl DnsmasqState {
    fn send_cmd(daemon_fd: RawFd, cmd: &str) -> Result<(), i32> {
        if cmd.is_empty() {
            return Ok(());
        }
        let mut buf = Vec::with_capacity(cmd.len() + 1);
        buf.extend_from_slice(cmd.as_bytes());
        buf.push(0); // dnsmasq expects NUL-terminated command strings
        write_all_fd(daemon_fd, &buf).map_err(|_| EREMOTEIO)
    }

    fn clear(&mut self) {
        self.update_ifaces_cmd.clear();
        self.update_dns_cmd.clear();
    }

    fn send_all_state(&self, daemon_fd: RawFd) -> Result<(), i32> {
        Self::send_cmd(daemon_fd, &self.update_ifaces_cmd)?;
        Self::send_cmd(daemon_fd, &self.update_dns_cmd)?;
        Ok(())
    }
}

struct TetherInner {
    interfaces: Vec<String>,
    /// Upstream iface -> list of downstream forwarding entries.
    fwd_ifaces: HashMap<String, Vec<ForwardingDownstream>>,
    is_tethering_started: bool,
    dns_net_id: u32,
    dns_forwarders: Vec<String>,
    daemon_pid: i32,
    daemon_child: Option<Child>,
    daemon_fd: RawFd,
    forwarding_requests: BTreeSet<String>,
    dnsmasq_state: DnsmasqState,
}

impl Default for TetherInner {
    fn default() -> Self {
        Self {
            interfaces: Vec::new(),
            fwd_ifaces: HashMap::new(),
            is_tethering_started: false,
            dns_net_id: 0,
            dns_forwarders: Vec::new(),
            daemon_pid: 0,
            daemon_child: None,
            daemon_fd: -1,
            forwarding_requests: BTreeSet::new(),
            dnsmasq_state: DnsmasqState::default(),
        }
    }
}

impl Drop for TetherInner {
    fn drop(&mut self) {
        if self.daemon_fd >= 0 {
            unsafe {
                let _ = close(self.daemon_fd);
            }
            self.daemon_fd = -1;
        }
        if let Some(mut child) = self.daemon_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        } else if self.daemon_pid > 0 {
            stop_process(self.daemon_pid);
        }
        self.daemon_pid = 0;
    }
}

// ============================================================================
// TetherController
// ============================================================================

/// Thread-safe Pure-Rust `TetherController`.
pub struct TetherController {
    inner: Mutex<TetherInner>,
    iptables: Box<dyn IptablesExecutor>,
    sysctl: Box<dyn SysctlBackend>,
}

impl TetherController {
    /// Creates a production `TetherController` using system `iptables-restore`
    /// and `/proc/sys/net` sysctls.
    pub fn new() -> Self {
        Self::with_backends(
            Box::new(SystemIptablesExecutor),
            Box::new(ProcSysctlBackend),
        )
    }

    /// Creates a `TetherController` with custom iptables/sysctl backends (for testing).
    pub fn with_backends(
        iptables: Box<dyn IptablesExecutor>,
        sysctl: Box<dyn SysctlBackend>,
    ) -> Self {
        let ctrl = Self {
            inner: Mutex::new(TetherInner::default()),
            iptables,
            sysctl,
        };
        if let Ok(inner) = ctrl.inner.lock() {
            let _ = ctrl.set_ip_fwd_enabled_locked(&inner);
        }
        ctrl
    }

    // ------------------------------------------------------------------------
    // IP Forwarding
    // ------------------------------------------------------------------------

    fn set_ip_fwd_enabled_locked(&self, inner: &TetherInner) -> bool {
        let disable = inner.forwarding_requests.is_empty();
        let value = if disable { "0" } else { "1" };
        let mut success = true;
        success &= self.sysctl.write_sysctl(IPV4_FORWARDING_PROC_FILE, value);
        success &= self.sysctl.write_sysctl(IPV6_FORWARDING_PROC_FILE, value);
        if disable {
            success &= self.sysctl.disable_icmp_redirects();
        }
        success
    }

    pub fn enable_forwarding(&self, requester: &str) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.forwarding_requests.insert(requester.to_string());
        self.set_ip_fwd_enabled_locked(&inner)
    }

    pub fn disable_forwarding(&self, requester: &str) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.forwarding_requests.remove(requester);
        self.set_ip_fwd_enabled_locked(&inner)
    }

    pub fn get_ipfwd_requester_list(&self) -> Vec<String> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.forwarding_requests.iter().cloned().collect()
    }

    fn configure_for_tethering(&self, enabled: bool) {
        let _ = self
            .sysctl
            .write_sysctl(TCP_BE_LIBERAL_PROC_FILE, if enabled { "1" } else { "0" });
    }

    fn configure_for_ipv6_router(&self, iface: &str) -> bool {
        let set = |suffix: &str, val: &str| {
            let path = format!("/proc/sys/net/ipv6/conf/{iface}/{suffix}");
            self.sysctl.write_sysctl(&path, val)
        };
        set("disable_ipv6", "1")
            && set("accept_ra", "0")
            && set("accept_dad", "0")
            && set("dad_transmits", "0")
            && set("disable_ipv6", "0")
    }

    fn configure_for_ipv6_client(&self, iface: &str) {
        let set = |suffix: &str, val: &str| {
            let path = format!("/proc/sys/net/ipv6/conf/{iface}/{suffix}");
            let _ = self.sysctl.write_sysctl(&path, val);
        };
        set("accept_ra", "1");
        set("accept_dad", "1");
        set("dad_transmits", "1");
        set("disable_ipv6", "1");
    }

    // ------------------------------------------------------------------------
    // Tethering / dnsmasq Lifecycle
    // ------------------------------------------------------------------------

    pub fn start_tethering(
        &self,
        using_legacy_dns_proxy: bool,
        dhcp_ranges: &[String],
    ) -> Result<(), TetherError> {
        if dhcp_ranges.len() % 2 != 0 {
            return Err(TetherError::new(
                EINVAL,
                "dhcp_ranges must contain start/end address pairs",
            ));
        }
        for addr in dhcp_ranges {
            if addr.parse::<std::net::Ipv4Addr>().is_err() {
                return Err(TetherError::new(
                    EINVAL,
                    format!("invalid IPv4 DHCP address: {addr}"),
                ));
            }
        }

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !using_legacy_dns_proxy && dhcp_ranges.is_empty() {
            self.configure_for_tethering(true);
            inner.is_tethering_started = true;
            return Ok(());
        }

        if inner.is_tethering_started {
            return Err(TetherError::new(EBUSY, "Tethering already started"));
        }

        let mut fds: [c_int; 2] = [-1, -1];
        if unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) } != 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(EREMOTEIO);
            return Err(TetherError::new(err, "pipe2() failed"));
        }
        let pipe_read = fds[0];
        let pipe_write = fds[1];

        let fwmark = encode_fwmark(LOCAL_NET_ID, true, true, PERMISSION_SYSTEM);
        let mark_str = format!("0x{fwmark:x}");

        let mut cmd = Command::new(DNSMASQ_BIN);
        cmd.args([
            "--keep-in-foreground",
            "--no-resolv",
            "--dhcp-ignore-names",
            "--no-poll",
            "--dhcp-authoritative",
            "--dhcp-option-force=43,ANDROID_METERED",
            "--pid-file",
            "--listen-mark",
            &mark_str,
            "--user",
            DNSMASQ_USERNAME,
        ]);

        if !using_legacy_dns_proxy {
            cmd.arg("--port=0");
        }

        for pair in dhcp_ranges.chunks_exact(2) {
            cmd.arg(format!("--dhcp-range={},{},1h", pair[0], pair[1]));
        }

        // Ownership of `pipe_read` transfers to `Stdio` (which dup2s it to STDIN_FILENO
        // in the child and closes the parent's copy on drop).
        let stdin_stdio = unsafe { Stdio::from_raw_fd(pipe_read) };
        cmd.stdin(stdin_stdio)
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        match cmd.spawn() {
            Ok(child) => {
                inner.daemon_pid = child.id() as i32;
                inner.daemon_child = Some(child);
                inner.daemon_fd = pipe_write;
                self.configure_for_tethering(true);
                inner.is_tethering_started = true;
                let _ = Self::apply_dns_interfaces_locked(&mut inner);
                Ok(())
            }
            Err(e) => {
                unsafe {
                    let _ = close(pipe_write);
                }
                let err = e.raw_os_error().unwrap_or(EREMOTEIO);
                Err(TetherError::new(
                    err,
                    format!("failed to spawn {DNSMASQ_BIN}: {e}"),
                ))
            }
        }
    }

    pub fn stop_tethering(&self) -> Result<(), TetherError> {
        self.configure_for_tethering(false);

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !inner.is_tethering_started {
            return Ok(());
        }
        inner.is_tethering_started = false;

        if inner.daemon_pid == 0 {
            return Ok(());
        }

        let pid = inner.daemon_pid;
        inner.daemon_pid = 0;

        if let Some(mut child) = inner.daemon_child.take() {
            stop_process(pid);
            let _ = child.try_wait();
        } else {
            stop_process(pid);
        }

        if inner.daemon_fd >= 0 {
            unsafe {
                let _ = close(inner.daemon_fd);
            }
            inner.daemon_fd = -1;
        }
        inner.dnsmasq_state.clear();
        Ok(())
    }

    pub fn is_tethering_started(&self) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.is_tethering_started
    }

    // ------------------------------------------------------------------------
    // DNS Forwarders & Downstream Interfaces
    // ------------------------------------------------------------------------

    pub fn set_dns_forwarders(
        &self,
        net_id: u32,
        servers: &[String],
    ) -> Result<(), TetherError> {
        let fwmark = encode_fwmark(net_id, true, true, PERMISSION_SYSTEM);
        let mut daemon_cmd = format!("update_dns{SEPARATOR}0x{fwmark:x}");

        let mut validated = Vec::with_capacity(servers.len());
        for s in servers {
            if s.parse::<IpAddr>().is_err() {
                let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                inner.dns_forwarders.clear();
                return Err(TetherError::new(
                    EINVAL,
                    format!("failed to parse DNS server '{s}'"),
                ));
            }
            if daemon_cmd.len() + 1 + s.len() >= MAX_CMD_SIZE {
                break;
            }
            daemon_cmd.push(SEPARATOR);
            daemon_cmd.push_str(s);
            validated.push(s.clone());
        }

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.dns_net_id = net_id;
        inner.dns_forwarders = validated;
        inner.dnsmasq_state.update_dns_cmd = daemon_cmd;

        if inner.daemon_fd >= 0 {
            if inner.dnsmasq_state.send_all_state(inner.daemon_fd).is_err() {
                inner.dns_forwarders.clear();
                return Err(TetherError::new(
                    EREMOTEIO,
                    "failed to send DNS update command to dnsmasq",
                ));
            }
        }
        Ok(())
    }

    pub fn get_dns_net_id(&self) -> u32 {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.dns_net_id
    }

    pub fn get_dns_forwarders(&self) -> Vec<String> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.dns_forwarders.clone()
    }

    fn apply_dns_interfaces_locked(inner: &mut TetherInner) -> bool {
        let mut daemon_cmd = String::from("update_ifaces");
        let mut have_interfaces = false;

        for ifname in &inner.interfaces {
            if daemon_cmd.len() + 1 + ifname.len() >= MAX_CMD_SIZE {
                break;
            }
            daemon_cmd.push(SEPARATOR);
            daemon_cmd.push_str(ifname);
            have_interfaces = true;
        }

        if !have_interfaces {
            inner.dnsmasq_state.update_ifaces_cmd.clear();
            true
        } else {
            inner.dnsmasq_state.update_ifaces_cmd = daemon_cmd;
            if inner.daemon_fd >= 0 {
                inner.dnsmasq_state.send_all_state(inner.daemon_fd).is_ok()
            } else {
                true
            }
        }
    }

    pub fn apply_dns_interfaces(&self) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::apply_dns_interfaces_locked(&mut inner)
    }

    pub fn tether_interface(&self, iface: &str) -> Result<(), TetherError> {
        if !is_iface_name(iface) {
            return Err(TetherError::new(ENOENT, format!("invalid interface: {iface}")));
        }
        if !self.configure_for_ipv6_router(iface) {
            self.configure_for_ipv6_client(iface);
            return Err(TetherError::new(
                EREMOTEIO,
                format!("failed to configure {iface} as IPv6 router"),
            ));
        }

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.interfaces.push(iface.to_string());
        if !Self::apply_dns_interfaces_locked(&mut inner) {
            inner.interfaces.pop();
            self.configure_for_ipv6_client(iface);
            return Err(TetherError::new(
                EREMOTEIO,
                "failed to apply DNS interfaces to dnsmasq",
            ));
        }
        Ok(())
    }

    pub fn untether_interface(&self, iface: &str) -> Result<(), TetherError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = inner.interfaces.iter().position(|x| x == iface) {
            inner.interfaces.remove(pos);
            self.configure_for_ipv6_client(iface);
            if Self::apply_dns_interfaces_locked(&mut inner) {
                Ok(())
            } else {
                Err(TetherError::new(
                    EREMOTEIO,
                    "failed to apply DNS interfaces to dnsmasq",
                ))
            }
        } else {
            Err(TetherError::new(
                ENOENT,
                format!("interface not tethered: {iface}"),
            ))
        }
    }

    pub fn get_tethered_interface_list(&self) -> Vec<String> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.interfaces.clone()
    }

    // ------------------------------------------------------------------------
    // iptables NAT / FORWARD / Counters
    // ------------------------------------------------------------------------

    fn set_defaults_locked(&self) -> Result<(), i32> {
        let v4_cmd = format!(
            "*filter\n\
             :{LOCAL_FORWARD} -\n\
             -A {LOCAL_FORWARD} -j DROP\n\
             COMMIT\n\
             *nat\n\
             :{LOCAL_NAT_POSTROUTING} -\n\
             COMMIT\n"
        );
        let v6_cmd = format!(
            "*filter\n\
             :{LOCAL_FORWARD} -\n\
             COMMIT\n\
             *raw\n\
             :{LOCAL_RAW_PREROUTING} -\n\
             COMMIT\n"
        );
        self.iptables.execute(IptablesTarget::V4, &v4_cmd)?;
        self.iptables.execute(IptablesTarget::V6, &v6_cmd)?;
        Ok(())
    }

    pub fn setup_iptables_hooks(&self) -> Result<(), TetherError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.set_defaults_locked()
            .map_err(|e| TetherError::new(e, "setDefaults failed"))?;

        let mss_cmd = format!(
            "*mangle\n\
             -A {LOCAL_MANGLE_FORWARD} -p tcp --tcp-flags SYN SYN -j TCPMSS --clamp-mss-to-pmtu\n\
             COMMIT\n"
        );
        let counters_cmd = format!(
            "*filter\n\
             :{LOCAL_TETHER_COUNTERS_CHAIN} -\n\
             COMMIT\n"
        );

        self.iptables
            .execute(IptablesTarget::V4, &mss_cmd)
            .map_err(|e| TetherError::new(e, "failed to install TCPMSS clamp rule"))?;
        self.iptables
            .execute(IptablesTarget::V4V6, &counters_cmd)
            .map_err(|e| TetherError::new(e, "failed to create tetherctrl_counters chain"))?;

        inner.fwd_ifaces.clear();
        Ok(())
    }

    fn is_forwarding_pair_enabled(inner: &TetherInner, int_iface: &str, ext_iface: &str) -> bool {
        inner
            .fwd_ifaces
            .get(ext_iface)
            .map(|list| list.iter().any(|d| d.iface == int_iface && d.active))
            .unwrap_or(false)
    }

    fn is_any_forwarding_enabled_on_upstream(inner: &TetherInner, ext_iface: &str) -> bool {
        inner
            .fwd_ifaces
            .get(ext_iface)
            .map(|list| list.iter().any(|d| d.active))
            .unwrap_or(false)
    }

    fn is_any_forwarding_pair_enabled(inner: &TetherInner) -> bool {
        inner
            .fwd_ifaces
            .values()
            .any(|list| list.iter().any(|d| d.active))
    }

    fn tether_counting_rule_exists(inner: &TetherInner, if1: &str, if2: &str) -> bool {
        let has = |ext: &str, int: &str| {
            inner
                .fwd_ifaces
                .get(ext)
                .map(|list| list.iter().any(|d| d.iface == int))
                .unwrap_or(false)
        };
        has(if2, if1) || has(if1, if2)
    }

    fn add_forwarding_pair(inner: &mut TetherInner, int_iface: &str, ext_iface: &str) {
        let list = inner.fwd_ifaces.entry(ext_iface.to_string()).or_default();
        if let Some(existing) = list.iter_mut().find(|d| d.iface == int_iface) {
            existing.active = true;
        } else {
            list.push(ForwardingDownstream {
                iface: int_iface.to_string(),
                active: true,
            });
        }
    }

    fn mark_forwarding_pair_disabled(inner: &mut TetherInner, int_iface: &str, ext_iface: &str) {
        if let Some(list) = inner.fwd_ifaces.get_mut(ext_iface) {
            if let Some(existing) = list.iter_mut().find(|d| d.iface == int_iface) {
                existing.active = false;
            }
        }
    }

    fn make_tether_counting_rule(if1: &str, if2: &str) -> String {
        format!("-A {LOCAL_TETHER_COUNTERS_CHAIN} -i {if1} -o {if2} -j RETURN")
    }

    fn set_tether_global_alert_rule(&self, inner: &TetherInner) -> Result<(), i32> {
        if Self::is_any_forwarding_pair_enabled(inner) {
            return Ok(());
        }
        let cmds = format!(
            "*filter\n\
             -I {LOCAL_FORWARD} -j {LOCAL_GLOBAL_ALERT}\n\
             COMMIT\n"
        );
        self.iptables.execute(IptablesTarget::V4V6, &cmds)?;
        Ok(())
    }

    fn setup_ipv6_counters_chain(&self, inner: &TetherInner) -> Result<(), i32> {
        if Self::is_any_forwarding_pair_enabled(inner) {
            return Ok(());
        }
        let cmds = format!(
            "*filter\n\
             -A {LOCAL_FORWARD} -g {LOCAL_TETHER_COUNTERS_CHAIN}\n\
             COMMIT\n"
        );
        self.iptables.execute(IptablesTarget::V6, &cmds)?;
        Ok(())
    }

    fn set_forward_rules_locked(
        &self,
        inner: &mut TetherInner,
        add: bool,
        int_iface: &str,
        ext_iface: &str,
    ) -> Result<(), i32> {
        let op = if add { "-A" } else { "-D" };

        let rpfilter_cmd = format!(
            "*raw\n\
             {op} {LOCAL_RAW_PREROUTING} -i {int_iface} -m rpfilter --invert ! -s fe80::/64 -j DROP\n\
             COMMIT\n"
        );
        if self.iptables.execute(IptablesTarget::V6, &rpfilter_cmd).is_err() && add {
            return Err(EREMOTEIO);
        }

        let mut v4 = vec![
            String::from("*raw"),
            format!("{op} {LOCAL_RAW_PREROUTING} -p tcp --dport 21 -i {int_iface} -j CT --helper ftp"),
            format!("{op} {LOCAL_RAW_PREROUTING} -p tcp --dport 1723 -i {int_iface} -j CT --helper pptp"),
            String::from("COMMIT"),
            String::from("*filter"),
            format!(
                "{op} {LOCAL_FORWARD} -i {ext_iface} -o {int_iface} -m state --state ESTABLISHED,RELATED -g {LOCAL_TETHER_COUNTERS_CHAIN}"
            ),
            format!(
                "{op} {LOCAL_FORWARD} -i {int_iface} -o {ext_iface} -m state --state INVALID -j DROP"
            ),
            format!(
                "{op} {LOCAL_FORWARD} -i {int_iface} -o {ext_iface} -g {LOCAL_TETHER_COUNTERS_CHAIN}"
            ),
        ];

        let mut v6 = vec![String::from("*filter")];

        if add && !Self::tether_counting_rule_exists(inner, int_iface, ext_iface) {
            v4.push(Self::make_tether_counting_rule(int_iface, ext_iface));
            v4.push(Self::make_tether_counting_rule(ext_iface, int_iface));
            v6.push(Self::make_tether_counting_rule(int_iface, ext_iface));
            v6.push(Self::make_tether_counting_rule(ext_iface, int_iface));
        }

        if add {
            v4.push(format!("-D {LOCAL_FORWARD} -j DROP"));
            v4.push(format!("-A {LOCAL_FORWARD} -j DROP"));
        }

        v4.push(String::from("COMMIT\n"));
        v6.push(String::from("COMMIT\n"));

        let v4_str = v4.join("\n");
        let v6_str = v6.join("\n");

        let v4_ok = self.iptables.execute(IptablesTarget::V4, &v4_str).is_ok();
        let v6_ok = !add || self.iptables.execute(IptablesTarget::V6, &v6_str).is_ok();

        if !v4_ok || !v6_ok {
            if add {
                let _ = self.set_forward_rules_locked(inner, false, int_iface, ext_iface);
            }
            return Err(EREMOTEIO);
        }

        if add {
            Self::add_forwarding_pair(inner, int_iface, ext_iface);
        } else {
            Self::mark_forwarding_pair_disabled(inner, int_iface, ext_iface);
        }
        Ok(())
    }

    pub fn enable_nat(&self, int_iface: &str, ext_iface: &str) -> Result<(), TetherError> {
        if !is_iface_name(int_iface) || !is_iface_name(ext_iface) {
            return Err(TetherError::new(ENODEV, "invalid interface name"));
        }
        if int_iface == ext_iface {
            return Err(TetherError::new(
                EINVAL,
                format!("duplicate interface specified: {int_iface}"),
            ));
        }

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if Self::is_forwarding_pair_enabled(&inner, int_iface, ext_iface) {
            return Ok(());
        }

        if !Self::is_any_forwarding_enabled_on_upstream(&inner, ext_iface) {
            let v4_nat = format!(
                "*nat\n\
                 -A {LOCAL_NAT_POSTROUTING} -o {ext_iface} -j MASQUERADE\n\
                 COMMIT\n"
            );
            let setup_res = self
                .iptables
                .execute(IptablesTarget::V4, &v4_nat)
                .and_then(|_| self.setup_ipv6_counters_chain(&inner))
                .and_then(|_| self.set_tether_global_alert_rule(&inner));

            if setup_res.is_err() {
                if !Self::is_any_forwarding_pair_enabled(&inner) {
                    let _ = self.set_defaults_locked();
                }
                return Err(TetherError::new(
                    EREMOTEIO,
                    format!("error setting postroute rule: iface={ext_iface}"),
                ));
            }
        }

        if self
            .set_forward_rules_locked(&mut inner, true, int_iface, ext_iface)
            .is_err()
        {
            if !Self::is_any_forwarding_pair_enabled(&inner) {
                let _ = self.set_defaults_locked();
            }
            return Err(TetherError::new(ENODEV, "error setting forward rules"));
        }

        Ok(())
    }

    pub fn disable_nat(&self, int_iface: &str, ext_iface: &str) -> Result<(), TetherError> {
        if !is_iface_name(int_iface) || !is_iface_name(ext_iface) {
            return Err(TetherError::new(ENODEV, "invalid interface name"));
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self.set_forward_rules_locked(&mut inner, false, int_iface, ext_iface);
        if !Self::is_any_forwarding_pair_enabled(&inner) {
            let _ = self.set_defaults_locked();
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Tether Stats Parsing
    // ------------------------------------------------------------------------

    fn add_stats(stats_list: &mut Vec<TetherStats>, stats: TetherStats) {
        for existing in stats_list.iter_mut() {
            if existing.add_stats_if_match(&stats) {
                return;
            }
        }
        stats_list.push(stats);
    }

    /// Parses `iptables -nvx -L tetherctrl_counters` output into `stats_list`.
    ///
    /// Expected row format (after 2 header lines):
    /// `<pkts> <bytes> RETURN all -- <iface0> <iface1> <0.0.0.0/0|::/0> <0.0.0.0/0|::/0>`
    pub fn add_forward_chain_stats(
        stats_list: &mut Vec<TetherStats>,
        ipt_output: &str,
    ) -> Result<(), TetherError> {
        let mut stats = TetherStats::default();
        let mut header_lines = 0usize;

        for line in ipt_output.split('\n') {
            if header_lines < 2 {
                if line.is_empty() {
                    return Err(TetherError::new(
                        EREMOTEIO,
                        "empty header while parsing tethering stats",
                    ));
                }
                header_lines += 1;
                continue;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let cols: Vec<&str> = trimmed.split_whitespace().collect();
            if cols.len() < 9
                || cols[2] != "RETURN"
                || cols[3] != "all"
                || cols[4] != "--"
                || !matches!(cols[7], "0.0.0.0/0" | "::/0")
                || !matches!(cols[8], "0.0.0.0/0" | "::/0")
            {
                return Err(TetherError::new(
                    EREMOTEIO,
                    format!("malformed tether stats line: {line}"),
                ));
            }

            let packets: i64 = cols[0].parse::<u64>().map(|v| v as i64).map_err(|_| {
                TetherError::new(EREMOTEIO, format!("invalid packet count: {}", cols[0]))
            })?;
            let bytes: i64 = cols[1].parse::<u64>().map(|v| v as i64).map_err(|_| {
                TetherError::new(EREMOTEIO, format!("invalid byte count: {}", cols[1]))
            })?;
            let iface0 = cols[5];
            let iface1 = cols[6];

            if stats.int_iface.is_empty() {
                stats.int_iface = iface0.to_string();
                stats.ext_iface = iface1.to_string();
                stats.tx_packets = packets;
                stats.tx_bytes = bytes;
            } else if stats.int_iface == iface1 && stats.ext_iface == iface0 {
                stats.rx_packets = packets;
                stats.rx_bytes = bytes;
            }

            if stats.rx_bytes != -1 && stats.tx_bytes != -1 {
                Self::add_stats(stats_list, stats);
                stats = TetherStats::default();
            }
        }

        if (stats.rx_bytes == -1) != (stats.tx_bytes == -1) {
            return Err(TetherError::new(
                EREMOTEIO,
                "unpaired tether stats entry (only one direction present)",
            ));
        }

        Ok(())
    }

    pub fn get_tether_stats(&self) -> Result<Vec<TetherStats>, TetherError> {
        let cmd = format!(
            "*filter\n\
             -nvx -L {LOCAL_TETHER_COUNTERS_CHAIN}\n\
             COMMIT\n"
        );
        let mut stats_list = Vec::new();
        for target in [IptablesTarget::V4, IptablesTarget::V6] {
            let output = self.iptables.execute(target, &cmd).map_err(|e| {
                TetherError::new(e, format!("failed to fetch tether stats ({target:?})"))
            })?;
            Self::add_forward_chain_stats(&mut stats_list, &output)?;
        }
        Ok(stats_list)
    }

    pub fn dump(&self) -> String {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = String::from("TetherController\n");
        let reqs: Vec<&str> = inner.forwarding_requests.iter().map(String::as_str).collect();
        out.push_str(&format!("  Forwarding requests: {}\n", reqs.join(" ")));
        if inner.dns_net_id != 0 {
            out.push_str(&format!(
                "  DNS: netId {} servers [{}]\n",
                inner.dns_net_id,
                inner.dns_forwarders.join(", ")
            ));
        }
        if inner.daemon_pid != 0 {
            out.push_str(&format!("  dnsmasq PID: {}\n", inner.daemon_pid));
        }
        out.push_str("  Interface pairs:\n");
        for (ext, downstreams) in &inner.fwd_ifaces {
            for d in downstreams {
                out.push_str(&format!(
                    "    {} -> {} {}\n",
                    ext,
                    d.iface,
                    if d.active { "ACTIVE" } else { "DISABLED" }
                ));
            }
        }
        out
    }
}

impl Default for TetherController {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct MockIptables {
        calls: Arc<Mutex<Vec<(IptablesTarget, String)>>>,
        v4_stats: String,
        v6_stats: String,
    }

    impl IptablesExecutor for MockIptables {
        fn execute(&self, target: IptablesTarget, commands: &str) -> Result<String, i32> {
            self.calls
                .lock()
                .unwrap()
                .push((target, commands.to_string()));
            if commands.contains("-nvx -L") {
                return match target {
                    IptablesTarget::V4 => Ok(self.v4_stats.clone()),
                    IptablesTarget::V6 => Ok(self.v6_stats.clone()),
                    IptablesTarget::V4V6 => Ok(format!("{}{}", self.v4_stats, self.v6_stats)),
                };
            }
            Ok(String::new())
        }
    }

    struct MockSysctl {
        writes: Arc<Mutex<Vec<(String, String)>>>,
        icmp_disabled: Arc<Mutex<usize>>,
    }

    impl SysctlBackend for MockSysctl {
        fn write_sysctl(&self, path: &str, value: &str) -> bool {
            self.writes
                .lock()
                .unwrap()
                .push((path.to_string(), value.to_string()));
            true
        }

        fn disable_icmp_redirects(&self) -> bool {
            *self.icmp_disabled.lock().unwrap() += 1;
            true
        }
    }

    #[test]
    fn test_forwarding_refcount_and_icmp_redirects() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let icmp = Arc::new(Mutex::new(0));
        let ctrl = TetherController::with_backends(
            Box::new(MockIptables {
                calls: Arc::new(Mutex::new(Vec::new())),
                v4_stats: String::new(),
                v6_stats: String::new(),
            }),
            Box::new(MockSysctl {
                writes: writes.clone(),
                icmp_disabled: icmp.clone(),
            }),
        );

        assert!(ctrl.enable_forwarding("tethering"));
        assert!(ctrl.enable_forwarding("hotspot"));
        assert_eq!(ctrl.get_ipfwd_requester_list().len(), 2);

        assert!(ctrl.disable_forwarding("tethering"));
        assert_eq!(ctrl.get_ipfwd_requester_list(), vec!["hotspot"]);

        let before_icmp = *icmp.lock().unwrap();
        assert!(ctrl.disable_forwarding("hotspot"));
        assert!(*icmp.lock().unwrap() > before_icmp);
    }

    #[test]
    fn test_enable_disable_nat_and_stats_parsing() {
        let v4 = "\
Chain tetherctrl_counters (4 references)
    pkts      bytes target     prot opt in     out     source               destination
      26     2373 RETURN     all  --  wlan0  rmnet0  0.0.0.0/0            0.0.0.0/0
      27     2002 RETURN     all  --  rmnet0 wlan0   0.0.0.0/0            0.0.0.0/0
";
        let v6 = "\
Chain tetherctrl_counters (2 references)
    pkts      bytes target     prot opt in     out     source               destination
      10     1000 RETURN     all  --  wlan0  rmnet0  ::/0                 ::/0
      20     4000 RETURN     all  --  rmnet0 wlan0   ::/0                 ::/0
";
        let calls = Arc::new(Mutex::new(Vec::new()));
        let ctrl = TetherController::with_backends(
            Box::new(MockIptables {
                calls: calls.clone(),
                v4_stats: v4.to_string(),
                v6_stats: v6.to_string(),
            }),
            Box::new(MockSysctl {
                writes: Arc::new(Mutex::new(Vec::new())),
                icmp_disabled: Arc::new(Mutex::new(0)),
            }),
        );

        ctrl.setup_iptables_hooks().unwrap();
        ctrl.enable_nat("wlan0", "rmnet0").unwrap();
        assert!(ctrl.enable_nat("wlan0", "wlan0").is_err());

        let stats = ctrl.get_tether_stats().unwrap();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].int_iface, "wlan0");
        assert_eq!(stats[0].ext_iface, "rmnet0");
        assert_eq!(stats[0].tx_packets, 36);
        assert_eq!(stats[0].tx_bytes, 3373);
        assert_eq!(stats[0].rx_packets, 47);
        assert_eq!(stats[0].rx_bytes, 6002);

        ctrl.disable_nat("wlan0", "rmnet0").unwrap();
    }

    #[test]
    fn test_dns_forwarders_validation() {
        let ctrl = TetherController::with_backends(
            Box::new(MockIptables {
                calls: Arc::new(Mutex::new(Vec::new())),
                v4_stats: String::new(),
                v6_stats: String::new(),
            }),
            Box::new(MockSysctl {
                writes: Arc::new(Mutex::new(Vec::new())),
                icmp_disabled: Arc::new(Mutex::new(0)),
            }),
        );

        ctrl.set_dns_forwarders(100, &["8.8.8.8".into(), "2001:4860:4860::8888".into()])
            .unwrap();
        assert_eq!(ctrl.get_dns_net_id(), 100);
        assert_eq!(ctrl.get_dns_forwarders().len(), 2);

        assert!(ctrl
            .set_dns_forwarders(100, &["not-an-ip".into()])
            .is_err());
    }
}
