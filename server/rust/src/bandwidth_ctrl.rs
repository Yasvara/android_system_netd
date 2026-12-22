// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Pure Rust `BandwidthController` implementing Android 17 `netd` data accounting,
//! quota/alert management (`/proc/net/xt_quota/*`), Data Saver, app allowlist/denylist
//! (`bw_happy_box` / `bw_penalty_box`), pinned xt_bpf programs, and tether stats parsing.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::constants::{
    IptablesTarget, NetdError, NetdResult, CLAT_MARK, FWMARK_UID_BILLING_MASK, IPSEC_IFACE_PREFIX,
};
use crate::firewall_ctrl::FirewallController;
use crate::iface_simd::is_iface_name;
use crate::iptables_restore::IptablesRestoreExecutor;

// ---------------------------------------------------------------------------
// Chain names & pinned xt_bpf program paths (XtBpfProgLocations.h)
// ---------------------------------------------------------------------------

pub const LOCAL_INPUT: &str = "bw_INPUT";
pub const LOCAL_OUTPUT: &str = "bw_OUTPUT";
pub const LOCAL_FORWARD: &str = "bw_FORWARD";
pub const LOCAL_RAW_PREROUTING: &str = "bw_raw_PREROUTING";
pub const LOCAL_MANGLE_POSTROUTING: &str = "bw_mangle_POSTROUTING";
pub const LOCAL_GLOBAL_ALERT: &str = "bw_global_alert";
pub const LOCAL_DATA_SAVER: &str = "bw_data_saver";
pub const LOCAL_HAPPY_BOX: &str = "bw_happy_box";
pub const LOCAL_PENALTY_BOX: &str = "bw_penalty_box";
pub const LOCAL_COSTLY_SHARED: &str = "bw_costly_shared";

pub const ALERT_GLOBAL_NAME: &str = "globalAlert";
pub const SHARED_QUOTA_NAME: &str = "shared";
pub const PROC_XT_QUOTA_DIR: &str = "/proc/net/xt_quota";

/// Exact 4 pinned xt_bpf program paths provided by the Mainline Tethering module.
/// MUST NOT BE CHANGED (see `include/mainline/XtBpfProgLocations.h`).
pub const XT_BPF_ALLOWLIST_PROG_PATH: &str =
    "/sys/fs/bpf/netd_shared/prog_netd_skfilter_allowlist_xtbpf";
pub const XT_BPF_DENYLIST_PROG_PATH: &str =
    "/sys/fs/bpf/netd_shared/prog_netd_skfilter_denylist_xtbpf";
pub const XT_BPF_EGRESS_PROG_PATH: &str =
    "/sys/fs/bpf/netd_shared/prog_netd_skfilter_egress_xtbpf";
pub const XT_BPF_INGRESS_PROG_PATH: &str =
    "/sys/fs/bpf/netd_shared/prog_netd_skfilter_ingress_xtbpf";

const NEW_CHAIN_PREFIX: &str = "-N ";

// ---------------------------------------------------------------------------
// Public data structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QuotaInfo {
    pub quota: i64,
    pub alert: i64,
}

/// Parsed per-interface-pair tethering traffic counters (matching `TetherController::TetherStats`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TetherStats {
    pub int_iface: String,
    pub ext_iface: String,
    pub rx_bytes: i64,
    pub rx_packets: i64,
    pub tx_bytes: i64,
    pub tx_packets: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IptOp {
    Insert,
    Delete,
}

impl IptOp {
    #[inline]
    const fn as_str(self) -> &'static str {
        match self {
            Self::Insert => "-I",
            Self::Delete => "-D",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IptJumpOp {
    Reject,
    Return,
}

impl IptJumpOp {
    #[inline]
    const fn as_str(self) -> &'static str {
        match self {
            Self::Reject => " -j REJECT",
            Self::Return => " -j RETURN",
        }
    }
}

// ---------------------------------------------------------------------------
// Internal state
// ---------------------------------------------------------------------------

struct BandwidthState {
    shared_quota_bytes: i64,
    global_alert_bytes: i64,
    quota_ifaces: BTreeMap<String, QuotaInfo>,
    shared_quota_ifaces: BTreeSet<String>,
    naughty_uids: BTreeSet<u32>,
    nice_uids: BTreeSet<u32>,
    data_saver_enabled: bool,
}

impl BandwidthState {
    fn new() -> Self {
        Self {
            shared_quota_bytes: 0,
            global_alert_bytes: 0,
            quota_ifaces: BTreeMap::new(),
            shared_quota_ifaces: BTreeSet::new(),
            naughty_uids: BTreeSet::new(),
            nice_uids: BTreeSet::new(),
            data_saver_enabled: false,
        }
    }
}

// ---------------------------------------------------------------------------
// BandwidthController
// ---------------------------------------------------------------------------

pub struct BandwidthController {
    state: Mutex<BandwidthState>,
    proc_quota_dir: PathBuf,
}

impl BandwidthController {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(BandwidthState::new()),
            proc_quota_dir: PathBuf::from(PROC_XT_QUOTA_DIR),
        }
    }

    /// Creates a `BandwidthController` backed by a custom `/proc/net/xt_quota` directory (for tests).
    pub fn with_proc_quota_dir(dir: impl Into<PathBuf>) -> Self {
        Self {
            state: Mutex::new(BandwidthState::new()),
            proc_quota_dir: dir.into(),
        }
    }

    /// Flushes and cleans existing `bw_*` chains (called during `Controllers::initIptablesRules`).
    pub fn setup_iptables_hooks(&self, ipt: &dyn IptablesRestoreExecutor) -> NetdResult<()> {
        let _guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::flush_clean_tables(ipt, true);
        Ok(())
    }

    /// Resets state, flushes chains, and installs the base accounting, Data Saver,
    /// IPsec anti-double-counting, CLAT drop, and 4 pinned `xt_bpf` rules.
    pub fn enable_bandwidth_control(&self, ipt: &dyn IptablesRestoreExecutor) -> NetdResult<()> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.shared_quota_ifaces.clear();
        guard.quota_ifaces.clear();
        guard.naughty_uids.clear();
        guard.nice_uids.clear();
        guard.global_alert_bytes = 0;
        guard.shared_quota_bytes = 0;
        guard.data_saver_enabled = false;

        Self::flush_clean_tables(ipt, false);
        let cmd = Self::build_basic_accounting_commands();
        ipt.execute_no_output(IptablesTarget::V4V6, &cmd)
    }

    /// Builds the exact base accounting iptables-restore script from `BandwidthController.cpp`.
    pub fn build_basic_accounting_commands() -> String {
        let mask = FWMARK_UID_BILLING_MASK;
        format!(
            "*filter\n\
             -A {LOCAL_INPUT} -j {LOCAL_GLOBAL_ALERT}\n\
             -A {LOCAL_INPUT} -p esp -j RETURN\n\
             -A {LOCAL_INPUT} -m mark --mark 0x{mask:x}/0x{mask:x} -j RETURN\n\
             -A {LOCAL_INPUT} -j MARK --or-mark 0x{mask:x}\n\
             -A {LOCAL_OUTPUT} -j {LOCAL_GLOBAL_ALERT}\n\
             -A {LOCAL_COSTLY_SHARED} -j {LOCAL_PENALTY_BOX}\n\
             -I {LOCAL_PENALTY_BOX} -m bpf --object-pinned {XT_BPF_DENYLIST_PROG_PATH} -j REJECT\n\
             -A {LOCAL_PENALTY_BOX} -j {LOCAL_HAPPY_BOX}\n\
             -A {LOCAL_HAPPY_BOX} -j {LOCAL_DATA_SAVER}\n\
             -A {LOCAL_DATA_SAVER} -j RETURN\n\
             -I {LOCAL_HAPPY_BOX} -m bpf --object-pinned {XT_BPF_ALLOWLIST_PROG_PATH} -j RETURN\n\
             COMMIT\n\
             *raw\n\
             -A {LOCAL_RAW_PREROUTING} -m mark --mark 0x{CLAT_MARK:x} -j DROP\n\
             -A {LOCAL_RAW_PREROUTING} -i {IPSEC_IFACE_PREFIX}+ -j RETURN\n\
             -A {LOCAL_RAW_PREROUTING} -m policy --pol ipsec --dir in -j RETURN\n\
             -A {LOCAL_RAW_PREROUTING} -m bpf --object-pinned {XT_BPF_INGRESS_PROG_PATH}\n\
             COMMIT\n\
             *mangle\n\
             -A {LOCAL_MANGLE_POSTROUTING} -o {IPSEC_IFACE_PREFIX}+ -j RETURN\n\
             -A {LOCAL_MANGLE_POSTROUTING} -m policy --pol ipsec --dir out -j RETURN\n\
             -A {LOCAL_MANGLE_POSTROUTING} -j MARK --set-mark 0x0/0x{mask:x}\n\
             -A {LOCAL_MANGLE_POSTROUTING} -m bpf --object-pinned {XT_BPF_EGRESS_PROG_PATH}\n\
             COMMIT\n"
        )
    }

    fn flush_clean_tables(ipt: &dyn IptablesRestoreExecutor, do_clean: bool) {
        Self::flush_existing_costly_tables(ipt, do_clean);
        let flush_cmd = format!(
            "*filter\n\
             :{LOCAL_INPUT} -\n\
             :{LOCAL_OUTPUT} -\n\
             :{LOCAL_FORWARD} -\n\
             :{LOCAL_HAPPY_BOX} -\n\
             :{LOCAL_PENALTY_BOX} -\n\
             :{LOCAL_DATA_SAVER} -\n\
             :{LOCAL_COSTLY_SHARED} -\n\
             :{LOCAL_GLOBAL_ALERT} -\n\
             COMMIT\n\
             *raw\n\
             :{LOCAL_RAW_PREROUTING} -\n\
             COMMIT\n\
             *mangle\n\
             :{LOCAL_MANGLE_POSTROUTING} -\n\
             COMMIT\n"
        );
        let _ = ipt.execute_no_output(IptablesTarget::V4V6, &flush_cmd);
    }

    fn flush_existing_costly_tables(ipt: &dyn IptablesRestoreExecutor, do_clean: bool) {
        let mut rule_list = String::new();
        if ipt
            .execute(IptablesTarget::V4, "*filter\n-S\nCOMMIT\n", Some(&mut rule_list))
            .is_err()
        {
            return;
        }
        Self::parse_and_flush_costly_tables(ipt, &rule_list, do_clean);
    }

    /// Parses `iptables -S` output and flushes (and optionally deletes) every `bw_costly_<iface>`
    /// chain except `bw_costly_shared`.
    pub fn parse_and_flush_costly_tables(
        ipt: &dyn IptablesRestoreExecutor,
        rule_list: &str,
        do_remove: bool,
    ) {
        let mut clear_cmd = String::from("*filter\n");
        let mut found = false;

        for line in rule_list.lines() {
            if let Some(chain_name) = line.strip_prefix(NEW_CHAIN_PREFIX) {
                let chain_name = chain_name.trim();
                if !chain_name.starts_with("bw_costly_") || chain_name == LOCAL_COSTLY_SHARED {
                    continue;
                }
                found = true;
                let _ = writeln!(clear_cmd, ":{chain_name} -");
                if do_remove {
                    let _ = writeln!(clear_cmd, "-X {chain_name}");
                }
            }
        }

        if !found {
            return;
        }
        clear_cmd.push_str("COMMIT\n");
        let _ = ipt.execute_no_output(IptablesTarget::V4V6, &clear_cmd);
    }

    /// Enables or disables Data Saver (`bw_data_saver`), preserving critical ICMPv6 types on IPv6.
    pub fn enable_data_saver(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        enable: bool,
    ) -> NetdResult<()> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cmd4 = Self::make_data_saver_command(IptablesTarget::V4, enable);
        let cmd6 = Self::make_data_saver_command(IptablesTarget::V6, enable);
        let r4 = ipt.execute_no_output(IptablesTarget::V4, &cmd4);
        let r6 = ipt.execute_no_output(IptablesTarget::V6, &cmd6);
        if r4.is_err() || r6.is_err() {
            return Err(NetdError::RemoteIo("BandwidthController::enable_data_saver failed"));
        }
        guard.data_saver_enabled = enable;
        Ok(())
    }

    fn make_data_saver_command(target: IptablesTarget, enable: bool) -> String {
        let jump = if enable {
            IptJumpOp::Reject
        } else {
            IptJumpOp::Return
        };
        let critical = if enable {
            FirewallController::make_critical_commands(target, LOCAL_DATA_SAVER)
        } else {
            String::new()
        };
        format!(
            "*filter\n\
             :{LOCAL_DATA_SAVER} -\n\
             {critical}\
             -A {LOCAL_DATA_SAVER}{}\n\
             COMMIT\n",
            jump.as_str()
        )
    }

    // -----------------------------------------------------------------------
    // /proc/net/xt_quota/* I/O
    // -----------------------------------------------------------------------

    /// Reads the remaining byte counter from `/proc/net/xt_quota/<quota_name>`.
    pub fn read_quota(&self, quota_name: &str) -> NetdResult<i64> {
        if !is_iface_name(quota_name.as_bytes()) {
            return Err(NetdError::InvalidArgument("invalid quota name"));
        }
        let path = self.proc_quota_dir.join(quota_name);
        let contents = fs::read_to_string(&path)?;
        contents
            .trim()
            .parse::<i64>()
            .map_err(|_| NetdError::Io(format!("malformed quota value in {}", path.display())))
    }

    /// Writes a new remaining byte counter to `/proc/net/xt_quota/<quota_name>`.
    pub fn update_quota(&self, quota_name: &str, bytes: i64) -> NetdResult<()> {
        if !is_iface_name(quota_name.as_bytes()) {
            return Err(NetdError::InvalidArgument("invalid quota name"));
        }
        let path = self.proc_quota_dir.join(quota_name);
        fs::write(&path, format!("{bytes}\n"))?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Shared interface quota (bw_costly_shared)
    // -----------------------------------------------------------------------

    pub fn set_interface_shared_quota(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        iface: &str,
        max_bytes: i64,
    ) -> NetdResult<()> {
        if max_bytes == 0 {
            return Err(NetdError::OutOfRange("shared quota bytes must be non-zero"));
        }
        if !is_iface_name(iface.as_bytes()) {
            return Err(NetdError::InvalidArgument("invalid interface name"));
        }
        if max_bytes == -1 {
            return self.remove_interface_shared_quota(ipt, iface);
        }

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.shared_quota_ifaces.contains(iface) {
            let insert_pos = if guard.global_alert_bytes != 0 { 2 } else { 1 };
            let mut cmd = format!(
                "*filter\n\
                 -I {LOCAL_INPUT} {insert_pos} -i {iface} -j {LOCAL_COSTLY_SHARED}\n\
                 -I {LOCAL_OUTPUT} {insert_pos} -o {iface} -j {LOCAL_COSTLY_SHARED}\n\
                 -A {LOCAL_FORWARD} -i {iface} -j {LOCAL_COSTLY_SHARED}\n\
                 -A {LOCAL_FORWARD} -o {iface} -j {LOCAL_COSTLY_SHARED}\n"
            );
            if guard.shared_quota_ifaces.is_empty() {
                let _ = writeln!(
                    cmd,
                    "-I {LOCAL_COSTLY_SHARED} -m quota2 ! --quota {max_bytes} --name {SHARED_QUOTA_NAME} -j REJECT"
                );
            }
            cmd.push_str("COMMIT\n");

            if ipt.execute_no_output(IptablesTarget::V4V6, &cmd).is_err() {
                let _ = Self::remove_interface_shared_quota_locked(&mut guard, ipt, iface);
                return Err(NetdError::RemoteIo("failed to set shared quota rule"));
            }
            guard.shared_quota_bytes = max_bytes;
            guard.shared_quota_ifaces.insert(iface.to_string());
        }

        if max_bytes != guard.shared_quota_bytes {
            if let Err(e) = self.update_quota(SHARED_QUOTA_NAME, max_bytes) {
                let _ = Self::remove_interface_shared_quota_locked(&mut guard, ipt, iface);
                return Err(e);
            }
            guard.shared_quota_bytes = max_bytes;
        }
        Ok(())
    }

    pub fn get_interface_shared_quota(&self) -> NetdResult<i64> {
        self.read_quota(SHARED_QUOTA_NAME)
    }

    pub fn remove_interface_shared_quota(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        iface: &str,
    ) -> NetdResult<()> {
        if !is_iface_name(iface.as_bytes()) {
            return Err(NetdError::InvalidArgument("invalid interface name"));
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::remove_interface_shared_quota_locked(&mut guard, ipt, iface)
    }

    fn remove_interface_shared_quota_locked(
        guard: &mut BandwidthState,
        ipt: &dyn IptablesRestoreExecutor,
        iface: &str,
    ) -> NetdResult<()> {
        if !guard.shared_quota_ifaces.contains(iface) {
            return Err(NetdError::NoDevice("interface has no shared quota"));
        }
        let mut cmd = format!(
            "*filter\n\
             -D {LOCAL_INPUT} -i {iface} -j {LOCAL_COSTLY_SHARED}\n\
             -D {LOCAL_OUTPUT} -o {iface} -j {LOCAL_COSTLY_SHARED}\n\
             -D {LOCAL_FORWARD} -i {iface} -j {LOCAL_COSTLY_SHARED}\n\
             -D {LOCAL_FORWARD} -o {iface} -j {LOCAL_COSTLY_SHARED}\n"
        );
        if guard.shared_quota_ifaces.len() == 1 {
            let _ = writeln!(
                cmd,
                "-D {LOCAL_COSTLY_SHARED} -m quota2 ! --quota {} --name {SHARED_QUOTA_NAME} -j REJECT",
                guard.shared_quota_bytes
            );
        }
        cmd.push_str("COMMIT\n");

        ipt.execute_no_output(IptablesTarget::V4V6, &cmd)
            .map_err(|_| NetdError::RemoteIo("failed to remove shared quota"))?;
        guard.shared_quota_ifaces.remove(iface);
        if guard.shared_quota_ifaces.is_empty() {
            guard.shared_quota_bytes = 0;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Per-interface quota (bw_costly_<iface>)
    // -----------------------------------------------------------------------

    pub fn set_interface_quota(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        iface: &str,
        max_bytes: i64,
    ) -> NetdResult<()> {
        if !is_iface_name(iface.as_bytes()) {
            return Err(NetdError::InvalidArgument("invalid interface name"));
        }
        if max_bytes == 0 {
            return Err(NetdError::OutOfRange("interface quota bytes must be non-zero"));
        }
        if max_bytes == -1 {
            return self.remove_interface_quota(ipt, iface);
        }

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(info) = guard.quota_ifaces.get_mut(iface) {
            if let Err(e) = self.update_quota(iface, max_bytes) {
                let _ = Self::remove_interface_quota_locked(&mut guard, ipt, iface);
                return Err(e);
            }
            info.quota = max_bytes;
            return Ok(());
        }

        let chain = format!("bw_costly_{iface}");
        let insert_pos = if guard.global_alert_bytes != 0 { 2 } else { 1 };
        let cmd = format!(
            "*filter\n\
             :{chain} -\n\
             -A {chain} -j {LOCAL_PENALTY_BOX}\n\
             -I {LOCAL_INPUT} {insert_pos} -i {iface} -j {chain}\n\
             -I {LOCAL_OUTPUT} {insert_pos} -o {iface} -j {chain}\n\
             -A {LOCAL_FORWARD} -i {iface} -j {chain}\n\
             -A {LOCAL_FORWARD} -o {iface} -j {chain}\n\
             -A {chain} -m quota2 ! --quota {max_bytes} --name {iface} -j REJECT\n\
             COMMIT\n"
        );
        if ipt.execute_no_output(IptablesTarget::V4V6, &cmd).is_err() {
            let _ = Self::remove_interface_quota_locked(&mut guard, ipt, iface);
            return Err(NetdError::RemoteIo("failed to set interface quota rule"));
        }

        guard.quota_ifaces.insert(
            iface.to_string(),
            QuotaInfo {
                quota: max_bytes,
                alert: 0,
            },
        );
        Ok(())
    }

    pub fn get_interface_quota(&self, iface: &str) -> NetdResult<i64> {
        self.read_quota(iface)
    }

    pub fn remove_interface_quota(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        iface: &str,
    ) -> NetdResult<()> {
        if !is_iface_name(iface.as_bytes()) {
            return Err(NetdError::InvalidArgument("invalid interface name"));
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::remove_interface_quota_locked(&mut guard, ipt, iface)
    }

    fn remove_interface_quota_locked(
        guard: &mut BandwidthState,
        ipt: &dyn IptablesRestoreExecutor,
        iface: &str,
    ) -> NetdResult<()> {
        if !guard.quota_ifaces.contains_key(iface) {
            return Err(NetdError::NoDevice("no quota set for interface"));
        }
        let chain = format!("bw_costly_{iface}");
        let cmd = format!(
            "*filter\n\
             -D {LOCAL_INPUT} -i {iface} -j {chain}\n\
             -D {LOCAL_OUTPUT} -o {iface} -j {chain}\n\
             -D {LOCAL_FORWARD} -i {iface} -j {chain}\n\
             -D {LOCAL_FORWARD} -o {iface} -j {chain}\n\
             -F {chain}\n\
             -X {chain}\n\
             COMMIT\n"
        );
        ipt.execute_no_output(IptablesTarget::V4V6, &cmd)
            .map_err(|_| NetdError::RemoteIo("failed to remove interface quota"))?;
        guard.quota_ifaces.remove(iface);
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Global & per-interface alerts
    // -----------------------------------------------------------------------

    fn run_iptables_alert_cmd(
        ipt: &dyn IptablesRestoreExecutor,
        op: IptOp,
        alert_name: &str,
        bytes: i64,
    ) -> NetdResult<()> {
        let cmd = format!(
            "*filter\n\
             {} {LOCAL_GLOBAL_ALERT} -m quota2 ! --quota {bytes} --name {alert_name}\n\
             COMMIT\n",
            op.as_str()
        );
        ipt.execute_no_output(IptablesTarget::V4V6, &cmd)
            .map_err(|_| NetdError::RemoteIo("failed to update global alert rule"))
    }

    pub fn set_global_alert(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        bytes: i64,
    ) -> NetdResult<()> {
        if bytes == 0 {
            return Err(NetdError::OutOfRange("global alert bytes must be non-zero"));
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.global_alert_bytes != 0 {
            self.update_quota(ALERT_GLOBAL_NAME, bytes)?;
        } else {
            Self::run_iptables_alert_cmd(ipt, IptOp::Insert, ALERT_GLOBAL_NAME, bytes)?;
        }
        guard.global_alert_bytes = bytes;
        Ok(())
    }

    pub fn remove_global_alert(&self, ipt: &dyn IptablesRestoreExecutor) -> NetdResult<()> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.global_alert_bytes == 0 {
            return Err(NetdError::NotFound("no prior global alert set"));
        }
        let prev = guard.global_alert_bytes;
        let res = Self::run_iptables_alert_cmd(ipt, IptOp::Delete, ALERT_GLOBAL_NAME, prev);
        guard.global_alert_bytes = 0;
        res
    }

    pub fn set_interface_alert(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        iface: &str,
        bytes: i64,
    ) -> NetdResult<()> {
        if !is_iface_name(iface.as_bytes()) {
            return Err(NetdError::InvalidArgument("invalid interface name"));
        }
        if bytes == 0 {
            return Err(NetdError::OutOfRange("interface alert bytes must be non-zero"));
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let current_alert = guard
            .quota_ifaces
            .get(iface)
            .ok_or(NetdError::NotFound("must set interface quota before alert"))?
            .alert;

        let alert_name = format!("{iface}Alert");
        let chain_name = format!("bw_costly_{iface}");
        if current_alert != 0 {
            self.update_quota(&alert_name, bytes)?;
        } else {
            let cmd = format!(
                "*filter\n\
                 -A {chain_name} -m quota2 ! --quota {bytes} --name {alert_name}\n\
                 COMMIT\n"
            );
            ipt.execute_no_output(IptablesTarget::V4V6, &cmd)
                .map_err(|_| NetdError::RemoteIo("failed to set interface alert"))?;
        }
        if let Some(info) = guard.quota_ifaces.get_mut(iface) {
            info.alert = bytes;
        }
        Ok(())
    }

    pub fn remove_interface_alert(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        iface: &str,
    ) -> NetdResult<()> {
        if !is_iface_name(iface.as_bytes()) {
            return Err(NetdError::InvalidArgument("invalid interface name"));
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let prev_alert = guard
            .quota_ifaces
            .get(iface)
            .ok_or(NetdError::NotFound("no prior quota for interface"))?
            .alert;
        if prev_alert == 0 {
            return Err(NetdError::NotFound("no prior alert set for interface"));
        }

        let alert_name = format!("{iface}Alert");
        let chain_name = format!("bw_costly_{iface}");
        let cmd = format!(
            "*filter\n\
             -D {chain_name} -m quota2 ! --quota {prev_alert} --name {alert_name}\n\
             COMMIT\n"
        );
        ipt.execute_no_output(IptablesTarget::V4V6, &cmd)
            .map_err(|_| NetdError::RemoteIo("failed to remove interface alert"))?;
        if let Some(info) = guard.quota_ifaces.get_mut(iface) {
            info.alert = 0;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // App denylist (bw_penalty_box) & allowlist (bw_happy_box)
    // -----------------------------------------------------------------------

    /// Adds UIDs to the `bw_penalty_box` denylist chain.
    pub fn add_naughty_apps(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        app_uids: &[u32],
    ) -> NetdResult<()> {
        self.modify_app_uids(ipt, app_uids, LOCAL_PENALTY_BOX, IptOp::Insert, IptJumpOp::Reject)
    }

    /// Removes UIDs from the `bw_penalty_box` denylist chain.
    pub fn remove_naughty_apps(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        app_uids: &[u32],
    ) -> NetdResult<()> {
        self.modify_app_uids(ipt, app_uids, LOCAL_PENALTY_BOX, IptOp::Delete, IptJumpOp::Reject)
    }

    /// Adds UIDs to the `bw_happy_box` allowlist chain.
    pub fn add_nice_apps(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        app_uids: &[u32],
    ) -> NetdResult<()> {
        self.modify_app_uids(ipt, app_uids, LOCAL_HAPPY_BOX, IptOp::Insert, IptJumpOp::Return)
    }

    /// Removes UIDs from the `bw_happy_box` allowlist chain.
    pub fn remove_nice_apps(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        app_uids: &[u32],
    ) -> NetdResult<()> {
        self.modify_app_uids(ipt, app_uids, LOCAL_HAPPY_BOX, IptOp::Delete, IptJumpOp::Return)
    }

    fn modify_app_uids(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        app_uids: &[u32],
        chain: &str,
        op: IptOp,
        jump: IptJumpOp,
    ) -> NetdResult<()> {
        if app_uids.is_empty() {
            return Ok(());
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut cmd = String::with_capacity(64 + app_uids.len() * 48);
        cmd.push_str("*filter\n");
        let mut any = false;

        let tracked = if chain == LOCAL_PENALTY_BOX {
            &mut guard.naughty_uids
        } else {
            &mut guard.nice_uids
        };

        let mut pending_updates = Vec::with_capacity(app_uids.len());
        for &uid in app_uids {
            let should_emit = match op {
                IptOp::Insert => !tracked.contains(&uid),
                IptOp::Delete => tracked.contains(&uid),
            };
            if should_emit {
                let _ = writeln!(
                    cmd,
                    "{} {chain} -m owner --uid-owner {uid}{}",
                    op.as_str(),
                    jump.as_str()
                );
                pending_updates.push(uid);
                any = true;
            }
        }
        if !any {
            return Ok(());
        }
        cmd.push_str("COMMIT\n");

        ipt.execute_no_output(IptablesTarget::V4V6, &cmd)
            .map_err(|_| NetdError::RemoteIo("BandwidthController::modify_app_uids failed"))?;

        for uid in pending_updates {
            match op {
                IptOp::Insert => {
                    tracked.insert(uid);
                }
                IptOp::Delete => {
                    tracked.remove(&uid);
                }
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Tether stats parsing (matching iptables -nvx -L <chain> paired format)
    // -----------------------------------------------------------------------

    /// Parses paired `iptables -nvx -L <chain>` output into [`TetherStats`] entries.
    ///
    /// Expected format (2 header lines followed by TX/RX rule pairs):
    /// ```text
    /// Chain tetherctrl_FORWARD (1 references)
    ///  pkts bytes target prot opt in out source destination
    ///    26  2373 RETURN all  --  wlan0 rmnet0 0.0.0.0/0 0.0.0.0/0
    ///    18  1900 RETURN all  --  rmnet0 wlan0 0.0.0.0/0 0.0.0.0/0
    /// ```
    pub fn parse_tether_stats(output: &str) -> NetdResult<Vec<TetherStats>> {
        let mut results: Vec<TetherStats> = Vec::new();
        Self::accumulate_tether_stats(&mut results, output)?;
        Ok(results)
    }

    /// Queries both V4 and V6 `iptables -nvx -L <chain>` and aggregates paired tether stats.
    pub fn get_tether_stats(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        chain: &str,
    ) -> NetdResult<Vec<TetherStats>> {
        let cmd = format!("*filter\n-nvx -L {chain}\nCOMMIT\n");
        let mut results = Vec::new();
        for target in [IptablesTarget::V4, IptablesTarget::V6] {
            let mut out = String::new();
            ipt.execute(target, &cmd, Some(&mut out))?;
            Self::accumulate_tether_stats(&mut results, &out)?;
        }
        Ok(results)
    }

    fn accumulate_tether_stats(stats_list: &mut Vec<TetherStats>, output: &str) -> NetdResult<()> {
        let mut header_lines = 0usize;
        let mut pending: Option<TetherStats> = None;

        for raw_line in output.lines() {
            let line = raw_line.trim();
            if header_lines < 2 {
                if header_lines == 0 && !line.starts_with("Chain ") {
                    return Err(NetdError::RemoteIo("unexpected tether stats chain header"));
                }
                header_lines += 1;
                continue;
            }
            if line.is_empty() {
                continue;
            }

            // IPv4 has `opt` column ("--"): pkts bytes target prot opt in out src dst
            // IPv6 omits `opt` column:      pkts bytes target prot in out src dst
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 8 {
                return Err(NetdError::RemoteIo("malformed tether stats line"));
            }

            let packets = cols[0]
                .parse::<i64>()
                .map_err(|_| NetdError::RemoteIo("invalid packet count in tether stats"))?;
            let bytes = cols[1]
                .parse::<i64>()
                .map_err(|_| NetdError::RemoteIo("invalid byte count in tether stats"))?;

            let (iface0, iface1) = if cols[4] == "--" {
                if cols.len() < 9 {
                    return Err(NetdError::RemoteIo("malformed IPv4 tether stats line"));
                }
                (cols[5], cols[6])
            } else {
                (cols[4], cols[5])
            };

            match pending.take() {
                None => {
                    pending = Some(TetherStats {
                        int_iface: iface0.to_string(),
                        ext_iface: iface1.to_string(),
                        tx_packets: packets,
                        tx_bytes: bytes,
                        rx_packets: -1,
                        rx_bytes: -1,
                    });
                }
                Some(mut cur) => {
                    if cur.int_iface == iface1 && cur.ext_iface == iface0 {
                        cur.rx_packets = packets;
                        cur.rx_bytes = bytes;
                        if let Some(existing) = stats_list
                            .iter_mut()
                            .find(|s| s.int_iface == cur.int_iface && s.ext_iface == cur.ext_iface)
                        {
                            existing.rx_bytes += cur.rx_bytes;
                            existing.rx_packets += cur.rx_packets;
                            existing.tx_bytes += cur.tx_bytes;
                            existing.tx_packets += cur.tx_packets;
                        } else {
                            stats_list.push(cur);
                        }
                    } else {
                        return Err(NetdError::RemoteIo(
                            "mismatched TX/RX interface pair in tether stats",
                        ));
                    }
                }
            }
        }

        if pending.is_some() {
            return Err(NetdError::RemoteIo("unpaired tether stats entry"));
        }
        Ok(())
    }
}

impl Default for BandwidthController {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    struct MockIpt {
        cmds: StdMutex<Vec<(IptablesTarget, String)>>,
        next_out: StdMutex<String>,
    }
    impl MockIpt {
        fn new() -> Self {
            Self {
                cmds: StdMutex::new(Vec::new()),
                next_out: StdMutex::new(String::new()),
            }
        }
    }
    impl IptablesRestoreExecutor for MockIpt {
        fn execute(
            &self,
            target: IptablesTarget,
            command: &str,
            output: Option<&mut String>,
        ) -> NetdResult<()> {
            self.cmds.lock().unwrap().push((target, command.to_string()));
            if let Some(out) = output {
                *out = self.next_out.lock().unwrap().clone();
            }
            Ok(())
        }
    }

    #[test]
    fn basic_accounting_contains_all_four_pinned_bpf_paths() {
        let cmd = BandwidthController::build_basic_accounting_commands();
        assert!(cmd.contains(XT_BPF_ALLOWLIST_PROG_PATH));
        assert!(cmd.contains(XT_BPF_DENYLIST_PROG_PATH));
        assert!(cmd.contains(XT_BPF_EGRESS_PROG_PATH));
        assert!(cmd.contains(XT_BPF_INGRESS_PROG_PATH));
        assert!(cmd.contains("0xdeadc1a7"));
        assert!(cmd.contains("0x100000/0x100000"));
    }

    #[test]
    fn parse_tether_stats_v4_and_v6() {
        let v4 = "\
Chain tetherctrl_FORWARD (1 references)
 pkts bytes target prot opt in out source destination
   26  2373 RETURN all  --  wlan0 rmnet0 0.0.0.0/0 0.0.0.0/0
   18  1900 RETURN all  --  rmnet0 wlan0 0.0.0.0/0 0.0.0.0/0
";
        let v6 = "\
Chain tetherctrl_FORWARD (1 references)
 pkts bytes target prot in out source destination
    4   400 RETURN all  wlan0 rmnet0 ::/0 ::/0
    2   200 RETURN all  rmnet0 wlan0 ::/0 ::/0
";
        let mut stats = BandwidthController::parse_tether_stats(v4).unwrap();
        BandwidthController::accumulate_tether_stats(&mut stats, v6).unwrap();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].int_iface, "wlan0");
        assert_eq!(stats[0].ext_iface, "rmnet0");
        assert_eq!(stats[0].tx_packets, 30);
        assert_eq!(stats[0].tx_bytes, 2773);
        assert_eq!(stats[0].rx_packets, 20);
        assert_eq!(stats[0].rx_bytes, 2100);
    }

    #[test]
    fn data_saver_adds_icmpv6_only_when_enabled() {
        let ipt = MockIpt::new();
        let bw = BandwidthController::new();
        bw.enable_data_saver(&ipt, true).unwrap();
        let cmds = ipt.cmds.lock().unwrap();
        assert_eq!(cmds.len(), 2);
        assert!(!cmds[0].1.contains("icmpv6"));
        assert!(cmds[1].1.contains("icmpv6-type packet-too-big"));
        assert!(cmds[1].1.contains("-A bw_data_saver -j REJECT"));
    }
}
