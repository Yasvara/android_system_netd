// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Pure Rust `FirewallController` implementing AOSP `netd` firewall chains
//! (`fw_INPUT`, `fw_OUTPUT`, `fw_FORWARD`, `fw_dozable`, `fw_standby`,
//! `fw_powersave`, `fw_restricted`, `fw_low_power_standby`, `fw_oem_deny_1..3`)
//! with an in-memory UID/chain state mirror for fast `is_uid_allowed` queries
//! (e.g. `evaluate_domain_name`).

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Mutex;

use crate::constants::{
    ChildChain, FirewallRule, FirewallType, IptablesTarget, NetdError, NetdResult, AID_APP_START,
};
use crate::iface_simd::{is_iface_name, is_valid_iptables_str};
use crate::iptables_restore::IptablesRestoreExecutor;

// ---------------------------------------------------------------------------
// Chain & ICMPv6 constants
// ---------------------------------------------------------------------------

pub const TABLE: &str = "filter";

pub const LOCAL_INPUT: &str = "fw_INPUT";
pub const LOCAL_OUTPUT: &str = "fw_OUTPUT";
pub const LOCAL_FORWARD: &str = "fw_FORWARD";

pub const LOCAL_DOZABLE: &str = "fw_dozable";
pub const LOCAL_STANDBY: &str = "fw_standby";
pub const LOCAL_POWERSAVE: &str = "fw_powersave";
pub const LOCAL_RESTRICTED: &str = "fw_restricted";
pub const LOCAL_LOW_POWER_STANDBY: &str = "fw_low_power_standby";
pub const LOCAL_BACKGROUND: &str = "fw_background";
pub const LOCAL_OEM_DENY_1: &str = "fw_oem_deny_1";
pub const LOCAL_OEM_DENY_2: &str = "fw_oem_deny_2";
pub const LOCAL_OEM_DENY_3: &str = "fw_oem_deny_3";

/// ICMPv6 types required for IPv6 connectivity (b/23158230).
pub const ICMPV6_TYPES: &[&str] = &[
    "packet-too-big",
    "router-solicitation",
    "router-advertisement",
    "neighbour-solicitation",
    "neighbour-advertisement",
    "redirect",
];

/// Maximum UID exempt from allowlist chains (all system UIDs `< AID_APP_START`, i.e. `0..=9999`).
const MAX_SYSTEM_UID: u32 = AID_APP_START - 1;

// ---------------------------------------------------------------------------
// Internal state
// ---------------------------------------------------------------------------

struct FirewallState {
    firewall_type: FirewallType,
    iface_rules: BTreeSet<String>,
    enabled_chains: BTreeSet<ChildChain>,
    uid_rules: BTreeMap<ChildChain, BTreeMap<u32, FirewallRule>>,
}

impl FirewallState {
    fn new() -> Self {
        Self {
            // If no rules are set, default to DENYLIST mode (matching FirewallController.cpp).
            firewall_type: FirewallType::Denylist,
            iface_rules: BTreeSet::new(),
            enabled_chains: BTreeSet::new(),
            uid_rules: BTreeMap::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// FirewallController
// ---------------------------------------------------------------------------

pub struct FirewallController {
    state: Mutex<FirewallState>,
}

impl FirewallController {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(FirewallState::new()),
        }
    }

    /// Initializes `fw_INPUT`, `fw_OUTPUT`, `fw_FORWARD`, and all child chains.
    pub fn setup_iptables_hooks(&self, ipt: &dyn IptablesRestoreExecutor) -> NetdResult<()> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::flush_rules_unlocked(ipt)?;
        Self::create_child_chains_unlocked(ipt)?;
        guard.enabled_chains.clear();
        guard.uid_rules.clear();
        Ok(())
    }

    /// Resets the firewall to `ALLOWLIST` with cleared interface and UID rules.
    pub fn reset_firewall(&self, ipt: &dyn IptablesRestoreExecutor) -> NetdResult<()> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::reset_firewall_locked(&mut guard, ipt)
    }

    fn reset_firewall_locked(
        guard: &mut FirewallState,
        ipt: &dyn IptablesRestoreExecutor,
    ) -> NetdResult<()> {
        guard.firewall_type = FirewallType::Allowlist;
        guard.iface_rules.clear();
        guard.enabled_chains.clear();
        guard.uid_rules.clear();
        Self::flush_rules_unlocked(ipt)
    }

    fn flush_rules_unlocked(ipt: &dyn IptablesRestoreExecutor) -> NetdResult<()> {
        let cmd = format!(
            "*filter\n\
             :{LOCAL_INPUT} -\n\
             :{LOCAL_OUTPUT} -\n\
             :{LOCAL_FORWARD} -\n\
             -6 -A {LOCAL_OUTPUT} ! -o lo -s ::1 -j DROP\n\
             COMMIT\n"
        );
        ipt.execute_no_output(IptablesTarget::V4V6, &cmd)
            .map_err(|_| NetdError::RemoteIo("FirewallController::flush_rules failed"))
    }

    fn create_child_chains_unlocked(ipt: &dyn IptablesRestoreExecutor) -> NetdResult<()> {
        let mut cmd = String::from("*filter\n");
        for &chain in ChildChain::ALL_NAMED {
            if let Some(name) = chain.chain_name() {
                let _ = writeln!(cmd, ":{name} -");
            }
        }
        cmd.push_str("COMMIT\n");
        ipt.execute_no_output(IptablesTarget::V4V6, &cmd)
            .map_err(|_| NetdError::RemoteIo("FirewallController::create_child_chains failed"))
    }

    /// Switches global firewall mode between `Allowlist` and `Denylist`.
    pub fn set_firewall_type(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        ftype: FirewallType,
    ) -> NetdResult<()> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.firewall_type == ftype {
            return Ok(());
        }

        Self::reset_firewall_locked(&mut guard, ipt)?;

        if ftype == FirewallType::Allowlist {
            let cmd = format!(
                "*filter\n\
                 -A {LOCAL_INPUT} -j DROP\n\
                 -A {LOCAL_OUTPUT} -j REJECT\n\
                 -A {LOCAL_FORWARD} -j REJECT\n\
                 COMMIT\n"
            );
            ipt.execute_no_output(IptablesTarget::V4V6, &cmd)
                .map_err(|_| NetdError::RemoteIo("FirewallController::set_firewall_type failed"))?;
        }

        guard.firewall_type = ftype;
        Ok(())
    }

    /// Returns the current global [`FirewallType`].
    pub fn firewall_type(&self) -> FirewallType {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.firewall_type
    }

    /// Enables or disables a named firewall child chain (`fw_dozable`, `fw_standby`,
    /// `fw_powersave`, `fw_restricted`, `fw_low_power_standby`, `fw_oem_deny_1..3`).
    pub fn enable_child_chains(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        chain: ChildChain,
        enable: bool,
    ) -> NetdResult<()> {
        let chain_name = chain
            .chain_name()
            .ok_or(NetdError::InvalidArgument("cannot enable ChildChain::None"))?;

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let currently_enabled = guard.enabled_chains.contains(&chain);
        if currently_enabled == enable {
            return Ok(());
        }

        let op = if enable { "-A" } else { "-D" };
        let cmd = format!(
            "*filter\n\
             {op} {LOCAL_INPUT} -j {chain_name}\n\
             {op} {LOCAL_OUTPUT} -j {chain_name}\n\
             COMMIT\n"
        );
        ipt.execute_no_output(IptablesTarget::V4V6, &cmd)
            .map_err(|_| NetdError::RemoteIo("FirewallController::enable_child_chains failed"))?;

        if enable {
            guard.enabled_chains.insert(chain);
        } else {
            guard.enabled_chains.remove(&chain);
        }
        Ok(())
    }

    /// Allows or denies traffic on `iface` (only supported in `Allowlist` mode).
    pub fn set_interface_rule(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        iface: &str,
        rule: FirewallRule,
    ) -> NetdResult<()> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.firewall_type == FirewallType::Denylist {
            return Err(NetdError::InvalidArgument(
                "set_interface_rule unsupported in DENYLIST mode",
            ));
        }
        if !is_iface_name(iface.as_bytes()) {
            return Err(NetdError::NotFound("invalid interface name"));
        }

        // Only emit -I / -D when state changes to avoid iptables-restore "no such rule" exits.
        let op = match (rule, guard.iface_rules.contains(iface)) {
            (FirewallRule::Allow, false) => "-I",
            (FirewallRule::Deny, true) => "-D",
            _ => return Ok(()),
        };

        let cmd = format!(
            "*filter\n\
             {op} {LOCAL_INPUT} -i {iface} -j RETURN\n\
             {op} {LOCAL_OUTPUT} -o {iface} -j RETURN\n\
             COMMIT\n"
        );
        ipt.execute_no_output(IptablesTarget::V4V6, &cmd)
            .map_err(|_| NetdError::RemoteIo("FirewallController::set_interface_rule failed"))?;

        if rule == FirewallRule::Allow {
            guard.iface_rules.insert(iface.to_string());
        } else {
            guard.iface_rules.remove(iface);
        }
        Ok(())
    }

    /// Sets a per-UID firewall rule on `chain` (global `fw_INPUT`/`fw_OUTPUT` when
    /// `ChildChain::None`, or the corresponding child chain) and mirrors it in memory.
    pub fn set_uid_rule(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        chain: ChildChain,
        uid: u32,
        rule: FirewallRule,
    ) -> NetdResult<()> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let is_allowlist = match chain {
            ChildChain::None => guard.firewall_type == FirewallType::Allowlist,
            c => c.is_allowlist(),
        };

        let existing = guard
            .uid_rules
            .get(&chain)
            .and_then(|m| m.get(&uid))
            .copied();

        // Determine whether this rule adds or removes an explicit iptables entry.
        let is_exception = (is_allowlist && rule == FirewallRule::Allow)
            || (!is_allowlist && rule == FirewallRule::Deny);
        let was_exception = match existing {
            Some(prev) => {
                (is_allowlist && prev == FirewallRule::Allow)
                    || (!is_allowlist && prev == FirewallRule::Deny)
            }
            None => false,
        };

        if is_exception == was_exception {
            // Update mirror if needed, skip redundant iptables call.
            if is_exception {
                guard.uid_rules.entry(chain).or_default().insert(uid, rule);
            } else if let Some(map) = guard.uid_rules.get_mut(&chain) {
                map.remove(&uid);
            }
            return Ok(());
        }

        let op = if is_exception { "-I" } else { "-D" };
        let target_jump = if is_allowlist { "RETURN" } else { "DROP" };

        let cmd = match chain.chain_name() {
            Some(cname) => format!(
                "*filter\n\
                 {op} {cname} -m owner --uid-owner {uid} -j {target_jump}\n\
                 COMMIT\n"
            ),
            None => {
                let out_jump = if is_allowlist { "RETURN" } else { "REJECT" };
                format!(
                    "*filter\n\
                     {op} {LOCAL_INPUT} -m owner --uid-owner {uid} -j {target_jump}\n\
                     {op} {LOCAL_OUTPUT} -m owner --uid-owner {uid} -j {out_jump}\n\
                     COMMIT\n"
                )
            }
        };

        ipt.execute_no_output(IptablesTarget::V4V6, &cmd)
            .map_err(|_| NetdError::RemoteIo("FirewallController::set_uid_rule failed"))?;

        if is_exception {
            guard.uid_rules.entry(chain).or_default().insert(uid, rule);
        } else if let Some(map) = guard.uid_rules.get_mut(&chain) {
            map.remove(&uid);
        }
        Ok(())
    }

    /// Atomically replaces all UID rules in `chain_name` across IPv4 and IPv6 and
    /// synchronizes the in-memory state mirror when `chain_name` matches a known [`ChildChain`].
    pub fn replace_uid_chain(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        chain_name: &str,
        is_allowlist: bool,
        uids: &[u32],
    ) -> NetdResult<()> {
        if !is_valid_iptables_str(chain_name.as_bytes()) {
            return Err(NetdError::InvalidArgument("invalid firewall chain name"));
        }

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cmd_v4 = Self::build_replace_chain_cmd(IptablesTarget::V4, chain_name, is_allowlist, uids);
        let cmd_v6 = Self::build_replace_chain_cmd(IptablesTarget::V6, chain_name, is_allowlist, uids);

        ipt.execute_no_output(IptablesTarget::V4, &cmd_v4)
            .map_err(|_| NetdError::RemoteIo("FirewallController::replace_uid_chain v4 failed"))?;
        ipt.execute_no_output(IptablesTarget::V6, &cmd_v6)
            .map_err(|_| NetdError::RemoteIo("FirewallController::replace_uid_chain v6 failed"))?;

        if let Some(child) = ChildChain::from_chain_name(chain_name) {
            let entry = guard.uid_rules.entry(child).or_default();
            entry.clear();
            let rule = if is_allowlist {
                FirewallRule::Allow
            } else {
                FirewallRule::Deny
            };
            for &uid in uids {
                entry.insert(uid, rule);
            }
        }
        Ok(())
    }

    fn build_replace_chain_cmd(
        target: IptablesTarget,
        chain_name: &str,
        is_allowlist: bool,
        uids: &[u32],
    ) -> String {
        let mut cmd = String::with_capacity(256 + uids.len() * 48);
        let _ = writeln!(cmd, "*filter");
        let _ = writeln!(cmd, ":{chain_name} -");

        if is_allowlist {
            // Allow critical ICMPv6 packets and all system UIDs (< AID_APP_START).
            cmd.push_str(&Self::make_critical_commands(target, chain_name));
            let _ = writeln!(
                cmd,
                "-A {chain_name} -m owner --uid-owner 0-{MAX_SYSTEM_UID} -j RETURN"
            );
            for &uid in uids {
                let _ = writeln!(cmd, "-A {chain_name} -m owner --uid-owner {uid} -j RETURN");
            }
            let _ = writeln!(cmd, "-A {chain_name} -j DROP");
        } else {
            for &uid in uids {
                let _ = writeln!(cmd, "-A {chain_name} -m owner --uid-owner {uid} -j DROP");
            }
        }

        cmd.push_str("COMMIT\n");
        cmd
    }

    /// Evaluates whether `uid` is currently permitted network access according to the
    /// in-memory firewall state mirror (used by DNS `evaluate_domain_name` checks).
    ///
    /// - System UIDs (`< AID_APP_START`) are always allowed.
    /// - Checks global firewall mode (`Allowlist` vs `Denylist`) on `ChildChain::None`.
    /// - Checks every currently enabled child chain (`fw_dozable`, `fw_standby`,
    ///   `fw_powersave`, `fw_restricted`, `fw_low_power_standby`, `fw_oem_deny_1..3`).
    pub fn is_uid_allowed(&self, uid: u32) -> bool {
        if uid < AID_APP_START {
            return true;
        }
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());

        // 1. Global firewall rule check
        let global_rule = guard
            .uid_rules
            .get(&ChildChain::None)
            .and_then(|m| m.get(&uid))
            .copied();
        match guard.firewall_type {
            FirewallType::Allowlist => {
                if global_rule != Some(FirewallRule::Allow) {
                    return false;
                }
            }
            FirewallType::Denylist => {
                if global_rule == Some(FirewallRule::Deny) {
                    return false;
                }
            }
        }

        // 2. Enabled child chains check
        for &chain in &guard.enabled_chains {
            let rule = guard
                .uid_rules
                .get(&chain)
                .and_then(|m| m.get(&uid))
                .copied();
            if chain.is_allowlist() {
                if rule != Some(FirewallRule::Allow) {
                    return false;
                }
            } else if rule == Some(FirewallRule::Deny) {
                return false;
            }
        }

        true
    }

    /// Generates critical ICMPv6 RETURN rules for IPv6 chains (`FirewallController::makeCriticalCommands`).
    pub fn make_critical_commands(target: IptablesTarget, chain_name: &str) -> String {
        let mut commands = String::new();
        if target == IptablesTarget::V6 {
            for &icmp_type in ICMPV6_TYPES {
                let _ = writeln!(
                    commands,
                    "-A {chain_name} -p icmpv6 --icmpv6-type {icmp_type} -j RETURN"
                );
            }
        }
        commands
    }
}

impl Default for FirewallController {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    struct MockIpt(StdMutex<Vec<(IptablesTarget, String)>>);
    impl IptablesRestoreExecutor for MockIpt {
        fn execute(
            &self,
            target: IptablesTarget,
            command: &str,
            _output: Option<&mut String>,
        ) -> NetdResult<()> {
            self.0.lock().unwrap().push((target, command.to_string()));
            Ok(())
        }
    }

    #[test]
    fn allowlist_and_denylist_mirror_logic() {
        let ipt = MockIpt(StdMutex::new(Vec::new()));
        let fw = FirewallController::new();
        fw.setup_iptables_hooks(&ipt).unwrap();

        // System UID is always allowed even when Dozable is enabled.
        fw.enable_child_chains(&ipt, ChildChain::Dozable, true).unwrap();
        assert!(fw.is_uid_allowed(1000));
        assert!(!fw.is_uid_allowed(10123));

        // Allow 10123 in Dozable -> allowed.
        fw.set_uid_rule(&ipt, ChildChain::Dozable, 10123, FirewallRule::Allow)
            .unwrap();
        assert!(fw.is_uid_allowed(10123));

        // Enable OEM deny chain 1 and deny 10123 -> blocked.
        fw.enable_child_chains(&ipt, ChildChain::OemDeny1, true)
            .unwrap();
        fw.set_uid_rule(&ipt, ChildChain::OemDeny1, 10123, FirewallRule::Deny)
            .unwrap();
        assert!(!fw.is_uid_allowed(10123));

        // Replace fw_oem_deny_1 with empty list -> allowed again.
        fw.replace_uid_chain(&ipt, LOCAL_OEM_DENY_1, false, &[])
            .unwrap();
        assert!(fw.is_uid_allowed(10123));
    }

    #[test]
    fn critical_icmpv6_commands_only_on_v6() {
        assert!(FirewallController::make_critical_commands(IptablesTarget::V4, "fw_dozable").is_empty());
        let v6 = FirewallController::make_critical_commands(IptablesTarget::V6, "fw_dozable");
        assert!(v6.contains("--icmpv6-type packet-too-big -j RETURN"));
        assert!(v6.contains("--icmpv6-type redirect -j RETURN"));
    }
}
