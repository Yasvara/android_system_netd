// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Pure Rust `IdletimerController` managing `idletimer_raw_PREROUTING` and
//! `idletimer_mangle_POSTROUTING` rules for interface radio-idle notifications.

#![allow(dead_code)]

use std::sync::Mutex;

use crate::constants::{IptablesTarget, NetdError, NetdResult};
use crate::iface_simd::{is_iface_name, is_valid_iptables_str};
use crate::iptables_restore::IptablesRestoreExecutor;

pub const LOCAL_RAW_PREROUTING: &str = "idletimer_raw_PREROUTING";
pub const LOCAL_MANGLE_POSTROUTING: &str = "idletimer_mangle_POSTROUTING";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IptOp {
    Add,
    Delete,
}

/// Manages `xt_IDLETIMER` rules across `raw/PREROUTING` and `mangle/POSTROUTING`.
pub struct IdletimerController {
    lock: Mutex<()>,
}

impl IdletimerController {
    pub fn new() -> Self {
        Self {
            lock: Mutex::new(()),
        }
    }

    /// Hook setup is a no-op because `init_child_chains` already hooks
    /// `idletimer_raw_PREROUTING` and `idletimer_mangle_POSTROUTING`.
    #[inline]
    pub fn setup_iptables_hooks(&self) -> bool {
        true
    }

    /// Adds an `IDLETIMER` rule pair (ingress in `*raw`, egress in `*mangle`) for `iface`.
    pub fn add_interface_idletimer(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        iface: &str,
        timeout: u32,
        class_label: &str,
    ) -> NetdResult<()> {
        self.modify_interface_idletimer(ipt, IptOp::Add, iface, timeout, class_label)
    }

    /// Removes a previously added `IDLETIMER` rule pair for `iface`.
    /// `timeout` and `class_label` must match the values passed to `add_interface_idletimer`.
    pub fn remove_interface_idletimer(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        iface: &str,
        timeout: u32,
        class_label: &str,
    ) -> NetdResult<()> {
        self.modify_interface_idletimer(ipt, IptOp::Delete, iface, timeout, class_label)
    }

    fn modify_interface_idletimer(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        op: IptOp,
        iface: &str,
        timeout: u32,
        class_label: &str,
    ) -> NetdResult<()> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());

        if !is_iface_name(iface.as_bytes()) {
            return Err(NetdError::NotFound("invalid interface name"));
        }
        if !is_valid_iptables_str(class_label.as_bytes()) {
            return Err(NetdError::InvalidArgument("invalid idletimer class label"));
        }

        let add_remove = match op {
            IptOp::Add => "-A",
            IptOp::Delete => "-D",
        };
        let cmd = format!(
            "*raw\n\
             {add_remove} {LOCAL_RAW_PREROUTING} -i {iface} -j IDLETIMER --timeout {timeout} --label {class_label} --send_nl_msg\n\
             COMMIT\n\
             *mangle\n\
             {add_remove} {LOCAL_MANGLE_POSTROUTING} -o {iface} -j IDLETIMER --timeout {timeout} --label {class_label} --send_nl_msg\n\
             COMMIT\n"
        );

        ipt.execute_no_output(IptablesTarget::V4V6, &cmd)
            .map_err(|_| NetdError::RemoteIo("IdletimerController iptables update failed"))
    }
}

impl Default for IdletimerController {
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
    fn add_and_remove_idletimer_rules() {
        let ipt = MockIpt(StdMutex::new(Vec::new()));
        let ctrl = IdletimerController::new();
        assert!(ctrl.setup_iptables_hooks());

        ctrl.add_interface_idletimer(&ipt, "wlan0", 15, "1")
            .unwrap();
        ctrl.remove_interface_idletimer(&ipt, "wlan0", 15, "1")
            .unwrap();

        let cmds = ipt.0.lock().unwrap();
        assert_eq!(cmds.len(), 2);
        assert!(cmds[0]
            .1
            .contains("-A idletimer_raw_PREROUTING -i wlan0 -j IDLETIMER --timeout 15 --label 1 --send_nl_msg"));
        assert!(cmds[0]
            .1
            .contains("-A idletimer_mangle_POSTROUTING -o wlan0 -j IDLETIMER --timeout 15 --label 1 --send_nl_msg"));
        assert!(cmds[1]
            .1
            .contains("-D idletimer_raw_PREROUTING -i wlan0 -j IDLETIMER --timeout 15 --label 1 --send_nl_msg"));
    }

    #[test]
    fn rejects_invalid_iface_or_label() {
        let ipt = MockIpt(StdMutex::new(Vec::new()));
        let ctrl = IdletimerController::new();
        assert!(ctrl
            .add_interface_idletimer(&ipt, "../bad", 5, "1")
            .is_err());
        assert!(ctrl
            .add_interface_idletimer(&ipt, "wlan0", 5, "bad label")
            .is_err());
    }
}
