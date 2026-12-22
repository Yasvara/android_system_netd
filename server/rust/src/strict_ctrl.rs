// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Pure Rust `StrictController` for cleartext socket detection and enforcement.
//!
//! Mirrors AOSP `StrictController.cpp` rule-for-rule: installs IPv4 and IPv6
//! TLS/DTLS `u32` match rules in `st_clear_detect`, connmark flags
//! `0x01000000` (accept) and `0x02000000` (reject), `NFLOG --nflog-group 0`
//! reporting in `st_penalty_log`/`st_penalty_reject`, and per-UID penalty chains
//! (`st_clear_caught_<uid>`).

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;

use crate::constants::{
    IptablesTarget, NetdError, NetdResult, CONNMARK_STRICT_RESOLVED_ACCEPT,
    CONNMARK_STRICT_RESOLVED_REJECT,
};
use crate::iptables_restore::IptablesRestoreExecutor;

// ---------------------------------------------------------------------------
// Chain names
// ---------------------------------------------------------------------------

pub const LOCAL_OUTPUT: &str = "st_OUTPUT";
pub const LOCAL_CLEAR_DETECT: &str = "st_clear_detect";
pub const LOCAL_CLEAR_CAUGHT: &str = "st_clear_caught";
pub const LOCAL_PENALTY_LOG: &str = "st_penalty_log";
pub const LOCAL_PENALTY_REJECT: &str = "st_penalty_reject";

// ---------------------------------------------------------------------------
// Exact TLS/DTLS u32 match expressions from StrictController.cpp
// ---------------------------------------------------------------------------

/// IPv4 TCP TLS ClientHello (`0x16 0x03 ... 0x01`).
const U32_V4_TCP_TLS: &str = "0>>22&0x3C@ 12>>26&0x3C@ 0&0xFFFF0000=0x16030000 &&\
0>>22&0x3C@ 12>>26&0x3C@ 4&0x00FF0000=0x00010000";

/// IPv4 UDP DTLS ClientHello (`0x16 0xFE ... 0x01`).
const U32_V4_UDP_DTLS: &str = "0>>22&0x3C@ 8&0xFFFF0000=0x16FE0000 &&\
0>>22&0x3C@ 20&0x00FF0000=0x00010000";

/// IPv6 TCP TLS ClientHello (manual 40-byte IPv6 header offset).
const U32_V6_TCP_TLS: &str = "52>>26&0x3C@ 40&0xFFFF0000=0x16030000 &&\
52>>26&0x3C@ 44&0x00FF0000=0x00010000";

/// IPv6 UDP DTLS ClientHello (manual 40-byte IPv6 header offset).
const U32_V6_UDP_DTLS: &str = "48&0xFFFF0000=0x16FE0000 &&\
60&0x00FF0000=0x00010000";

/// IPv4 TCP non-empty payload check (ignores empty ACK packets).
const U32_V4_TCP_PAYLOAD: &str = "0>>22&0x3C@ 12>>26&0x3C@ 0&0x0=0x0";

/// IPv6 TCP non-empty payload check (ignores empty ACK packets).
const U32_V6_TCP_PAYLOAD: &str = "52>>26&0x3C@ 40&0x0=0x0";

// ---------------------------------------------------------------------------
// StrictPenalty enum (StrictController.h / INetd.aidl PENALTY_POLICY_*)
// ---------------------------------------------------------------------------

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StrictPenalty {
    Invalid = 0,
    Accept = 1,
    Log = 2,
    Reject = 3,
}

impl StrictPenalty {
    #[inline]
    pub const fn from_i32(val: i32) -> Self {
        match val {
            1 => Self::Accept,
            2 => Self::Log,
            3 => Self::Reject,
            _ => Self::Invalid,
        }
    }
}

// ---------------------------------------------------------------------------
// StrictController
// ---------------------------------------------------------------------------

pub struct StrictController {
    uid_penalties: Mutex<BTreeMap<u32, StrictPenalty>>,
}

impl StrictController {
    pub fn new() -> Self {
        Self {
            uid_penalties: Mutex::new(BTreeMap::new()),
        }
    }

    /// Resets all `st_*` chains and installs IPv4 and IPv6 TLS/DTLS detection rules.
    pub fn setup_iptables_hooks(&self, ipt: &dyn IptablesRestoreExecutor) -> NetdResult<()> {
        let _guard = self.uid_penalties.lock().unwrap_or_else(|e| e.into_inner());
        self.reset_chains_unlocked(ipt)?;

        let (v4_cmd, v6_cmd) = Self::build_setup_commands();
        let r4 = ipt.execute_no_output(IptablesTarget::V4, &v4_cmd);
        let r6 = ipt.execute_no_output(IptablesTarget::V6, &v6_cmd);
        if r4.is_err() || r6.is_err() {
            return Err(NetdError::RemoteIo("StrictController::setup_iptables_hooks failed"));
        }
        Ok(())
    }

    /// Flushes all `st_*` chains across V4 and V6.
    pub fn reset_chains(&self, ipt: &dyn IptablesRestoreExecutor) -> NetdResult<()> {
        let mut guard = self.uid_penalties.lock().unwrap_or_else(|e| e.into_inner());
        self.reset_chains_unlocked(ipt)?;
        guard.clear();
        Ok(())
    }

    fn reset_chains_unlocked(&self, ipt: &dyn IptablesRestoreExecutor) -> NetdResult<()> {
        let cmd = format!(
            "*filter\n:{LOCAL_OUTPUT} -\n:{LOCAL_PENALTY_LOG} -\n:{LOCAL_PENALTY_REJECT} -\n:{LOCAL_CLEAR_CAUGHT} -\n:{LOCAL_CLEAR_DETECT} -\nCOMMIT\n"
        );
        ipt.execute_no_output(IptablesTarget::V4V6, &cmd)
            .map_err(|_| NetdError::RemoteIo("StrictController::reset_chains failed"))
    }

    /// Builds the exact V4 and V6 iptables-restore scripts for `setup_iptables_hooks`.
    pub fn build_setup_commands() -> (String, String) {
        let flag_accept = format!("0x{CONNMARK_STRICT_RESOLVED_ACCEPT:x}");
        let flag_reject = format!("0x{CONNMARK_STRICT_RESOLVED_REJECT:x}");
        let test_accept = format!("{flag_accept}/{flag_accept}");
        let test_reject = format!("{flag_reject}/{flag_reject}");

        let mut v4 = String::with_capacity(1024);
        let mut v6 = String::with_capacity(1024);

        let push_both = |v4: &mut String, v6: &mut String, line: &str| {
            v4.push_str(line);
            v4.push('\n');
            v6.push_str(line);
            v6.push('\n');
        };

        push_both(&mut v4, &mut v6, "*filter");

        // Penalty log chain
        push_both(
            &mut v4,
            &mut v6,
            &format!("-A {LOCAL_PENALTY_LOG} -j CONNMARK --or-mark {flag_accept}"),
        );
        push_both(
            &mut v4,
            &mut v6,
            &format!("-A {LOCAL_PENALTY_LOG} -j NFLOG --nflog-group 0"),
        );

        // Penalty reject chain
        push_both(
            &mut v4,
            &mut v6,
            &format!("-A {LOCAL_PENALTY_REJECT} -j CONNMARK --or-mark {flag_reject}"),
        );
        push_both(
            &mut v4,
            &mut v6,
            &format!("-A {LOCAL_PENALTY_REJECT} -j NFLOG --nflog-group 0"),
        );
        push_both(
            &mut v4,
            &mut v6,
            &format!("-A {LOCAL_PENALTY_REJECT} -j REJECT"),
        );

        // Fast-path already resolved connections
        push_both(
            &mut v4,
            &mut v6,
            &format!("-A {LOCAL_CLEAR_DETECT} -m connmark --mark {test_reject} -j REJECT"),
        );
        push_both(
            &mut v4,
            &mut v6,
            &format!("-A {LOCAL_CLEAR_DETECT} -m connmark --mark {test_accept} -j RETURN"),
        );

        // IPv4 TLS / DTLS u32 rules
        let _ = writeln!(
            v4,
            "-A {LOCAL_CLEAR_DETECT} -p tcp -m u32 --u32 \"{U32_V4_TCP_TLS}\" -j CONNMARK --or-mark {flag_accept}"
        );
        let _ = writeln!(
            v4,
            "-A {LOCAL_CLEAR_DETECT} -p udp -m u32 --u32 \"{U32_V4_UDP_DTLS}\" -j CONNMARK --or-mark {flag_accept}"
        );

        // IPv6 TLS / DTLS u32 rules
        let _ = writeln!(
            v6,
            "-A {LOCAL_CLEAR_DETECT} -p tcp -m u32 --u32 \"{U32_V6_TCP_TLS}\" -j CONNMARK --or-mark {flag_accept}"
        );
        let _ = writeln!(
            v6,
            "-A {LOCAL_CLEAR_DETECT} -p udp -m u32 --u32 \"{U32_V6_UDP_DTLS}\" -j CONNMARK --or-mark {flag_accept}"
        );

        // Skip newly classified connections
        push_both(
            &mut v4,
            &mut v6,
            &format!("-A {LOCAL_CLEAR_DETECT} -m connmark --mark {test_accept} -j RETURN"),
        );

        // Unmatched TCP established payload / UDP -> cleartext caught
        let _ = writeln!(
            v4,
            "-A {LOCAL_CLEAR_DETECT} -p tcp -m state --state ESTABLISHED -m u32 --u32 \"{U32_V4_TCP_PAYLOAD}\" -j {LOCAL_CLEAR_CAUGHT}"
        );
        let _ = writeln!(
            v6,
            "-A {LOCAL_CLEAR_DETECT} -p tcp -m state --state ESTABLISHED -m u32 --u32 \"{U32_V6_TCP_PAYLOAD}\" -j {LOCAL_CLEAR_CAUGHT}"
        );
        push_both(
            &mut v4,
            &mut v6,
            &format!("-A {LOCAL_CLEAR_DETECT} -p udp -j {LOCAL_CLEAR_CAUGHT}"),
        );
        push_both(&mut v4, &mut v6, "COMMIT");

        (v4, v6)
    }

    /// Applies or clears the cleartext penalty for `uid`.
    pub fn set_uid_cleartext_penalty(
        &self,
        ipt: &dyn IptablesRestoreExecutor,
        uid: u32,
        penalty: StrictPenalty,
    ) -> NetdResult<()> {
        if penalty == StrictPenalty::Invalid {
            return Err(NetdError::InvalidArgument("invalid StrictPenalty"));
        }

        let mut guard = self.uid_penalties.lock().unwrap_or_else(|e| e.into_inner());
        let per_uid_chain = format!("st_clear_caught_{uid}");
        let mut cmd = String::with_capacity(256);
        cmd.push_str("*filter\n");

        match penalty {
            StrictPenalty::Accept => {
                let _ = writeln!(
                    cmd,
                    "-D {LOCAL_OUTPUT} -m owner --uid-owner {uid} -j {LOCAL_CLEAR_DETECT}"
                );
                let _ = writeln!(
                    cmd,
                    "-D {LOCAL_CLEAR_CAUGHT} -m owner --uid-owner {uid} -j {per_uid_chain}"
                );
                let _ = writeln!(cmd, "-F {per_uid_chain}");
                let _ = writeln!(cmd, "-X {per_uid_chain}");
            }
            StrictPenalty::Log | StrictPenalty::Reject => {
                let _ = writeln!(cmd, ":{per_uid_chain} -");
                let _ = writeln!(
                    cmd,
                    "-I {LOCAL_OUTPUT} -m owner --uid-owner {uid} -j {LOCAL_CLEAR_DETECT}"
                );
                let _ = writeln!(
                    cmd,
                    "-I {LOCAL_CLEAR_CAUGHT} -m owner --uid-owner {uid} -j {per_uid_chain}"
                );
                let target_chain = if penalty == StrictPenalty::Log {
                    LOCAL_PENALTY_LOG
                } else {
                    LOCAL_PENALTY_REJECT
                };
                let _ = writeln!(cmd, "-A {per_uid_chain} -j {target_chain}");
            }
            StrictPenalty::Invalid => unreachable!(),
        }
        cmd.push_str("COMMIT\n");

        ipt.execute_no_output(IptablesTarget::V4V6, &cmd)
            .map_err(|_| NetdError::RemoteIo("StrictController::set_uid_cleartext_penalty failed"))?;

        if penalty == StrictPenalty::Accept {
            guard.remove(&uid);
        } else {
            guard.insert(uid, penalty);
        }
        Ok(())
    }

    /// Returns the currently tracked cleartext penalty for `uid`.
    pub fn get_uid_cleartext_penalty(&self, uid: u32) -> StrictPenalty {
        let guard = self.uid_penalties.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(&uid).copied().unwrap_or(StrictPenalty::Accept)
    }
}

impl Default for StrictController {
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
    fn setup_hooks_emits_tls_dtls_and_connmark() {
        let ipt = MockIpt(StdMutex::new(Vec::new()));
        let ctrl = StrictController::new();
        ctrl.setup_iptables_hooks(&ipt).unwrap();
        let cmds = ipt.0.lock().unwrap();
        assert_eq!(cmds.len(), 3);
        assert_eq!(cmds[0].0, IptablesTarget::V4V6);
        assert_eq!(cmds[1].0, IptablesTarget::V4);
        assert!(cmds[1].1.contains("0x1000000"));
        assert!(cmds[1].1.contains("0x2000000"));
        assert!(cmds[1].1.contains("0>>22&0x3C@ 12>>26&0x3C@ 0&0xFFFF0000=0x16030000"));
        assert_eq!(cmds[2].0, IptablesTarget::V6);
        assert!(cmds[2].1.contains("52>>26&0x3C@ 40&0xFFFF0000=0x16030000"));
    }

    #[test]
    fn uid_penalty_reject_and_accept() {
        let ipt = MockIpt(StdMutex::new(Vec::new()));
        let ctrl = StrictController::new();
        ctrl.set_uid_cleartext_penalty(&ipt, 10042, StrictPenalty::Reject)
            .unwrap();
        assert_eq!(ctrl.get_uid_cleartext_penalty(10042), StrictPenalty::Reject);
        ctrl.set_uid_cleartext_penalty(&ipt, 10042, StrictPenalty::Accept)
            .unwrap();
        assert_eq!(ctrl.get_uid_cleartext_penalty(10042), StrictPenalty::Accept);
        assert!(ctrl
            .set_uid_cleartext_penalty(&ipt, 10042, StrictPenalty::Invalid)
            .is_err());
    }
}
