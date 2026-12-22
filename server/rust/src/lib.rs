// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency, SM8735-hardware-optimized Pure Rust `netd` daemon and FFI core.
//!
//! Preserves 100% of existing `libnetd_rs` C FFI exports (`cidr_parse`, `fwmark_bits`,
//! `iface_simd`, `netlink_rtm`, `route_table_cache`, `sock_diag_parse`, `uid_ranges`,
//! `wakeup_pkt`) while providing the complete Pure Rust Android 17 `netd` server.

#![deny(unsafe_op_in_unsafe_fn)]
#![allow(clippy::undocumented_unsafe_blocks)]

// Existing libnetd_rs C FFI modules (preserved 100% for ndc & C++ tests)
pub mod cidr_parse;
pub mod fwmark_bits;
pub mod iface_simd;
pub mod netlink_rtm;
pub mod route_table_cache;
pub mod sock_diag_parse;
pub mod uid_ranges;
pub mod wakeup_pkt;

// Pure Rust netd server modules
pub mod apex_seams;
pub mod bandwidth_ctrl;
pub mod binder_ffi;
pub mod constants;
pub mod controllers;
pub mod event_reporter;
pub mod firewall_ctrl;
pub mod fwmark_server;
pub mod hal_service;
pub mod idletimer_ctrl;
pub mod iface_ctrl;
pub mod iptables_restore;
pub mod netlink_cmd;
pub mod netlink_mgr;
pub mod network_ctrl;
pub mod nflog_wakeup;
pub mod route_ctrl;
pub mod service;
pub mod sock_diag;
pub mod strict_ctrl;
pub mod tcp_monitor;
pub mod tether_ctrl;
pub mod xfrm_ctrl;
