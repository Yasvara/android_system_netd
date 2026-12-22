// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Pure Rust `TcpSocketMonitor` background polling service collecting
//! `NETLINK_INET_DIAG` TCP socket metrics (`rtt`, `lost`, `retrans`, `sent`),
//! computing per-socket diffs, aggregating per-network `TcpStats`, and
//! notifying registered callbacks.
//!
//! Zero external crate dependencies (`std` only + sibling `netd_rs` modules).

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::fwmark_bits::{extract_tcp_info, fwmark_decode};
use crate::sock_diag::{InetDiagMsg, SockDiag};
use crate::sock_diag_parse::{AF_INET, AF_INET6};

pub const DUMP_KEYWORD: &str = "tcp_socket_info";
pub const DEFAULT_POLLING_INTERVAL: Duration = Duration::from_secs(30);

// Linux `struct tcp_info` byte offsets for timestamp deltas not in TcpInfoSummary.
const TCPI_OFF_LAST_DATA_SENT: usize = 44;
const TCPI_OFF_LAST_ACK_RECV: usize = 56;

#[inline]
fn read_u32_ne(raw: &[u8], offset: usize) -> u32 {
    match offset.checked_add(4) {
        Some(end) if end <= raw.len() => u32::from_ne_bytes([
            raw[offset],
            raw[offset + 1],
            raw[offset + 2],
            raw[offset + 3],
        ]),
        _ => 0,
    }
}

pub const fn tcp_state_name(state: u8) -> &'static str {
    match state {
        1 => "ESTABLISHED",
        2 => "SYN-SENT",
        3 => "SYN-RECV",
        4 => "FIN-WAIT-1",
        5 => "FIN-WAIT-2",
        6 => "TIME-WAIT",
        7 => "CLOSE",
        8 => "CLOSE-WAIT",
        9 => "LAST-ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        _ => "UNKNOWN",
    }
}

/// Aggregated per-network TCP statistics across one `sock_diag` poll cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpStats {
    pub sent: u32,
    pub lost: u32,
    pub retrans: u32,
    pub rtt_us: u64,
    pub sent_ack_diff_ms: i64,
    pub n_sockets: u32,
}

/// Flattened per-network snapshot dispatched to `TcpStatsCallback`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TcpStatsSnapshot {
    pub net_ids: Vec<u32>,
    pub sent_packets: Vec<u32>,
    pub lost_packets: Vec<u32>,
    pub retrans_packets: Vec<u32>,
    pub avg_rtt_us: Vec<u32>,
    pub avg_sent_ack_diff_ms: Vec<i32>,
}

/// Per-socket state retained between poll cycles to compute monotonic counter diffs.
#[derive(Debug, Clone, Copy)]
pub struct SocketEntry {
    pub sent: u32,
    pub lost: u32,
    pub retrans: u32,
    pub last_update: Instant,
    pub mark: u32,
    pub net_id: u16,
    pub uid: u32,
}

pub type TcpStatsCallback = Arc<dyn Fn(&TcpStatsSnapshot) + Send + Sync>;

struct MonitorState {
    next_sleep: Duration,
    last_poll: Instant,
    is_suspended: bool,
    is_running: bool,
    socket_entries: HashMap<u64, SocketEntry>,
    network_stats: BTreeMap<u32, TcpStats>,
    callback: Option<TcpStatsCallback>,
}

impl MonitorState {
    fn new(callback: Option<TcpStatsCallback>) -> Self {
        Self {
            next_sleep: DEFAULT_POLLING_INTERVAL,
            last_poll: Instant::now(),
            is_suspended: true,
            is_running: true,
            socket_entries: HashMap::new(),
            network_stats: BTreeMap::new(),
            callback,
        }
    }

    fn update_socket_stats(
        &mut self,
        now: Instant,
        raw_mark: u32,
        sockinfo: &InetDiagMsg,
        tcpinfo_bytes: &[u8],
    ) {
        if raw_mark == 0 || tcpinfo_bytes.is_empty() {
            return;
        }
        let mark = fwmark_decode(raw_mark);
        let summary = extract_tcp_info(tcpinfo_bytes);
        let last_sent = read_u32_ne(tcpinfo_bytes, TCPI_OFF_LAST_DATA_SENT) as i32;
        let last_ack = read_u32_ne(tcpinfo_bytes, TCPI_OFF_LAST_ACK_RECV) as i32;

        let cookie = ((sockinfo.id.idiag_cookie[0] as u64) << 32)
            | (sockinfo.id.idiag_cookie[1] as u64);

        let (prev_sent, prev_lost, prev_retrans) = match self.socket_entries.get(&cookie) {
            Some(prev) => (prev.sent, prev.lost, prev.retrans),
            None => (0, 0, 0),
        };

        self.socket_entries.insert(
            cookie,
            SocketEntry {
                sent: summary.segs_out,
                lost: summary.lost,
                retrans: summary.retrans,
                last_update: now,
                mark: raw_mark,
                net_id: mark.net_id,
                uid: sockinfo.idiag_uid,
            },
        );

        let diff_sent = summary.segs_out.wrapping_sub(prev_sent);
        let diff_lost = summary.lost.wrapping_sub(prev_lost);
        let diff_retrans = summary.retrans.wrapping_sub(prev_retrans);
        let diff_ack_ms = last_ack.wrapping_sub(last_sent) as i64;

        let stats = self
            .network_stats
            .entry(u32::from(mark.net_id))
            .or_default();
        stats.sent = stats.sent.saturating_add(diff_sent);
        stats.lost = stats.lost.saturating_add(diff_lost);
        stats.retrans = stats.retrans.saturating_add(diff_retrans);
        stats.rtt_us = stats.rtt_us.saturating_add(u64::from(summary.rtt_us));
        stats.sent_ack_diff_ms = stats.sent_ack_diff_ms.saturating_add(diff_ack_ms);
        stats.n_sockets = stats.n_sockets.saturating_add(1);
    }

    fn build_snapshot(&self) -> TcpStatsSnapshot {
        let mut snap = TcpStatsSnapshot::default();
        for (&net_id, stats) in &self.network_stats {
            if stats.n_sockets == 0 {
                continue;
            }
            let n = u64::from(stats.n_sockets);
            snap.net_ids.push(net_id);
            snap.sent_packets.push(stats.sent);
            snap.lost_packets.push(stats.lost);
            snap.retrans_packets.push(stats.retrans);
            snap.avg_rtt_us.push((stats.rtt_us / n) as u32);
            snap.avg_sent_ack_diff_ms
                .push((stats.sent_ack_diff_ms / (n as i64)) as i32);
        }
        snap
    }
}

/// Background TCP socket health monitor backed by `NETLINK_INET_DIAG`.
pub struct TcpSocketMonitor {
    shared: Arc<(Mutex<MonitorState>, Condvar)>,
    polling_thread: Option<JoinHandle<()>>,
}

impl Default for TcpSocketMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpSocketMonitor {
    pub fn new() -> Self {
        Self::create(None)
    }

    pub fn with_callback(callback: TcpStatsCallback) -> Self {
        Self::create(Some(callback))
    }

    fn create(callback: Option<TcpStatsCallback>) -> Self {
        let shared = Arc::new((Mutex::new(MonitorState::new(callback)), Condvar::new()));
        let thread_shared = Arc::clone(&shared);

        let handle = thread::Builder::new()
            .name("netd-tcp-mon".to_owned())
            .spawn(move || {
                Self::worker_loop(thread_shared);
            })
            .ok();

        Self {
            shared,
            polling_thread: handle,
        }
    }

    fn worker_loop(shared: Arc<(Mutex<MonitorState>, Condvar)>) {
        let (lock, cv) = &*shared;
        loop {
            {
                let st = lock.lock().unwrap();
                if !st.is_running {
                    break;
                }
            }

            let _ = Self::poll_shared(&shared);

            let st = lock.lock().unwrap();
            if !st.is_running {
                break;
            }
            if st.is_suspended {
                let _guard = cv.wait(st).unwrap();
            } else {
                let sleep_dur = st.next_sleep;
                let _ = cv.wait_timeout(st, sleep_dur).unwrap();
            }
        }
    }

    fn poll_shared(shared: &Arc<(Mutex<MonitorState>, Condvar)>) -> Result<TcpStatsSnapshot, i32> {
        let (lock, _) = &**shared;
        let mut st = lock.lock().unwrap();
        if st.is_suspended {
            return Ok(TcpStatsSnapshot::default());
        }

        let mut sd = SockDiag::new();
        sd.open()?;

        let now = Instant::now();
        st.network_stats.clear();

        sd.get_live_tcp_infos(|raw_mark, sockinfo, tcpinfo_bytes| {
            st.update_socket_stats(now, raw_mark, sockinfo, tcpinfo_bytes);
        })?;

        // Evict sockets that were not seen in this dump (closed since last poll).
        st.socket_entries.retain(|_, entry| entry.last_update >= now);
        st.last_poll = now;

        let snapshot = st.build_snapshot();
        let cb = st.callback.clone();
        drop(st);

        if let Some(callback) = cb {
            callback(&snapshot);
        }

        Ok(snapshot)
    }

    pub fn set_callback(&self, callback: Option<TcpStatsCallback>) {
        let mut st = self.shared.0.lock().unwrap();
        st.callback = callback;
    }

    pub fn set_polling_interval(&self, duration: Duration) {
        let mut st = self.shared.0.lock().unwrap();
        st.next_sleep = duration;
    }

    pub fn resume_polling(&self) {
        let was_suspended = {
            let mut st = self.shared.0.lock().unwrap();
            let prev = st.is_suspended;
            st.is_suspended = false;
            prev
        };
        if was_suspended {
            self.shared.1.notify_all();
        }
    }

    pub fn suspend_polling(&self) {
        let mut st = self.shared.0.lock().unwrap();
        let was_suspended = st.is_suspended;
        st.is_suspended = true;
        if !was_suspended {
            st.socket_entries.clear();
        }
    }

    pub fn poll_once(&self) -> Result<TcpStatsSnapshot, i32> {
        Self::poll_shared(&self.shared)
    }

    pub fn network_stats(&self) -> BTreeMap<u32, TcpStats> {
        self.shared.0.lock().unwrap().network_stats.clone()
    }

    pub fn dump(&self) -> String {
        let st = self.shared.0.lock().unwrap();
        let mut out = String::new();
        let _ = writeln!(out, "TcpSocketMonitor");
        let elapsed_ms = Instant::now().saturating_duration_since(st.last_poll).as_millis();
        let _ = writeln!(
            out,
            "  running={}, suspended={}, last poll {} ms ago",
            u8::from(st.is_running),
            u8::from(st.is_suspended),
            elapsed_ms
        );

        if !st.network_stats.is_empty() {
            out.push('\n');
            let _ = writeln!(out, "  Network stats:");
            for (&net_id, stats) in &st.network_stats {
                if stats.n_sockets == 0 {
                    continue;
                }
                let avg_rtt_ms = (stats.rtt_us as f64) / 1000.0 / (stats.n_sockets as f64);
                let avg_diff_ms = stats.sent_ack_diff_ms / i64::from(stats.n_sockets);
                let _ = writeln!(
                    out,
                    "    netId={} sent={} lost={} retrans={} rttMs={:.3} sentAckDiff={}ms",
                    net_id, stats.sent, stats.lost, stats.retrans, avg_rtt_ms, avg_diff_ms
                );
            }
        }

        if !st.socket_entries.is_empty() {
            out.push('\n');
            let _ = writeln!(out, "  Socket entries:");
            for (&cookie, entry) in &st.socket_entries {
                let _ = writeln!(
                    out,
                    "    netId={} uid={} cookie={}",
                    entry.net_id, entry.uid, cookie
                );
            }
        }
        drop(st);

        let mut sd = SockDiag::new();
        if sd.open().is_ok() {
            out.push('\n');
            let _ = writeln!(out, "  Current socket dump:");
            let _ = sd.get_live_tcp_infos(|raw_mark, sockinfo, tcpinfo_bytes| {
                let mark = fwmark_decode(raw_mark);
                let summary = extract_tcp_info(tcpinfo_bytes);
                let saddr = format_diag_addr(sockinfo.idiag_family, &sockinfo.id.idiag_src);
                let daddr = format_diag_addr(sockinfo.idiag_family, &sockinfo.id.idiag_dst);
                let _ = writeln!(
                    out,
                    "    netId={} uid={} mark=0x{:x} saddr={} daddr={} sport={} dport={} tcp_state={}({}) rtt={:.3}ms sent={} lost={} retrans={}",
                    mark.net_id,
                    sockinfo.idiag_uid,
                    raw_mark,
                    saddr,
                    daddr,
                    u16::from_be(sockinfo.id.idiag_sport),
                    u16::from_be(sockinfo.id.idiag_dport),
                    tcp_state_name(sockinfo.idiag_state),
                    sockinfo.idiag_state,
                    (summary.rtt_us as f64) / 1000.0,
                    summary.segs_out,
                    summary.lost,
                    summary.retrans
                );
            });
        }

        out
    }
}

impl Drop for TcpSocketMonitor {
    fn drop(&mut self) {
        {
            let mut st = self.shared.0.lock().unwrap();
            st.is_running = false;
            st.is_suspended = true;
        }
        self.shared.1.notify_all();
        if let Some(handle) = self.polling_thread.take() {
            let _ = handle.join();
        }
    }
}

fn format_diag_addr(family: u8, words: &[u32; 4]) -> String {
    match family {
        AF_INET => {
            let octets = words[0].to_ne_bytes();
            Ipv4Addr::from(octets).to_string()
        }
        AF_INET6 => {
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_ne_bytes());
            }
            Ipv6Addr::from(bytes).to_string()
        }
        _ => "?".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fwmark_bits::{fwmark_encode, FwmarkFields};

    fn make_tcp_info(
        segs_out: u32,
        lost: u32,
        retrans: u32,
        rtt_us: u32,
        last_sent: u32,
        last_ack: u32,
    ) -> [u8; 144] {
        let mut buf = [0u8; 144];
        buf[0] = 1; // ESTABLISHED
        buf[32..36].copy_from_slice(&lost.to_ne_bytes());
        buf[36..40].copy_from_slice(&retrans.to_ne_bytes());
        buf[TCPI_OFF_LAST_DATA_SENT..TCPI_OFF_LAST_DATA_SENT + 4]
            .copy_from_slice(&last_sent.to_ne_bytes());
        buf[TCPI_OFF_LAST_ACK_RECV..TCPI_OFF_LAST_ACK_RECV + 4]
            .copy_from_slice(&last_ack.to_ne_bytes());
        buf[68..72].copy_from_slice(&rtt_us.to_ne_bytes());
        buf[136..140].copy_from_slice(&segs_out.to_ne_bytes());
        buf
    }

    #[test]
    fn socket_stats_diff_and_aggregation() {
        let mut st = MonitorState::new(None);
        let mark = fwmark_encode(FwmarkFields {
            net_id: 100,
            ..FwmarkFields::default()
        });

        let mut msg1 = InetDiagMsg::default();
        msg1.idiag_uid = 10050;
        msg1.id.idiag_cookie = [1, 42];

        let t0 = Instant::now();
        let info1 = make_tcp_info(50, 2, 1, 20_000, 1000, 1040);
        st.update_socket_stats(t0, mark, &msg1, &info1);

        let snap1 = st.build_snapshot();
        assert_eq!(snap1.net_ids, vec![100]);
        assert_eq!(snap1.sent_packets, vec![50]);
        assert_eq!(snap1.lost_packets, vec![2]);
        assert_eq!(snap1.retrans_packets, vec![1]);
        assert_eq!(snap1.avg_rtt_us, vec![20_000]);
        assert_eq!(snap1.avg_sent_ack_diff_ms, vec![40]);

        // Second poll on same cookie computes delta.
        st.network_stats.clear();
        let info2 = make_tcp_info(85, 5, 3, 30_000, 2000, 2020);
        st.update_socket_stats(t0 + Duration::from_secs(30), mark, &msg1, &info2);

        let snap2 = st.build_snapshot();
        assert_eq!(snap2.sent_packets, vec![35]);
        assert_eq!(snap2.lost_packets, vec![3]);
        assert_eq!(snap2.retrans_packets, vec![2]);
        assert_eq!(snap2.avg_rtt_us, vec![30_000]);
        assert_eq!(snap2.avg_sent_ack_diff_ms, vec![20]);
    }

    #[test]
    fn suspend_resume_and_clean_shutdown() {
        let monitor = TcpSocketMonitor::new();
        monitor.set_polling_interval(Duration::from_millis(50));
        monitor.resume_polling();
        monitor.suspend_polling();
        let dump = monitor.dump();
        assert!(dump.contains("TcpSocketMonitor"));
        assert!(dump.contains("suspended=1"));
        drop(monitor);
    }
}
