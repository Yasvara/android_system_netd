// Copyright (C) 2026 Yasvara OS
// SPDX-License-Identifier: Apache-2.0

//! Persistent `iptables-restore` / `ip6tables-restore` process manager.
//!
//! Zero external crates: manages persistent `/system/bin/iptables-restore` and
//! `/system/bin/ip6tables-restore` child processes (`--noflush -w -v`) using raw
//! POSIX syscalls (`pipe2`, `fork`, `dup2`, `execl`, `poll`, `read`, `write`,
//! `kill`, `waitpid`), single-mutex serialization, sequential V4-then-V6 execution,
//! `#PING\n` barrier synchronization (50 x 100ms poll on stdout/stderr), and
//! automatic child respawn on crash or EOF.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::ffi::{c_char, c_int, c_short, c_uint, c_void};
use std::fmt::Write as _;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use crate::constants::{
    NetdError, NetdResult, CONNMARK_IPTABLES_SETUP_CMD, EAGAIN, EINTR, EPIPE, ESRCH,
    FILTER_FORWARD_CHAINS, FILTER_INPUT_CHAINS, FILTER_OUTPUT_CHAINS, IptablesTarget,
    MANGLE_FORWARD_CHAINS, MANGLE_INPUT_CHAINS, MANGLE_OUTPUT_CHAINS, MANGLE_POSTROUTING_CHAINS,
    NAT_POSTROUTING_CHAINS, NAT_PREROUTING_CHAINS, RAW_PREROUTING_CHAINS,
};

// ---------------------------------------------------------------------------
// Paths & protocol constants
// ---------------------------------------------------------------------------

pub const IPTABLES_RESTORE_PATH: &str = "/system/bin/iptables-restore";
pub const IP6TABLES_RESTORE_PATH: &str = "/system/bin/ip6tables-restore";

const IPTABLES_RESTORE_PATH_C: &[u8] = b"/system/bin/iptables-restore\0";
const IP6TABLES_RESTORE_PATH_C: &[u8] = b"/system/bin/ip6tables-restore\0";
const ARG_NOFLUSH_C: &[u8] = b"--noflush\0";
const ARG_WAIT_C: &[u8] = b"-w\0";
const ARG_VERBOSE_C: &[u8] = b"-v\0";

/// Barrier comment echoed back by `iptables-restore -v` once all prior rules complete.
pub const PING: &str = "#PING\n";

/// Default maximum poll iterations (50 x 100ms = 5s overall timeout).
pub const DEFAULT_MAX_RETRIES: usize = 50;
/// Default poll timeout per iteration in milliseconds.
pub const DEFAULT_POLL_TIMEOUT_MS: i32 = 100;

// ---------------------------------------------------------------------------
// Raw Linux/Android POSIX syscall bindings (zero external crates, Rust 2021)
// ---------------------------------------------------------------------------

const O_NONBLOCK: c_int = 0x0000_0800; // 0o4000 on Linux aarch64 & x86_64
const O_CLOEXEC: c_int = 0x0008_0000; // 0o2000000 on Linux aarch64 & x86_64

const POLLIN: c_short = 0x0001;
const POLLOUT: c_short = 0x0004;
const POLLERR: c_short = 0x0008;
const POLLHUP: c_short = 0x0010;

const SIGTERM: c_int = 15;
const SIGKILL: c_int = 9;
const WNOHANG: c_int = 1;

const PIPE_BUF: usize = 4096;
const STOP_POLL_RETRIES: usize = 50;
const STOP_POLL_INTERVAL_US: c_uint = 100_000;

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: c_int,
    events: c_short,
    revents: c_short,
}

extern "C" {
    fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    fn fork() -> c_int;
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    fn execl(path: *const c_char, arg0: *const c_char, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn poll(fds: *mut PollFd, nfds: usize, timeout: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn usleep(usec: c_uint) -> c_int;
    fn _exit(status: c_int) -> !;

    #[cfg(target_os = "android")]
    fn __errno() -> *mut c_int;

    #[cfg(not(target_os = "android"))]
    fn __errno_location() -> *mut c_int;
}

#[inline]
fn last_errno() -> i32 {
    #[cfg(target_os = "android")]
    unsafe {
        *__errno()
    }
    #[cfg(not(target_os = "android"))]
    unsafe {
        *__errno_location()
    }
}

/// Writes `buf` completely to `fd`, retrying on `EINTR` and short writes.
fn write_fully(fd: c_int, mut buf: &[u8]) -> NetdResult<()> {
    while !buf.is_empty() {
        let n = unsafe { write(fd, buf.as_ptr().cast::<c_void>(), buf.len()) };
        if n < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(NetdError::from_errno(err));
        }
        if n == 0 {
            return Err(NetdError::BrokenPipe);
        }
        buf = &buf[n as usize..];
    }
    Ok(())
}

/// Sends `SIGTERM`, polls `waitpid(WNOHANG)` up to 5s, and falls back to `SIGKILL`
/// matching `NetdConstants.cpp::stopProcess`.
fn stop_process(pid: i32) {
    if pid <= 0 {
        return;
    }
    let err = if unsafe { kill(pid, SIGTERM) } != 0 {
        last_errno()
    } else {
        0
    };
    if err == ESRCH {
        return;
    }

    let mut status: c_int = 0;
    let mut ret: c_int = 0;
    for _ in 0..STOP_POLL_RETRIES {
        unsafe {
            usleep(STOP_POLL_INTERVAL_US);
        }
        ret = unsafe { waitpid(pid, &mut status, WNOHANG) };
        if ret != 0 {
            break;
        }
    }
    if ret == 0 {
        unsafe {
            kill(pid, SIGKILL);
            waitpid(pid, &mut status, 0);
        }
    }
}

// ---------------------------------------------------------------------------
// Executor trait (enables dependency injection & unit testing)
// ---------------------------------------------------------------------------

/// Abstract execution interface implemented by [`IptablesRestoreController`]
/// and mock executors in tests.
pub trait IptablesRestoreExecutor: Send + Sync {
    /// Executes `command` on `target` (V4, V6, or V4V6) and optionally populates `output`
    /// with stdout captured before the `#PING\n` barrier.
    fn execute(
        &self,
        target: IptablesTarget,
        command: &str,
        output: Option<&mut String>,
    ) -> NetdResult<()>;

    /// Executes `command` on `target` discarding stdout.
    fn execute_no_output(&self, target: IptablesTarget, command: &str) -> NetdResult<()> {
        self.execute(target, command, None)
    }

    /// Wraps `command` in `*<table>\n<command>\nCOMMIT\n` and executes it.
    fn execute_command(
        &self,
        target: IptablesTarget,
        table: &str,
        command: &str,
        output: Option<&mut String>,
    ) -> NetdResult<()> {
        let mut full = String::with_capacity(table.len() + command.len() + 16);
        let _ = writeln!(full, "*{table}");
        full.push_str(command);
        if !command.ends_with('\n') {
            full.push('\n');
        }
        full.push_str("COMMIT\n");
        self.execute(target, &full, output)
    }
}

// ---------------------------------------------------------------------------
// Child process state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IptablesProcessType {
    Iptables,
    Ip6tables,
}

struct IptablesProcess {
    ptype: IptablesProcessType,
    pid: i32,
    stdin_fd: c_int,
    poll_fds: [PollFd; 2],
    err_buf: String,
    terminated: AtomicBool,
}

impl IptablesProcess {
    const STDOUT_IDX: usize = 0;
    const STDERR_IDX: usize = 1;

    fn new(
        ptype: IptablesProcessType,
        pid: i32,
        stdin_fd: c_int,
        stdout_fd: c_int,
        stderr_fd: c_int,
    ) -> Self {
        Self {
            ptype,
            pid,
            stdin_fd,
            poll_fds: [
                PollFd {
                    fd: stdout_fd,
                    events: POLLIN,
                    revents: 0,
                },
                PollFd {
                    fd: stderr_fd,
                    events: POLLIN,
                    revents: 0,
                },
            ],
            err_buf: String::new(),
            terminated: AtomicBool::new(false),
        }
    }

    /// Checks whether the child's stdin pipe is writable and healthy.
    fn output_ready(&self) -> bool {
        if self.terminated.load(Ordering::Acquire) {
            return false;
        }
        let mut pfd = PollFd {
            fd: self.stdin_fd,
            events: POLLOUT,
            revents: 0,
        };
        let ret = unsafe { poll(&mut pfd, 1, 0) };
        ret == 1 && (pfd.revents & POLLERR) == 0 && (pfd.revents & POLLHUP) == 0
    }

    fn stop(&self) {
        if self.terminated.swap(true, Ordering::AcqRel) {
            return;
        }
        stop_process(self.pid);
    }

    fn fork_and_exec(ptype: IptablesProcessType) -> NetdResult<Self> {
        let cmd_c = match ptype {
            IptablesProcessType::Iptables => IPTABLES_RESTORE_PATH_C,
            IptablesProcessType::Ip6tables => IP6TABLES_RESTORE_PATH_C,
        };

        let mut stdin_pipe = [-1 as c_int; 2];
        let mut stdout_pipe = [-1 as c_int; 2];
        let mut stderr_pipe = [-1 as c_int; 2];

        unsafe {
            if pipe2(stdin_pipe.as_mut_ptr(), O_CLOEXEC) == -1 {
                return Err(NetdError::from_errno(last_errno()));
            }
            if pipe2(stdout_pipe.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) == -1 {
                let err = last_errno();
                close(stdin_pipe[0]);
                close(stdin_pipe[1]);
                return Err(NetdError::from_errno(err));
            }
            if pipe2(stderr_pipe.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) == -1 {
                let err = last_errno();
                close(stdin_pipe[0]);
                close(stdin_pipe[1]);
                close(stdout_pipe[0]);
                close(stdout_pipe[1]);
                return Err(NetdError::from_errno(err));
            }
        }

        let child_pid = unsafe { fork() };
        if child_pid < 0 {
            let err = last_errno();
            unsafe {
                close(stdin_pipe[0]);
                close(stdin_pipe[1]);
                close(stdout_pipe[0]);
                close(stdout_pipe[1]);
                close(stderr_pipe[0]);
                close(stderr_pipe[1]);
            }
            return Err(NetdError::from_errno(err));
        }

        if child_pid == 0 {
            // Child process: wire stdin/stdout/stderr and exec iptables[6]-restore.
            // dup2 clears O_CLOEXEC on fds 0/1/2; original pipe fds close on exec.
            unsafe {
                if dup2(stdin_pipe[0], 0) == -1
                    || dup2(stdout_pipe[1], 1) == -1
                    || dup2(stderr_pipe[1], 2) == -1
                {
                    _exit(126);
                }
                let cmd_ptr = cmd_c.as_ptr().cast::<c_char>();
                execl(
                    cmd_ptr,
                    cmd_ptr,
                    ARG_NOFLUSH_C.as_ptr().cast::<c_char>(),
                    ARG_WAIT_C.as_ptr().cast::<c_char>(),
                    ARG_VERBOSE_C.as_ptr().cast::<c_char>(),
                    ptr::null::<c_char>(),
                );
                _exit(127);
            }
        }

        // Parent process: close child ends of the pipes.
        unsafe {
            close(stdin_pipe[0]);
            close(stdout_pipe[1]);
            close(stderr_pipe[1]);
        }

        Ok(Self::new(
            ptype,
            child_pid,
            stdin_pipe[1],
            stdout_pipe[0],
            stderr_pipe[0],
        ))
    }
}

impl Drop for IptablesProcess {
    fn drop(&mut self) {
        self.stop();
        unsafe {
            close(self.stdin_fd);
            close(self.poll_fds[Self::STDOUT_IDX].fd);
            close(self.poll_fds[Self::STDERR_IDX].fd);
        }
    }
}

// ---------------------------------------------------------------------------
// IptablesRestoreController
// ---------------------------------------------------------------------------

struct ControllerInner {
    ip_restore: Option<IptablesProcess>,
    ip6_restore: Option<IptablesProcess>,
}

/// Manages persistent `/system/bin/iptables-restore` and `/system/bin/ip6tables-restore`
/// child processes behind a single mutex.
pub struct IptablesRestoreController {
    inner: Mutex<ControllerInner>,
    max_retries: usize,
    poll_timeout_ms: i32,
}

impl IptablesRestoreController {
    /// Creates a new controller and eagerly forks both `iptables-restore` and
    /// `ip6tables-restore` sequentially (matching AOSP `IptablesRestoreController::Init`).
    pub fn new() -> Self {
        let ctrl = Self::new_lazy();
        ctrl.init();
        ctrl
    }

    /// Creates a controller without eagerly forking child processes; processes
    /// will be spawned on first [`Self::execute`] call.
    pub fn new_lazy() -> Self {
        Self {
            inner: Mutex::new(ControllerInner {
                ip_restore: None,
                ip6_restore: None,
            }),
            max_retries: DEFAULT_MAX_RETRIES,
            poll_timeout_ms: DEFAULT_POLL_TIMEOUT_MS,
        }
    }

    /// Overrides the poll retry count and per-poll timeout in milliseconds.
    pub fn with_timeouts(mut self, max_retries: usize, poll_timeout_ms: i32) -> Self {
        self.max_retries = max_retries.max(1);
        self.poll_timeout_ms = poll_timeout_ms.max(1);
        self
    }

    /// Sequentially forks V4 then V6 `iptables-restore` processes.
    pub fn init(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.ip_restore = IptablesProcess::fork_and_exec(IptablesProcessType::Iptables).ok();
        guard.ip6_restore = IptablesProcess::fork_and_exec(IptablesProcessType::Ip6tables).ok();
    }

    /// Returns the PID of the active child process for `ptype`, if spawned.
    pub fn get_ip_restore_pid(&self, ptype: IptablesProcessType) -> Option<i32> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match ptype {
            IptablesProcessType::Iptables => guard.ip_restore.as_ref().map(|p| p.pid),
            IptablesProcessType::Ip6tables => guard.ip6_restore.as_ref().map(|p| p.pid),
        }
    }

    /// Called by a `SIGCHLD` handler when a child process exits; marks the
    /// corresponding process terminated so the next command respawns it cleanly.
    pub fn notify_child_termination(&self, pid: i32) -> Option<IptablesProcessType> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref p) = guard.ip_restore {
            if p.pid == pid {
                p.terminated.store(true, Ordering::Release);
                return Some(IptablesProcessType::Iptables);
            }
        }
        if let Some(ref p) = guard.ip6_restore {
            if p.pid == pid {
                p.terminated.store(true, Ordering::Release);
                return Some(IptablesProcessType::Ip6tables);
            }
        }
        None
    }

    /// Executes `command` on `target` (V4, V6, or V4 followed sequentially by V6).
    pub fn execute(
        &self,
        target: IptablesTarget,
        command: &str,
        output: Option<&mut String>,
    ) -> NetdResult<()> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut scratch = String::new();
        let out_buf: &mut String = match output {
            Some(buf) => {
                buf.clear();
                buf
            }
            None => &mut scratch,
        };

        let mut res = Ok(());
        if matches!(target, IptablesTarget::V4 | IptablesTarget::V4V6) {
            res = self.send_command_locked(&mut guard, IptablesProcessType::Iptables, command, out_buf);
        }
        if matches!(target, IptablesTarget::V6 | IptablesTarget::V4V6) {
            let res6 = self.send_command_locked(
                &mut guard,
                IptablesProcessType::Ip6tables,
                command,
                out_buf,
            );
            if res.is_ok() {
                res = res6;
            }
        }
        res
    }

    fn send_command_locked(
        &self,
        guard: &mut ControllerInner,
        ptype: IptablesProcessType,
        command: &str,
        output: &mut String,
    ) -> NetdResult<()> {
        let slot = match ptype {
            IptablesProcessType::Iptables => &mut guard.ip_restore,
            IptablesProcessType::Ip6tables => &mut guard.ip6_restore,
        };

        // Respawn if not yet started, previously terminated, or stdin pipe unhealthy.
        let need_respawn = match slot.as_ref() {
            Some(proc_ref) => !proc_ref.output_ready(),
            None => true,
        };
        if need_respawn {
            if let Some(old) = slot.take() {
                old.stop();
            }
            let spawned = IptablesProcess::fork_and_exec(ptype)?;
            *slot = Some(spawned);
        }

        let process = slot.as_mut().ok_or(NetdError::BrokenPipe)?;

        if let Err(e) = write_fully(process.stdin_fd, command.as_bytes()) {
            if e.to_errno() == EPIPE {
                process.stop();
            }
            return Err(e);
        }
        if let Err(e) = write_fully(process.stdin_fd, PING.as_bytes()) {
            if e.to_errno() == EPIPE {
                process.stop();
            }
            return Err(e);
        }

        self.drain_and_wait_for_ack(process, output)
    }

    fn drain_and_wait_for_ack(
        &self,
        process: &mut IptablesProcess,
        output: &mut String,
    ) -> NetdResult<()> {
        let start_len = output.len();
        let mut received_ack = false;
        let mut retries = 0usize;
        let mut buf = [0u8; PIPE_BUF];

        while !received_ack && retries < self.max_retries {
            retries += 1;
            process.poll_fds[IptablesProcess::STDOUT_IDX].revents = 0;
            process.poll_fds[IptablesProcess::STDERR_IDX].revents = 0;

            let num_events = loop {
                let r = unsafe {
                    poll(
                        process.poll_fds.as_mut_ptr(),
                        process.poll_fds.len(),
                        self.poll_timeout_ms,
                    )
                };
                if r == -1 && last_errno() == EINTR {
                    continue;
                }
                break r;
            };

            if num_events == -1 {
                return Err(NetdError::from_errno(last_errno()));
            }
            if num_events == 0 {
                continue;
            }

            let mut saw_hup = false;
            for idx in 0..process.poll_fds.len() {
                let pfd = process.poll_fds[idx];
                if (pfd.revents & POLLIN) != 0 {
                    loop {
                        let n = loop {
                            let r = unsafe {
                                read(pfd.fd, buf.as_mut_ptr().cast::<c_void>(), buf.len())
                            };
                            if r == -1 && last_errno() == EINTR {
                                continue;
                            }
                            break r;
                        };

                        if n == -1 {
                            let err = last_errno();
                            if err == EAGAIN {
                                break;
                            }
                            return Err(NetdError::from_errno(err));
                        }
                        if n == 0 {
                            break;
                        }

                        let chunk = String::from_utf8_lossy(&buf[..n as usize]);
                        if idx == IptablesProcess::STDOUT_IDX {
                            output.push_str(&chunk);
                            if let Some(rel_pos) = output[start_len..].find(PING) {
                                output.truncate(start_len + rel_pos);
                                received_ack = true;
                            }
                        } else {
                            process.err_buf.push_str(&chunk);
                        }
                    }
                }
                if (pfd.revents & POLLHUP) != 0 {
                    saw_hup = true;
                }
            }
            if saw_hup {
                process.stop();
                break;
            }
        }

        if !received_ack && !process.terminated.load(Ordering::Acquire) {
            // Kill the hung subprocess so future commands cannot observe stale output.
            process.stop();
            return Err(NetdError::TimedOut);
        }

        if !process.err_buf.is_empty() {
            eprintln!("netd: iptables-restore stderr: {}", process.err_buf.trim_end());
            process.err_buf.clear();
        }

        if received_ack {
            Ok(())
        } else {
            Err(NetdError::BrokenPipe)
        }
    }
}

impl Default for IptablesRestoreController {
    fn default() -> Self {
        Self::new()
    }
}

impl IptablesRestoreExecutor for IptablesRestoreController {
    fn execute(
        &self,
        target: IptablesTarget,
        command: &str,
        output: Option<&mut String>,
    ) -> NetdResult<()> {
        IptablesRestoreController::execute(self, target, command, output)
    }
}

// ---------------------------------------------------------------------------
// Top-level chain initialization & connmark hooks (Controllers.cpp)
// ---------------------------------------------------------------------------

/// Parses `iptables -S <parent_chain>` output for `-A <parent_chain> -j <child>` rules.
pub fn parse_existing_child_chains(output: &str, parent_chain: &str) -> BTreeSet<String> {
    let mut existing = BTreeSet::new();
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("-A")
            && parts.next() == Some(parent_chain)
            && parts.next() == Some("-j")
        {
            if let (Some(child), None) = (parts.next(), parts.next()) {
                existing.insert(child.to_string());
            }
        }
    }
    existing
}

/// Lists existing child chain jumps in `parent_chain` on a single protocol target (`V4` or `V6`).
pub fn find_existing_child_chains(
    ipt: &dyn IptablesRestoreExecutor,
    target: IptablesTarget,
    table: &str,
    parent_chain: &str,
) -> NetdResult<BTreeSet<String>> {
    if target == IptablesTarget::V4V6 {
        return Err(NetdError::InvalidArgument(
            "find_existing_child_chains requires V4 or V6",
        ));
    }
    let cmd = format!("*{table}\n-S {parent_chain}\nCOMMIT\n");
    let mut output = String::new();
    ipt.execute(target, &cmd, Some(&mut output))?;
    Ok(parse_existing_child_chains(&output, parent_chain))
}

/// Creates and links `child_chains` into `parent_chain` inside `table`
/// (exact Rust equivalent of `Controllers::createChildChains`).
pub fn create_child_chains(
    ipt: &dyn IptablesRestoreExecutor,
    target: IptablesTarget,
    table: &str,
    parent_chain: &str,
    child_chains: &[&str],
    exclusive: bool,
) -> NetdResult<()> {
    let mut cmd = format!("*{table}\n");
    let existing = if exclusive {
        let _ = writeln!(cmd, ":{parent_chain} -");
        let _ = writeln!(cmd, "-F {parent_chain}");
        BTreeSet::new()
    } else {
        find_existing_child_chains(ipt, target, table, parent_chain).unwrap_or_default()
    };

    for &child in child_chains {
        let _ = writeln!(cmd, ":{child} -");
        if !existing.contains(child) {
            let _ = writeln!(cmd, "-A {parent_chain} -j {child}");
        }
    }
    cmd.push_str("COMMIT\n");
    ipt.execute_no_output(target, &cmd)
}

/// Initializes all top-level netfilter child chains in exact AOSP `Controllers::initChildChains` order.
pub fn init_child_chains(ipt: &dyn IptablesRestoreExecutor) -> NetdResult<()> {
    create_child_chains(ipt, IptablesTarget::V4V6, "filter", "INPUT", FILTER_INPUT_CHAINS, true)?;
    create_child_chains(ipt, IptablesTarget::V4V6, "filter", "FORWARD", FILTER_FORWARD_CHAINS, true)?;
    create_child_chains(ipt, IptablesTarget::V4V6, "raw", "PREROUTING", RAW_PREROUTING_CHAINS, true)?;
    create_child_chains(ipt, IptablesTarget::V4V6, "mangle", "FORWARD", MANGLE_FORWARD_CHAINS, true)?;
    create_child_chains(ipt, IptablesTarget::V4V6, "mangle", "INPUT", MANGLE_INPUT_CHAINS, true)?;
    create_child_chains(ipt, IptablesTarget::V4V6, "mangle", "OUTPUT", MANGLE_OUTPUT_CHAINS, true)?;
    create_child_chains(ipt, IptablesTarget::V4, "nat", "PREROUTING", NAT_PREROUTING_CHAINS, true)?;
    create_child_chains(ipt, IptablesTarget::V4, "nat", "POSTROUTING", NAT_POSTROUTING_CHAINS, true)?;

    create_child_chains(ipt, IptablesTarget::V4, "filter", "OUTPUT", FILTER_OUTPUT_CHAINS, false)?;
    create_child_chains(ipt, IptablesTarget::V6, "filter", "OUTPUT", FILTER_OUTPUT_CHAINS, false)?;
    create_child_chains(ipt, IptablesTarget::V4, "mangle", "POSTROUTING", MANGLE_POSTROUTING_CHAINS, false)?;
    create_child_chains(ipt, IptablesTarget::V6, "mangle", "POSTROUTING", MANGLE_POSTROUTING_CHAINS, false)?;
    Ok(())
}

/// Installs the `connmark_mangle_INPUT` and `connmark_mangle_OUTPUT` rules storing the
/// low 20 bits (`0x000FFFFF`) of fwmark in connmark (`Controllers.cpp::setupConnmarkIptablesHooks`).
pub fn setup_connmark_iptables_hooks(ipt: &dyn IptablesRestoreExecutor) -> NetdResult<()> {
    ipt.execute_no_output(IptablesTarget::V4V6, CONNMARK_IPTABLES_SETUP_CMD)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_existing_child_chains_extracts_exact_jumps() {
        let sample = "\
-P OUTPUT ACCEPT
-A OUTPUT -j oem_out
-A OUTPUT -j fw_OUTPUT
-A OUTPUT -p tcp -j vendor_extra
-A INPUT -j bw_INPUT
";
        let chains = parse_existing_child_chains(sample, "OUTPUT");
        assert!(chains.contains("oem_out"));
        assert!(chains.contains("fw_OUTPUT"));
        assert!(!chains.contains("vendor_extra"));
        assert!(!chains.contains("bw_INPUT"));
    }
}
