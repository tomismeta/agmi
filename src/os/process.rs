#![allow(unsafe_code)]

#[cfg(unix)]
use std::io::{self, Read};
#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(unix)]
use std::process::{Child, Command, ExitStatus, Stdio};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(unix)]
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
pub(crate) fn set_nonblocking(fd: BorrowedFd<'_>) -> io::Result<()> {
    let raw = fd.as_raw_fd();
    // SAFETY: `raw` is a valid borrowed descriptor; `F_GETFL` takes no extra arguments.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a valid borrowed descriptor and `flags | O_NONBLOCK` is a valid `c_int` mask.
    if unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WaitExited {
    Running,
    Exited,
    LostOwnership,
}

#[cfg(unix)]
pub(crate) fn wait_exited_nowait(pid: u32) -> io::Result<WaitExited> {
    if pid == 0 || pid > i32::MAX as u32 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid pid"));
    }
    loop {
        // SAFETY: `libc::siginfo_t` is a C POD struct whose all-zero representation is valid.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a valid mutable out-pointer and `pid` is checked to fit `1..=i32::MAX`.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.raw_os_error() == Some(libc::ECHILD) {
                return Ok(WaitExited::LostOwnership);
            }
            return Err(err);
        }
        if info.si_signo != 0 {
            return Ok(WaitExited::Exited);
        }
        return Ok(WaitExited::Running);
    }
}

#[cfg(unix)]
pub(crate) fn kill_group(pgid: u32, signal: i32) -> io::Result<()> {
    if pgid <= 1 || pgid > i32::MAX as u32 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid pgid"));
    }
    // SAFETY: `pgid` is validated in `2..=i32::MAX`, so `-(pgid as pid_t)` cannot overflow,
    // equal `0`, or equal `-1` (which would broadcast to all reachable processes).
    if unsafe { libc::kill(-(pgid as libc::pid_t), signal) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn kill_process(pid: u32, signal: i32) -> io::Result<()> {
    if pid == 0 || pid > i32::MAX as u32 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid pid"));
    }
    // SAFETY: `pid` is validated in `1..=i32::MAX`, targeting a single positive PID.
    if unsafe { libc::kill(pid as libc::pid_t, signal) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(all(unix, test))]
pub(crate) fn process_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    // SAFETY: `pid` is validated in `1..=i32::MAX` and signal 0 only checks process existence.
    if unsafe { libc::kill(pid as libc::pid_t, 0) } == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(unix)]
pub(crate) fn configure_process_group(cmd: &mut Command) {
    cmd.process_group(0);
}

#[cfg(unix)]
pub(crate) fn configure_inherit_fd(cmd: &mut Command, fd: RawFd) {
    // SAFETY: Closure invokes only `fcntl(fd, F_SETFD, 0)` (async-signal-safe, no heap allocation).
    unsafe {
        cmd.pre_exec(move || crate::os::files::clear_cloexec(fd));
    }
}

/// Suppress core dumps in-process via `setrlimit(RLIMIT_CORE, 0)` without calling
/// `PR_SET_DUMPABLE=0` (which would break Linux same-user `/proc/<pid>` verification).
pub(crate) fn disable_core_dumps() {
    #[cfg(unix)]
    {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `zero` is a valid `libc::rlimit` passed by pointer to POSIX `setrlimit`.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } == 0 {
            return;
        }
        // Fallback for restricted containers/sandboxes that deny lowering `rlim_max`:
        // preserve the current hard limit while still zeroing the soft limit.
        // SAFETY: `libc::rlimit` is a plain C POD struct initialized by `getrlimit`.
        let mut current: libc::rlimit = unsafe { std::mem::zeroed() };
        // SAFETY: `current` is a valid mutable out-pointer for POSIX `getrlimit`.
        if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut current) } == 0 {
            current.rlim_cur = 0;
            // SAFETY: `current` is a valid `libc::rlimit` with `rlim_cur <= rlim_max`.
            let _ = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &current) };
        }
    }
}

/// Send a `systemd` `sd_notify(3)` datagram to `$NOTIFY_SOCKET` when present.
/// Supports both filesystem paths (`/run/...`) and Linux `@abstract` Unix sockets.
/// Best-effort and non-blocking: never blocks or panics if the socket is absent or unavailable.
pub(crate) fn sd_notify(state: &str) -> bool {
    #[cfg(unix)]
    {
        let Some(socket_spec) = std::env::var_os("NOTIFY_SOCKET") else {
            return false;
        };
        sd_notify_socket(&socket_spec, state)
    }
    #[cfg(not(unix))]
    {
        let _ = state;
        false
    }
}

#[cfg(unix)]
pub(crate) fn sd_notify_socket(socket_spec: &std::ffi::OsStr, state: &str) -> bool {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixDatagram;

    let raw = socket_spec.as_bytes();
    if state.is_empty() || raw.len() < 2 || raw.contains(&0) {
        return false;
    }
    let Ok(socket) = UnixDatagram::unbound() else {
        return false;
    };
    if socket
        .set_write_timeout(Some(Duration::from_millis(500)))
        .is_err()
    {
        return false;
    }
    match raw[0] {
        b'/' => socket
            .send_to(state.as_bytes(), std::path::Path::new(socket_spec))
            .is_ok_and(|sent| sent == state.len()),
        #[cfg(target_os = "linux")]
        b'@' => {
            use std::os::linux::net::SocketAddrExt;
            let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(&raw[1..]) else {
                return false;
            };
            socket
                .send_to_addr(state.as_bytes(), &addr)
                .is_ok_and(|sent| sent == state.len())
        }
        _ => false,
    }
}

#[cfg(unix)]
pub(crate) struct ProbeOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    #[cfg(test)]
    pub stdout_truncated: bool,
    #[cfg(test)]
    pub stderr_truncated: bool,
}

#[cfg(unix)]
#[derive(Debug)]
pub(crate) enum ProbeError {
    Spawn(io::Error),
    Setup(io::Error),
    Timeout,
    Cancelled,
    Truncated,
    Read(io::Error),
    Wait(io::Error),
}

#[cfg(unix)]
pub(crate) struct ProbeOptions {
    pub timeout: Duration,
    pub max_bytes: usize,
    pub capture_stderr: bool,
    pub fail_on_truncation: bool,
    pub cancel: Option<Arc<AtomicBool>>,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChildOwnership {
    Armed,
    SignaledUnreaped,
    Reaped,
    HandedOff,
    LostOwnership,
}

#[cfg(unix)]
trait ProbeOps {
    fn wait_exited(&self, pid: u32) -> io::Result<WaitExited>;
    fn kill_pgid(&self, pgid: u32, signal: i32) -> io::Result<()>;
    fn kill_child(&self, child: &mut Child) -> io::Result<()>;
    fn try_wait_child(&self, child: &mut Child) -> io::Result<Option<ExitStatus>>;
    fn spawn_reaper(&self, task: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()>;
}

#[cfg(unix)]
struct RealProbeOps;

#[cfg(unix)]
impl ProbeOps for RealProbeOps {
    fn wait_exited(&self, pid: u32) -> io::Result<WaitExited> {
        wait_exited_nowait(pid)
    }

    fn kill_pgid(&self, pgid: u32, signal: i32) -> io::Result<()> {
        kill_group(pgid, signal)
    }

    fn kill_child(&self, child: &mut Child) -> io::Result<()> {
        child.kill()
    }

    fn try_wait_child(&self, child: &mut Child) -> io::Result<Option<ExitStatus>> {
        child.try_wait()
    }

    fn spawn_reaper(&self, task: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
        std::thread::Builder::new()
            .name("agmi-probe-reaper".into())
            .spawn(task)
            .map(|_| ())
    }
}

#[cfg(unix)]
enum ReapAttempt {
    Reaped,
    LostOwnership,
    StillRunning,
    Error,
}

#[cfg(unix)]
static PROBE_CHILDREN: ProbeChildren = ProbeChildren::new(256);

#[cfg(unix)]
struct ProbeChildren {
    available: AtomicUsize,
    retained: Mutex<Vec<TrackedChild>>,
}

#[cfg(unix)]
struct ChildSlot(&'static AtomicUsize);

#[cfg(unix)]
impl Drop for ChildSlot {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(unix)]
struct TrackedChild {
    process: Child,
    _slot: ChildSlot,
}

#[cfg(unix)]
impl ProbeChildren {
    const fn new(limit: usize) -> Self {
        Self {
            available: AtomicUsize::new(limit),
            retained: Mutex::new(Vec::new()),
        }
    }

    fn spawn(&'static self, cmd: &mut Command) -> io::Result<TrackedChild> {
        self.drain_retained(None);
        self.available
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "probe child limit reached"))?;
        let slot = ChildSlot(&self.available);
        Ok(TrackedChild {
            process: cmd.spawn()?,
            _slot: slot,
        })
    }

    fn drain_retained(&self, incoming: Option<TrackedChild>) {
        let mut guard = self.retained.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(child) = incoming {
            guard.push(child);
        }
        guard.retain_mut(|child| match child.process.try_wait() {
            Ok(Some(_)) => false,
            Ok(None) => true,
            Err(err) => err.raw_os_error() != Some(libc::ECHILD),
        });
    }
}

#[cfg(unix)]
fn reap_blocking_child(mut child: TrackedChild) {
    loop {
        match child.process.wait() {
            Ok(_) => break,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.raw_os_error() == Some(libc::ECHILD) => break,
            Err(_) => {
                PROBE_CHILDREN.drain_retained(Some(child));
                break;
            }
        }
    }
}

#[cfg(unix)]
fn poll_reap_until<O: ProbeOps>(ops: &O, child: &mut Child, deadline: Instant) -> ReapAttempt {
    let mut eintr_retries = 0_u8;
    loop {
        match ops.try_wait_child(child) {
            Ok(Some(_)) => return ReapAttempt::Reaped,
            Ok(None) => {
                if Instant::now() >= deadline {
                    return ReapAttempt::StillRunning;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                if Instant::now() >= deadline && eintr_retries >= 4 {
                    return ReapAttempt::StillRunning;
                }
                eintr_retries = eintr_retries.saturating_add(1);
                continue;
            }
            Err(err) if err.raw_os_error() == Some(libc::ECHILD) => {
                return ReapAttempt::LostOwnership;
            }
            Err(_) => {
                return ReapAttempt::Error;
            }
        }
    }
}

#[cfg(unix)]
struct ProbeChild {
    child: Option<TrackedChild>,
    pgid: u32,
    ownership: ChildOwnership,
}

#[cfg(unix)]
impl ProbeChild {
    fn spawn(mut cmd: Command, capture_stderr: bool) -> Result<Self, ProbeError> {
        configure_process_group(&mut cmd);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(if capture_stderr {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        let child = PROBE_CHILDREN.spawn(&mut cmd).map_err(ProbeError::Spawn)?;
        let pgid = child.process.id();
        Ok(Self {
            child: Some(child),
            pgid,
            ownership: ChildOwnership::Armed,
        })
    }

    fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.as_mut().and_then(|c| c.process.stdout.take())
    }

    fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.child.as_mut().and_then(|c| c.process.stderr.take())
    }

    fn mark_lost_ownership(&mut self) {
        self.ownership = ChildOwnership::LostOwnership;
        self.child = None;
    }

    fn leader_exited(&mut self) -> io::Result<bool> {
        match self.ownership {
            ChildOwnership::Reaped | ChildOwnership::HandedOff => return Ok(true),
            ChildOwnership::LostOwnership => {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
            ChildOwnership::Armed | ChildOwnership::SignaledUnreaped => {}
        }
        match wait_exited_nowait(self.pgid)? {
            WaitExited::Running => Ok(false),
            WaitExited::Exited => Ok(true),
            WaitExited::LostOwnership => {
                self.mark_lost_ownership();
                Err(io::Error::from_raw_os_error(libc::ECHILD))
            }
        }
    }

    fn reap_exited(&mut self) -> io::Result<ExitStatus> {
        if self.ownership == ChildOwnership::LostOwnership {
            return Err(io::Error::from_raw_os_error(libc::ECHILD));
        }
        let Some(mut child) = self.child.take() else {
            return Err(io::Error::from_raw_os_error(libc::ECHILD));
        };
        let res = loop {
            match child.process.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => break child.process.wait(),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => break Err(err),
            }
        };
        match res {
            Ok(status) => {
                self.ownership = ChildOwnership::Reaped;
                Ok(status)
            }
            Err(err) => {
                if err.raw_os_error() == Some(libc::ECHILD) {
                    self.mark_lost_ownership();
                } else {
                    self.child = Some(child);
                }
                Err(err)
            }
        }
    }

    fn terminate_and_reap(&mut self) {
        self.terminate_and_reap_with(
            &RealProbeOps,
            Duration::from_millis(250),
            Duration::from_millis(50),
            false,
        );
    }

    fn terminate_and_reap_with<O: ProbeOps>(
        &mut self,
        ops: &O,
        reap_timeout: Duration,
        fallback_timeout: Duration,
        dropping: bool,
    ) {
        PROBE_CHILDREN.drain_retained(None);
        let mut child = match self.ownership {
            ChildOwnership::Reaped | ChildOwnership::HandedOff | ChildOwnership::LostOwnership => {
                return;
            }
            ChildOwnership::Armed => {
                if matches!(ops.wait_exited(self.pgid), Ok(WaitExited::LostOwnership)) {
                    self.mark_lost_ownership();
                    return;
                }
                let Some(mut child) = self.child.take() else {
                    self.ownership = ChildOwnership::Reaped;
                    return;
                };
                if self.pgid > 0 && self.pgid <= i32::MAX as u32 {
                    let _ = ops.kill_pgid(self.pgid, libc::SIGKILL);
                }
                let _ = ops.kill_child(&mut child.process);
                self.ownership = ChildOwnership::SignaledUnreaped;
                child
            }
            ChildOwnership::SignaledUnreaped => {
                let Some(child) = self.child.take() else {
                    return;
                };
                child
            }
        };

        match poll_reap_until(ops, &mut child.process, Instant::now() + reap_timeout) {
            ReapAttempt::Reaped => {
                self.ownership = ChildOwnership::Reaped;
                return;
            }
            ReapAttempt::LostOwnership => {
                self.mark_lost_ownership();
                return;
            }
            ReapAttempt::Error => {
                if dropping {
                    PROBE_CHILDREN.drain_retained(Some(child));
                    self.ownership = ChildOwnership::HandedOff;
                } else {
                    self.child = Some(child);
                }
                return;
            }
            ReapAttempt::StillRunning => {}
        }

        let handoff = Arc::new(Mutex::new(Some(child)));
        let worker_slot = Arc::clone(&handoff);
        let task: Box<dyn FnOnce() + Send + 'static> = Box::new(move || {
            let child = worker_slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(c) = child {
                reap_blocking_child(c);
            }
        });
        if ops.spawn_reaper(task).is_ok() {
            self.ownership = ChildOwnership::HandedOff;
            return;
        }
        let Some(mut child) = handoff.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            self.ownership = ChildOwnership::HandedOff;
            return;
        };
        match poll_reap_until(ops, &mut child.process, Instant::now() + fallback_timeout) {
            ReapAttempt::Reaped => {
                self.ownership = ChildOwnership::Reaped;
            }
            ReapAttempt::LostOwnership => {
                self.mark_lost_ownership();
            }
            ReapAttempt::StillRunning | ReapAttempt::Error => {
                if dropping {
                    PROBE_CHILDREN.drain_retained(Some(child));
                    self.ownership = ChildOwnership::HandedOff;
                } else {
                    self.child = Some(child);
                }
            }
        }
    }
}

#[cfg(unix)]
impl Drop for ProbeChild {
    fn drop(&mut self) {
        let (reap_timeout, fallback_timeout) = if self.ownership == ChildOwnership::SignaledUnreaped
        {
            (Duration::ZERO, Duration::ZERO)
        } else {
            (Duration::from_millis(250), Duration::from_millis(50))
        };
        self.terminate_and_reap_with(&RealProbeOps, reap_timeout, fallback_timeout, true);
    }
}

#[cfg(all(unix, test))]
type SetupHook = Box<dyn for<'a> FnMut(BorrowedFd<'a>, u32) -> io::Result<()>>;

#[cfg(all(unix, test))]
thread_local! {
    static TEST_SETUP_HOOK: std::cell::RefCell<Option<SetupHook>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(unix, test))]
fn configure_probe_fd(fd: BorrowedFd<'_>, pgid: u32) -> io::Result<()> {
    let hook_result = TEST_SETUP_HOOK.with(|slot| {
        let mut guard = slot.borrow_mut();
        guard.as_mut().map(|hook| hook(fd, pgid))
    });
    if let Some(res) = hook_result {
        return res;
    }
    set_nonblocking(fd)
}

#[cfg(all(unix, not(test)))]
fn configure_probe_fd(fd: BorrowedFd<'_>, _pgid: u32) -> io::Result<()> {
    set_nonblocking(fd)
}

#[cfg(all(unix, test))]
pub(crate) fn reap_pid_raw_for_test(pid: u32) -> io::Result<()> {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `status` is a valid mutable out-pointer and `pid` is a child owned by the test.
        let rc = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(());
    }
}

#[cfg(unix)]
fn is_cancelled(cancel: &Option<Arc<AtomicBool>>) -> bool {
    cancel
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Acquire))
}

#[cfg(unix)]
pub(crate) fn run_bounded_probe(
    cmd: Command,
    opts: ProbeOptions,
) -> Result<ProbeOutput, ProbeError> {
    if is_cancelled(&opts.cancel) {
        return Err(ProbeError::Cancelled);
    }
    let mut probe = ProbeChild::spawn(cmd, opts.capture_stderr)?;
    let mut stdout_pipe = probe
        .take_stdout()
        .ok_or_else(|| ProbeError::Setup(io::Error::other("missing child stdout")))?;
    if let Err(err) = configure_probe_fd(stdout_pipe.as_fd(), probe.pgid) {
        drop(stdout_pipe);
        probe.terminate_and_reap();
        return Err(ProbeError::Setup(err));
    }
    let mut stderr_pipe = if opts.capture_stderr {
        let pipe = probe
            .take_stderr()
            .ok_or_else(|| ProbeError::Setup(io::Error::other("missing child stderr")))?;
        if let Err(err) = configure_probe_fd(pipe.as_fd(), probe.pgid) {
            drop(pipe);
            drop(stdout_pipe);
            probe.terminate_and_reap();
            return Err(ProbeError::Setup(err));
        }
        Some(pipe)
    } else {
        None
    };

    let deadline = Instant::now() + opts.timeout;
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    #[cfg(test)]
    let mut stdout_truncated = false;
    #[cfg(test)]
    let mut stderr_truncated = false;
    let mut total_bytes: usize = 0;
    let mut stdout_open = true;
    let mut stderr_open = stderr_pipe.is_some();
    let mut leader_exited = false;
    let mut chunk = [0_u8; 4096];

    loop {
        if is_cancelled(&opts.cancel) {
            drop(stdout_pipe);
            drop(stderr_pipe);
            probe.terminate_and_reap();
            return Err(ProbeError::Cancelled);
        }

        if stdout_open {
            loop {
                if is_cancelled(&opts.cancel) {
                    drop(stdout_pipe);
                    drop(stderr_pipe);
                    probe.terminate_and_reap();
                    return Err(ProbeError::Cancelled);
                }
                if Instant::now() >= deadline {
                    break;
                }
                match stdout_pipe.read(&mut chunk) {
                    Ok(0) => {
                        stdout_open = false;
                        break;
                    }
                    Ok(n) => {
                        let remaining = opts.max_bytes.saturating_sub(total_bytes);
                        if n > remaining {
                            if opts.fail_on_truncation {
                                drop(stdout_pipe);
                                drop(stderr_pipe);
                                probe.terminate_and_reap();
                                return Err(ProbeError::Truncated);
                            }
                            if remaining > 0 {
                                stdout_buf.extend_from_slice(&chunk[..remaining]);
                                total_bytes = opts.max_bytes;
                            }
                            #[cfg(test)]
                            {
                                stdout_truncated = true;
                            }
                        } else {
                            stdout_buf.extend_from_slice(&chunk[..n]);
                            total_bytes = total_bytes.checked_add(n).unwrap_or(opts.max_bytes);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        drop(stdout_pipe);
                        drop(stderr_pipe);
                        probe.terminate_and_reap();
                        return Err(ProbeError::Read(err));
                    }
                }
            }
        }

        if stderr_open && let Some(pipe) = &mut stderr_pipe {
            loop {
                if is_cancelled(&opts.cancel) {
                    drop(stdout_pipe);
                    drop(stderr_pipe);
                    probe.terminate_and_reap();
                    return Err(ProbeError::Cancelled);
                }
                if Instant::now() >= deadline {
                    break;
                }
                match pipe.read(&mut chunk) {
                    Ok(0) => {
                        stderr_open = false;
                        break;
                    }
                    Ok(n) => {
                        let remaining = opts.max_bytes.saturating_sub(total_bytes);
                        if n > remaining {
                            if opts.fail_on_truncation {
                                drop(stdout_pipe);
                                drop(stderr_pipe);
                                probe.terminate_and_reap();
                                return Err(ProbeError::Truncated);
                            }
                            if remaining > 0 {
                                stderr_buf.extend_from_slice(&chunk[..remaining]);
                                total_bytes = opts.max_bytes;
                            }
                            #[cfg(test)]
                            {
                                stderr_truncated = true;
                            }
                        } else {
                            stderr_buf.extend_from_slice(&chunk[..n]);
                            total_bytes = total_bytes.checked_add(n).unwrap_or(opts.max_bytes);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        drop(stdout_pipe);
                        drop(stderr_pipe);
                        probe.terminate_and_reap();
                        return Err(ProbeError::Read(err));
                    }
                }
            }
        }

        if !leader_exited {
            match probe.leader_exited() {
                Ok(exited) => leader_exited = exited,
                Err(err) => {
                    drop(stdout_pipe);
                    drop(stderr_pipe);
                    probe.terminate_and_reap();
                    return Err(ProbeError::Wait(err));
                }
            }
        }

        if !stdout_open && !stderr_open && leader_exited {
            drop(stdout_pipe);
            drop(stderr_pipe);
            let status = probe.reap_exited().map_err(ProbeError::Wait)?;
            return Ok(ProbeOutput {
                status,
                stdout: stdout_buf,
                stderr: stderr_buf,
                #[cfg(test)]
                stdout_truncated,
                #[cfg(test)]
                stderr_truncated,
            });
        }

        let now = Instant::now();
        if now >= deadline {
            drop(stdout_pipe);
            drop(stderr_pipe);
            probe.terminate_and_reap();
            return Err(ProbeError::Timeout);
        }

        let slice_ms = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(25))
            .as_millis()
            .clamp(1, i32::MAX as u128) as i32;

        let mut pfds = [
            libc::pollfd {
                fd: -1,
                events: 0,
                revents: 0,
            },
            libc::pollfd {
                fd: -1,
                events: 0,
                revents: 0,
            },
        ];
        let mut nfds = 0_usize;
        if stdout_open {
            pfds[nfds] = libc::pollfd {
                fd: stdout_pipe.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if stderr_open && let Some(pipe) = &stderr_pipe {
            pfds[nfds] = libc::pollfd {
                fd: pipe.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }

        if nfds > 0 {
            // SAFETY: `pfds` holds at least `nfds` initialized `pollfd` entries (`nfds <= 2`).
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, slice_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                drop(stdout_pipe);
                drop(stderr_pipe);
                probe.terminate_and_reap();
                return Err(ProbeError::Read(err));
            }
            for pfd in &pfds[..nfds] {
                if (pfd.revents & libc::POLLNVAL) != 0 {
                    drop(stdout_pipe);
                    drop(stderr_pipe);
                    probe.terminate_and_reap();
                    return Err(ProbeError::Read(io::Error::from_raw_os_error(libc::EBADF)));
                }
            }
        } else {
            std::thread::sleep(Duration::from_millis(slice_ms.min(10) as u64));
        }
    }
}

#[cfg(all(unix, test))]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]);
        cmd
    }

    fn base_opts(timeout: Duration, max_bytes: usize) -> ProbeOptions {
        ProbeOptions {
            timeout,
            max_bytes,
            capture_stderr: false,
            fail_on_truncation: false,
            cancel: None,
        }
    }

    #[test]
    fn retained_child_limit_refuses_spawn_until_reaped() {
        static CHILDREN: ProbeChildren = ProbeChildren::new(1);
        let mut child = CHILDREN
            .spawn(sh("read line").stdin(Stdio::piped()))
            .unwrap();
        let pid = child.process.id();
        let input = child.process.stdin.take().unwrap();
        CHILDREN.drain_retained(Some(child));
        let refused = CHILDREN.spawn(&mut sh("exit 0"));
        drop(input);
        let deadline = Instant::now() + Duration::from_secs(2);
        while wait_exited_nowait(pid).unwrap() == WaitExited::Running && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut next = CHILDREN.spawn(&mut sh("exit 0")).unwrap();
        assert!(next.process.wait().unwrap().success());
        assert_eq!(wait_exited_nowait(pid).unwrap(), WaitExited::LostOwnership);
        assert!(matches!(refused, Err(err) if err.kind() == io::ErrorKind::WouldBlock));
    }

    #[test]
    fn retained_child_drain_reaps_after_lock_contention() {
        static CHILDREN: ProbeChildren = ProbeChildren::new(1);
        let child = CHILDREN.spawn(&mut sh("exit 0")).unwrap();
        let pid = child.process.id();
        let deadline = Instant::now() + Duration::from_secs(2);
        while wait_exited_nowait(pid).unwrap() == WaitExited::Running && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let guard = CHILDREN.retained.lock().unwrap();
        let (started, ready) = std::sync::mpsc::sync_channel(0);
        let drain = std::thread::spawn(move || {
            started.send(()).unwrap();
            CHILDREN.drain_retained(Some(child));
        });
        ready.recv().unwrap();
        drop(guard);
        drain.join().unwrap();
        assert_eq!(wait_exited_nowait(pid).unwrap(), WaitExited::LostOwnership);
    }

    #[test]
    fn leader_exit_with_inherited_idle_pipe_times_out_and_kills_grandchild() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("grandchild.pid");
        let script = format!(
            "printf 'yes\\n'; (sleep 30) & echo $! > '{}'; exit 0",
            pid_file.display()
        );
        let started = Instant::now();
        let err = run_bounded_probe(sh(&script), base_opts(Duration::from_millis(200), 1024))
            .err()
            .expect("must timeout");
        assert!(matches!(err, ProbeError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(2));
        if let Ok(raw) = std::fs::read_to_string(&pid_file)
            && let Ok(gpid) = raw.trim().parse::<u32>()
        {
            let wait_until = Instant::now() + Duration::from_secs(1);
            while process_alive(gpid) && Instant::now() < wait_until {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(!process_alive(gpid));
        }
    }

    #[test]
    fn pipe_eof_while_leader_remains_alive_respects_timeout_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("leader.pid");
        let script = format!(
            "echo $$ > '{}'; printf 'done'; exec 1>&- 2>&-; sleep 30",
            pid_file.display()
        );
        let started = Instant::now();
        let err = run_bounded_probe(
            sh(&script),
            ProbeOptions {
                timeout: Duration::from_millis(200),
                max_bytes: 1024,
                capture_stderr: true,
                fail_on_truncation: false,
                cancel: None,
            },
        )
        .err()
        .expect("must timeout");
        assert!(matches!(err, ProbeError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(2));
        let pid: u32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(!process_alive(pid));
    }

    #[test]
    fn continuous_output_flood_times_out_and_cleans_up() {
        let started = Instant::now();
        let err = run_bounded_probe(
            sh("while true; do printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\\n'; done"),
            base_opts(Duration::from_millis(200), 1024),
        )
        .err()
        .expect("must timeout");
        assert!(matches!(err, ProbeError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn exact_byte_limit_plus_minus_one_truncate_and_fail_modes() {
        let exact = run_bounded_probe(
            sh("printf '12345678'"),
            ProbeOptions {
                timeout: Duration::from_secs(2),
                max_bytes: 8,
                capture_stderr: false,
                fail_on_truncation: true,
                cancel: None,
            },
        )
        .unwrap();
        assert_eq!(exact.stdout, b"12345678");
        assert!(!exact.stdout_truncated);
        assert!(exact.status.success());

        let under = run_bounded_probe(
            sh("printf '1234567'"),
            ProbeOptions {
                timeout: Duration::from_secs(2),
                max_bytes: 8,
                capture_stderr: false,
                fail_on_truncation: true,
                cancel: None,
            },
        )
        .unwrap();
        assert_eq!(under.stdout, b"1234567");
        assert!(!under.stdout_truncated);

        let over_fail = run_bounded_probe(
            sh("printf '123456789'"),
            ProbeOptions {
                timeout: Duration::from_secs(2),
                max_bytes: 8,
                capture_stderr: false,
                fail_on_truncation: true,
                cancel: None,
            },
        )
        .err()
        .expect("must reject overflow");
        assert!(matches!(over_fail, ProbeError::Truncated));

        let over_trunc = run_bounded_probe(
            sh("printf '123456789'"),
            ProbeOptions {
                timeout: Duration::from_secs(2),
                max_bytes: 8,
                capture_stderr: false,
                fail_on_truncation: false,
                cancel: None,
            },
        )
        .unwrap();
        assert_eq!(over_trunc.stdout, b"12345678");
        assert!(over_trunc.stdout_truncated);
        assert!(!over_trunc.stderr_truncated);

        let stderr_trunc = run_bounded_probe(
            sh("printf '123456789' >&2"),
            ProbeOptions {
                timeout: Duration::from_secs(2),
                max_bytes: 8,
                capture_stderr: true,
                fail_on_truncation: false,
                cancel: None,
            },
        )
        .unwrap();
        assert_eq!(stderr_trunc.stderr, b"12345678");
        assert!(stderr_trunc.stderr_truncated);
        assert!(!stderr_trunc.stdout_truncated);

        let combined = run_bounded_probe(
            sh("printf '1234'; printf '56789' >&2"),
            ProbeOptions {
                timeout: Duration::from_secs(2),
                max_bytes: 8,
                capture_stderr: true,
                fail_on_truncation: true,
                cancel: None,
            },
        )
        .err()
        .expect("combined stdout+stderr overflow must fail");
        assert!(matches!(combined, ProbeError::Truncated));
    }

    #[test]
    fn cancellation_stops_running_child_and_pre_spawn_cancel_skips_spawn() {
        let pre = Arc::new(AtomicBool::new(true));
        let err = run_bounded_probe(
            sh("exit 0"),
            ProbeOptions {
                timeout: Duration::from_secs(2),
                max_bytes: 1024,
                capture_stderr: false,
                fail_on_truncation: false,
                cancel: Some(pre),
            },
        )
        .err()
        .expect("pre-cancelled");
        assert!(matches!(err, ProbeError::Cancelled));

        let flag = Arc::new(AtomicBool::new(false));
        let flag_clone = Arc::clone(&flag);
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("cancel.pid");
        let script = format!("echo $$ > '{}'; sleep 30", pid_file.display());
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            flag_clone.store(true, Ordering::Release);
        });
        let started = Instant::now();
        let err = run_bounded_probe(
            sh(&script),
            ProbeOptions {
                timeout: Duration::from_secs(5),
                max_bytes: 1024,
                capture_stderr: false,
                fail_on_truncation: false,
                cancel: Some(flag),
            },
        )
        .err()
        .expect("cancelled");
        trigger.join().unwrap();
        assert!(matches!(err, ProbeError::Cancelled));
        assert!(started.elapsed() < Duration::from_secs(2));
        if let Ok(raw) = std::fs::read_to_string(&pid_file)
            && let Ok(pid) = raw.trim().parse::<u32>()
        {
            assert!(!process_alive(pid));
        }
    }

    #[test]
    fn spawn_failure_and_nonzero_exit_status_are_preserved() {
        let spawn_err = run_bounded_probe(
            Command::new("/nonexistent/agmi-probe-binary"),
            base_opts(Duration::from_secs(2), 1024),
        )
        .err()
        .expect("must fail spawn");
        assert!(matches!(spawn_err, ProbeError::Spawn(_)));

        let out = run_bounded_probe(
            sh("printf 'err' >&2; exit 42"),
            ProbeOptions {
                timeout: Duration::from_secs(2),
                max_bytes: 1024,
                capture_stderr: true,
                fail_on_truncation: false,
                cancel: None,
            },
        )
        .unwrap();
        assert_eq!(out.status.code(), Some(42));
        assert_eq!(out.stderr, b"err");
    }

    #[test]
    fn echild_permanently_disarms_and_reaped_leader_never_kills_group() {
        let mut probe = ProbeChild::spawn(sh("exit 0"), false).unwrap();
        let pid = probe.pgid;
        let deadline = Instant::now() + Duration::from_secs(2);
        while !probe.leader_exited().unwrap() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(probe.ownership, ChildOwnership::Armed);
        let status = probe.reap_exited().unwrap();
        assert!(status.success());
        assert_eq!(probe.ownership, ChildOwnership::Reaped);
        assert!(probe.child.is_none());
        assert_eq!(wait_exited_nowait(pid).unwrap(), WaitExited::LostOwnership);

        let mut probe2 = ProbeChild::spawn(sh("exit 0"), false).unwrap();
        let _ = probe2.child.as_mut().unwrap().process.wait();
        let err2 = probe2.leader_exited().unwrap_err();
        assert_eq!(err2.raw_os_error(), Some(libc::ECHILD));
        assert_eq!(probe2.ownership, ChildOwnership::LostOwnership);
        assert!(probe2.child.is_none());
        probe2.terminate_and_reap();
        assert_eq!(probe2.ownership, ChildOwnership::LostOwnership);
    }

    #[test]
    fn set_nonblocking_preserves_existing_file_flags() {
        let mut probe = ProbeChild::spawn(sh("printf 'ok'"), false).unwrap();
        let pipe = probe.take_stdout().unwrap();
        // SAFETY: `pipe` is an open stdout pipe fd owned by this test.
        let before = unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL) };
        assert!(before >= 0);
        set_nonblocking(pipe.as_fd()).unwrap();
        // SAFETY: `pipe` is still open and owned by this test.
        let after = unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(after, before | libc::O_NONBLOCK);
        drop(pipe);
        probe.terminate_and_reap();
    }

    #[test]
    fn drop_cleans_up_unreaped_child_group() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("drop.pid");
        let script = format!("echo $$ > '{}'; sleep 30", pid_file.display());
        let probe = ProbeChild::spawn(sh(&script), false).unwrap();
        let pid = probe.pgid;
        let deadline = Instant::now() + Duration::from_secs(2);
        while !pid_file.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(probe);
        assert!(!process_alive(pid));
    }

    #[test]
    fn child_ignoring_sigterm_outliving_timeout_is_killed_and_reaped() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("term.pid");
        let script = format!("trap '' TERM; echo $$ > '{}'; sleep 30", pid_file.display());
        let started = Instant::now();
        let err = run_bounded_probe(sh(&script), base_opts(Duration::from_millis(200), 1024))
            .err()
            .expect("must timeout");
        assert!(matches!(err, ProbeError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(2));
        if let Ok(raw) = std::fs::read_to_string(&pid_file)
            && let Ok(pid) = raw.trim().parse::<u32>()
        {
            assert!(!process_alive(pid));
        }
    }

    #[test]
    fn signal_terminated_child_reports_unknown_exit_code() {
        let out =
            run_bounded_probe(sh("kill -9 $$"), base_opts(Duration::from_secs(2), 1024)).unwrap();
        assert!(!out.status.success());
        assert_eq!(out.status.code(), None);
    }

    struct SetupHookGuard;

    impl SetupHookGuard {
        fn install<F>(hook: F) -> Self
        where
            F: for<'a> FnMut(BorrowedFd<'a>, u32) -> io::Result<()> + 'static,
        {
            TEST_SETUP_HOOK.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(hook));
            });
            Self
        }
    }

    impl Drop for SetupHookGuard {
        fn drop(&mut self) {
            TEST_SETUP_HOOK.with(|slot| {
                if let Ok(mut guard) = slot.try_borrow_mut() {
                    guard.take();
                }
            });
        }
    }

    #[test]
    fn error_after_spawn_terminates_and_reaps_child_group() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("setup_err.pid");
        let gpid_file = dir.path().join("setup_err_grandchild.pid");
        let script = format!(
            "echo $$ > '{p}.tmp' && mv '{p}.tmp' '{p}'; (sleep 30) & echo $! > '{g}.tmp' && mv '{g}.tmp' '{g}'; sleep 30",
            p = pid_file.display(),
            g = gpid_file.display(),
        );
        let observed_pid = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let observed_pid_hook = Arc::clone(&observed_pid);
        let pid_file_hook = pid_file.clone();
        let gpid_file_hook = gpid_file.clone();
        let _guard = SetupHookGuard::install(move |fd: BorrowedFd<'_>, pgid: u32| {
            // SAFETY: `fd` is a valid borrowed child stdout pipe fd during setup.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
            assert!(flags >= 0);
            observed_pid_hook.store(pgid, Ordering::SeqCst);
            let deadline = Instant::now() + Duration::from_secs(2);
            while (!pid_file_hook.exists() || !gpid_file_hook.exists()) && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(io::Error::from_raw_os_error(libc::EIO))
        });
        let err = run_bounded_probe(sh(&script), base_opts(Duration::from_secs(2), 1024))
            .err()
            .expect("stdout setup error must fail");
        drop(_guard);
        assert!(matches!(err, ProbeError::Setup(e) if e.raw_os_error() == Some(libc::EIO)));
        let pid = observed_pid.load(Ordering::SeqCst);
        assert!(pid > 0);
        let file_pid: u32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(pid, file_pid);
        assert!(!process_alive(pid));
        assert_eq!(wait_exited_nowait(pid).unwrap(), WaitExited::LostOwnership);
        if let Ok(raw) = std::fs::read_to_string(&gpid_file)
            && let Ok(gpid) = raw.trim().parse::<u32>()
        {
            let deadline = Instant::now() + Duration::from_secs(1);
            while process_alive(gpid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(!process_alive(gpid));
        }

        let pid_file2 = dir.path().join("setup_stderr_err.pid");
        let script2 = format!(
            "echo $$ > '{p}.tmp' && mv '{p}.tmp' '{p}'; sleep 30",
            p = pid_file2.display(),
        );
        let observed_pid2 = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let observed_pid2_hook = Arc::clone(&observed_pid2);
        let pid_file2_hook = pid_file2.clone();
        let mut calls = 0_u8;
        let _guard2 = SetupHookGuard::install(move |fd: BorrowedFd<'_>, pgid: u32| {
            calls += 1;
            if calls == 1 {
                return set_nonblocking(fd);
            }
            // SAFETY: `fd` is a valid borrowed child stderr pipe fd during setup.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
            assert!(flags >= 0);
            observed_pid2_hook.store(pgid, Ordering::SeqCst);
            let deadline = Instant::now() + Duration::from_secs(2);
            while !pid_file2_hook.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(io::Error::from_raw_os_error(libc::EIO))
        });
        let err2 = run_bounded_probe(
            sh(&script2),
            ProbeOptions {
                timeout: Duration::from_secs(2),
                max_bytes: 1024,
                capture_stderr: true,
                fail_on_truncation: false,
                cancel: None,
            },
        )
        .err()
        .expect("stderr setup error must fail");
        assert!(matches!(err2, ProbeError::Setup(e) if e.raw_os_error() == Some(libc::EIO)));
        let pid2 = observed_pid2.load(Ordering::SeqCst);
        assert!(pid2 > 0);
        assert!(!process_alive(pid2));
        assert_eq!(wait_exited_nowait(pid2).unwrap(), WaitExited::LostOwnership);
    }

    #[test]
    fn independently_reaped_uncached_child_attempts_zero_numeric_signals_after_echild() {
        struct RecordingOps {
            group_kills: std::sync::atomic::AtomicUsize,
            child_kills: std::sync::atomic::AtomicUsize,
        }

        impl ProbeOps for RecordingOps {
            fn wait_exited(&self, pid: u32) -> io::Result<WaitExited> {
                wait_exited_nowait(pid)
            }

            fn kill_pgid(&self, pgid: u32, signal: i32) -> io::Result<()> {
                self.group_kills.fetch_add(1, Ordering::SeqCst);
                kill_group(pgid, signal)
            }

            fn kill_child(&self, child: &mut Child) -> io::Result<()> {
                self.child_kills.fetch_add(1, Ordering::SeqCst);
                child.kill()
            }

            fn try_wait_child(&self, child: &mut Child) -> io::Result<Option<ExitStatus>> {
                child.try_wait()
            }

            fn spawn_reaper(&self, task: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
                RealProbeOps.spawn_reaper(task)
            }
        }

        let mut probe = ProbeChild::spawn(sh("exit 0"), false).unwrap();
        let pid = probe.pgid;
        reap_pid_raw_for_test(pid).unwrap();
        assert!(probe.child.is_some());
        assert_eq!(wait_exited_nowait(pid).unwrap(), WaitExited::LostOwnership);
        let ops = RecordingOps {
            group_kills: std::sync::atomic::AtomicUsize::new(0),
            child_kills: std::sync::atomic::AtomicUsize::new(0),
        };
        probe.terminate_and_reap_with(
            &ops,
            Duration::from_millis(50),
            Duration::from_millis(50),
            false,
        );
        assert_eq!(probe.ownership, ChildOwnership::LostOwnership);
        assert!(probe.child.is_none());
        assert_eq!(ops.group_kills.load(Ordering::SeqCst), 0);
        assert_eq!(ops.child_kills.load(Ordering::SeqCst), 0);
        probe.terminate_and_reap_with(
            &ops,
            Duration::from_millis(50),
            Duration::from_millis(50),
            true,
        );
        assert_eq!(ops.group_kills.load(Ordering::SeqCst), 0);
        assert_eq!(ops.child_kills.load(Ordering::SeqCst), 0);
        drop(probe);

        let mut probe2 = ProbeChild::spawn(sh("exit 0"), false).unwrap();
        let pid2 = probe2.pgid;
        reap_pid_raw_for_test(pid2).unwrap();
        assert!(probe2.child.is_some());
        let err = probe2.leader_exited().unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ECHILD));
        assert_eq!(probe2.ownership, ChildOwnership::LostOwnership);
        assert!(probe2.child.is_none());
        let ops2 = RecordingOps {
            group_kills: std::sync::atomic::AtomicUsize::new(0),
            child_kills: std::sync::atomic::AtomicUsize::new(0),
        };
        probe2.terminate_and_reap_with(
            &ops2,
            Duration::from_millis(50),
            Duration::from_millis(50),
            false,
        );
        probe2.terminate_and_reap_with(
            &ops2,
            Duration::from_millis(50),
            Duration::from_millis(50),
            true,
        );
        assert_eq!(ops2.group_kills.load(Ordering::SeqCst), 0);
        assert_eq!(ops2.child_kills.load(Ordering::SeqCst), 0);
        drop(probe2);
    }

    #[test]
    fn interrupted_wait_retries_and_rejected_reaper_retains_and_reaps_child() {
        struct FaultyWaitOps {
            eintr_left: std::sync::atomic::AtomicUsize,
            none_left: std::sync::atomic::AtomicUsize,
            fatal_errno: std::sync::atomic::AtomicI32,
            try_wait_calls: std::sync::atomic::AtomicUsize,
            reaper_attempts: std::sync::atomic::AtomicUsize,
            reject_reaper: bool,
        }

        impl ProbeOps for FaultyWaitOps {
            fn wait_exited(&self, pid: u32) -> io::Result<WaitExited> {
                wait_exited_nowait(pid)
            }

            fn kill_pgid(&self, pgid: u32, signal: i32) -> io::Result<()> {
                kill_group(pgid, signal)
            }

            fn kill_child(&self, child: &mut Child) -> io::Result<()> {
                child.kill()
            }

            fn try_wait_child(&self, child: &mut Child) -> io::Result<Option<ExitStatus>> {
                self.try_wait_calls.fetch_add(1, Ordering::SeqCst);
                let fatal = self.fatal_errno.load(Ordering::SeqCst);
                if fatal != 0 {
                    return Err(io::Error::from_raw_os_error(fatal));
                }
                let eintr = self.eintr_left.load(Ordering::SeqCst);
                if eintr > 0 {
                    self.eintr_left.fetch_sub(1, Ordering::SeqCst);
                    return Err(io::Error::from_raw_os_error(libc::EINTR));
                }
                let none = self.none_left.load(Ordering::SeqCst);
                if none > 0 {
                    self.none_left.fetch_sub(1, Ordering::SeqCst);
                    return Ok(None);
                }
                child.try_wait()
            }

            fn spawn_reaper(&self, task: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
                self.reaper_attempts.fetch_add(1, Ordering::SeqCst);
                if self.reject_reaper {
                    drop(task);
                    return Err(io::Error::from_raw_os_error(libc::EAGAIN));
                }
                RealProbeOps.spawn_reaper(task)
            }
        }

        let mut eintr_probe = ProbeChild::spawn(sh("exit 0"), false).unwrap();
        let eintr_pid = eintr_probe.pgid;
        let deadline = Instant::now() + Duration::from_secs(2);
        while !eintr_probe.leader_exited().unwrap() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let eintr_ops = FaultyWaitOps {
            eintr_left: std::sync::atomic::AtomicUsize::new(2),
            none_left: std::sync::atomic::AtomicUsize::new(0),
            fatal_errno: std::sync::atomic::AtomicI32::new(0),
            try_wait_calls: std::sync::atomic::AtomicUsize::new(0),
            reaper_attempts: std::sync::atomic::AtomicUsize::new(0),
            reject_reaper: true,
        };
        eintr_probe.terminate_and_reap_with(
            &eintr_ops,
            Duration::from_millis(250),
            Duration::from_millis(50),
            false,
        );
        assert_eq!(eintr_ops.eintr_left.load(Ordering::SeqCst), 0);
        assert!(eintr_ops.try_wait_calls.load(Ordering::SeqCst) >= 3);
        assert_eq!(eintr_ops.reaper_attempts.load(Ordering::SeqCst), 0);
        assert_eq!(eintr_probe.ownership, ChildOwnership::Reaped);
        assert!(eintr_probe.child.is_none());
        assert_eq!(
            wait_exited_nowait(eintr_pid).unwrap(),
            WaitExited::LostOwnership
        );

        let mut err_probe = ProbeChild::spawn(sh("sleep 30"), false).unwrap();
        let err_pid = err_probe.pgid;
        let err_ops = FaultyWaitOps {
            eintr_left: std::sync::atomic::AtomicUsize::new(0),
            none_left: std::sync::atomic::AtomicUsize::new(0),
            fatal_errno: std::sync::atomic::AtomicI32::new(libc::EINVAL),
            try_wait_calls: std::sync::atomic::AtomicUsize::new(0),
            reaper_attempts: std::sync::atomic::AtomicUsize::new(0),
            reject_reaper: true,
        };
        err_probe.terminate_and_reap_with(
            &err_ops,
            Duration::from_millis(50),
            Duration::from_millis(50),
            false,
        );
        assert_eq!(err_probe.ownership, ChildOwnership::SignaledUnreaped);
        assert!(err_probe.child.is_some());
        err_probe.terminate_and_reap_with(
            &RealProbeOps,
            Duration::from_secs(2),
            Duration::from_millis(50),
            false,
        );
        assert_eq!(err_probe.ownership, ChildOwnership::Reaped);
        assert!(err_probe.child.is_none());
        assert_eq!(
            wait_exited_nowait(err_pid).unwrap(),
            WaitExited::LostOwnership
        );

        let mut retained_probe = ProbeChild::spawn(sh("sleep 30"), false).unwrap();
        let retained_pid = retained_probe.pgid;
        let retained_ops = FaultyWaitOps {
            eintr_left: std::sync::atomic::AtomicUsize::new(0),
            none_left: std::sync::atomic::AtomicUsize::new(10_000),
            fatal_errno: std::sync::atomic::AtomicI32::new(0),
            try_wait_calls: std::sync::atomic::AtomicUsize::new(0),
            reaper_attempts: std::sync::atomic::AtomicUsize::new(0),
            reject_reaper: true,
        };
        retained_probe.terminate_and_reap_with(
            &retained_ops,
            Duration::from_millis(10),
            Duration::from_millis(10),
            false,
        );
        assert_eq!(retained_ops.reaper_attempts.load(Ordering::SeqCst), 1);
        assert_eq!(retained_probe.ownership, ChildOwnership::SignaledUnreaped);
        assert!(retained_probe.child.is_some());
        retained_ops.none_left.store(0, Ordering::SeqCst);
        retained_probe.terminate_and_reap_with(
            &retained_ops,
            Duration::from_secs(2),
            Duration::from_millis(50),
            false,
        );
        assert_eq!(retained_probe.ownership, ChildOwnership::Reaped);
        assert!(retained_probe.child.is_none());
        assert_eq!(
            wait_exited_nowait(retained_pid).unwrap(),
            WaitExited::LostOwnership
        );

        let mut fallback_probe = ProbeChild::spawn(sh("exit 0"), false).unwrap();
        let fallback_pid = fallback_probe.pgid;
        let deadline = Instant::now() + Duration::from_secs(2);
        while !fallback_probe.leader_exited().unwrap() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let fallback_ops = FaultyWaitOps {
            eintr_left: std::sync::atomic::AtomicUsize::new(0),
            none_left: std::sync::atomic::AtomicUsize::new(1),
            fatal_errno: std::sync::atomic::AtomicI32::new(0),
            try_wait_calls: std::sync::atomic::AtomicUsize::new(0),
            reaper_attempts: std::sync::atomic::AtomicUsize::new(0),
            reject_reaper: true,
        };
        fallback_probe.terminate_and_reap_with(
            &fallback_ops,
            Duration::ZERO,
            Duration::from_secs(2),
            false,
        );
        assert_eq!(fallback_ops.reaper_attempts.load(Ordering::SeqCst), 1);
        assert_eq!(fallback_probe.ownership, ChildOwnership::Reaped);
        assert!(fallback_probe.child.is_none());
        assert_eq!(
            wait_exited_nowait(fallback_pid).unwrap(),
            WaitExited::LostOwnership
        );

        let mut drop_probe = ProbeChild::spawn(sh("sleep 30"), false).unwrap();
        let drop_pid = drop_probe.pgid;
        let drop_ops = FaultyWaitOps {
            eintr_left: std::sync::atomic::AtomicUsize::new(0),
            none_left: std::sync::atomic::AtomicUsize::new(10_000),
            fatal_errno: std::sync::atomic::AtomicI32::new(0),
            try_wait_calls: std::sync::atomic::AtomicUsize::new(0),
            reaper_attempts: std::sync::atomic::AtomicUsize::new(0),
            reject_reaper: true,
        };
        drop_probe.terminate_and_reap_with(
            &drop_ops,
            Duration::from_millis(10),
            Duration::from_millis(10),
            true,
        );
        assert_eq!(drop_ops.reaper_attempts.load(Ordering::SeqCst), 1);
        assert_eq!(drop_probe.ownership, ChildOwnership::HandedOff);
        assert!(drop_probe.child.is_none());
        let deadline = Instant::now() + Duration::from_secs(2);
        while wait_exited_nowait(drop_pid).unwrap() != WaitExited::LostOwnership
            && Instant::now() < deadline
        {
            PROBE_CHILDREN.drain_retained(None);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            wait_exited_nowait(drop_pid).unwrap(),
            WaitExited::LostOwnership
        );
    }

    #[test]
    fn eintr_during_poll_is_retried_cleanly() {
        extern "C" fn noop(_: libc::c_int) {}
        let _sig = crate::os::terminal::SignalGuard::install(&[libc::SIGUSR1], noop).unwrap();
        // SAFETY: `pthread_self` has no preconditions and returns the current live thread handle.
        let target = unsafe { libc::pthread_self() } as usize;
        let kicker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            // SAFETY: The parent thread remains alive until `kicker.join()` below, and `SIGUSR1` has a noop handler installed.
            unsafe {
                libc::pthread_kill(target as libc::pthread_t, libc::SIGUSR1);
            }
        });
        let out = run_bounded_probe(
            sh("sleep 0.15; printf 'after-eintr'"),
            base_opts(Duration::from_secs(2), 1024),
        )
        .unwrap();
        kicker.join().unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"after-eintr");
    }

    #[test]
    fn sd_notify_sends_datagram_to_filesystem_socket_and_ignores_invalid_specs() {
        use std::ffi::OsStr;
        use std::os::unix::net::UnixDatagram;

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("notify.sock");
        let listener = UnixDatagram::bind(&sock_path).unwrap();
        listener
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        assert!(sd_notify_socket(sock_path.as_os_str(), "READY=1"));
        let mut buf = [0u8; 64];
        let n = listener.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");

        assert!(sd_notify_socket(sock_path.as_os_str(), "STOPPING=1"));
        let n = listener.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"STOPPING=1");

        // Relative, empty, or NUL-containing socket paths must return false without panicking.
        assert!(!sd_notify_socket(OsStr::new(""), "READY=1"));
        assert!(!sd_notify_socket(OsStr::new("relative.sock"), "READY=1"));
        assert!(!sd_notify_socket(
            OsStr::new("/nonexistent/agmi-notify.sock"),
            "READY=1"
        ));
        assert!(!sd_notify_socket(sock_path.as_os_str(), ""));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sd_notify_sends_datagram_to_linux_abstract_socket() {
        use std::ffi::OsString;
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixDatagram};

        let name = format!("agmi-test-notify-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let listener = UnixDatagram::bind_addr(&addr).unwrap();
        listener
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let spec = OsString::from(format!("@{name}"));
        assert!(sd_notify_socket(&spec, "READY=1"));
        let mut buf = [0u8; 64];
        let n = listener.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
    }

    #[test]
    fn disable_core_dumps_zeroes_rlimit_core_soft_limit() {
        disable_core_dumps();
        // SAFETY: `libc::rlimit` is a plain C POD struct populated by POSIX `getrlimit`.
        let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
        // SAFETY: `limit` is a valid mutable out-pointer for POSIX `getrlimit`.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) };
        assert_eq!(rc, 0);
        assert_eq!(limit.rlim_cur, 0);
    }
}
