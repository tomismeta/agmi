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
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
pub(crate) fn set_nonblocking(fd: BorrowedFd<'_>) -> io::Result<()> {
    let raw = fd.as_raw_fd();
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn wait_exited_nowait(pid: u32) -> io::Result<bool> {
    if pid == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid pid"));
    }
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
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
            return Err(err);
        }
        return Ok(info.si_signo != 0);
    }
}

#[cfg(unix)]
pub(crate) fn kill_group(pgid: u32, signal: i32) -> io::Result<()> {
    if pgid == 0 || pgid > i32::MAX as u32 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid pgid"));
    }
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
    if unsafe { libc::kill(pid as libc::pid_t, signal) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
#[allow(dead_code)]
pub(crate) fn process_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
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
    unsafe {
        cmd.pre_exec(move || crate::os::files::clear_cloexec(fd));
    }
}

#[cfg(unix)]
#[allow(dead_code)]
pub(crate) struct ProbeOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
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
struct ProbeChild {
    child: Option<Child>,
    pgid: u32,
    armed: bool,
    reaped: bool,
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
        let child = cmd.spawn().map_err(ProbeError::Spawn)?;
        let pgid = child.id();
        Ok(Self {
            child: Some(child),
            pgid,
            armed: pgid > 0 && pgid <= i32::MAX as u32,
            reaped: false,
        })
    }

    fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.as_mut().and_then(|c| c.stdout.take())
    }

    fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.child.as_mut().and_then(|c| c.stderr.take())
    }

    fn leader_exited(&mut self) -> io::Result<bool> {
        if self.reaped {
            return Ok(true);
        }
        match wait_exited_nowait(self.pgid) {
            Ok(exited) => Ok(exited),
            Err(err) => {
                if err.raw_os_error() == Some(libc::ECHILD) {
                    self.armed = false;
                }
                Err(err)
            }
        }
    }

    fn reap_exited(&mut self) -> io::Result<ExitStatus> {
        self.armed = false;
        let Some(mut child) = self.child.take() else {
            return Err(io::Error::from_raw_os_error(libc::ECHILD));
        };
        let status = match child.try_wait()? {
            Some(status) => status,
            None => child.wait()?,
        };
        self.reaped = true;
        Ok(status)
    }

    fn terminate_and_reap(&mut self) {
        if self.reaped {
            return;
        }
        if self.armed {
            let group_present = match wait_exited_nowait(self.pgid) {
                Ok(_) => true,
                Err(err) if err.raw_os_error() == Some(libc::ECHILD) => false,
                Err(_) => true,
            };
            self.armed = false;
            if group_present {
                let _ = kill_group(self.pgid, libc::SIGKILL);
            }
        }
        let Some(mut child) = self.child.take() else {
            self.reaped = true;
            return;
        };
        let _ = child.kill();
        let reap_deadline = Instant::now() + Duration::from_millis(250);
        loop {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => {
                    self.reaped = true;
                    return;
                }
                Ok(None) => {
                    if Instant::now() >= reap_deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
        self.reaped = true;
        let _ = std::thread::Builder::new()
            .name("agmi-probe-reaper".into())
            .spawn(move || {
                let _ = child.wait();
            });
    }
}

#[cfg(unix)]
impl Drop for ProbeChild {
    fn drop(&mut self) {
        self.terminate_and_reap();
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
    if let Err(err) = set_nonblocking(stdout_pipe.as_fd()) {
        drop(stdout_pipe);
        probe.terminate_and_reap();
        return Err(ProbeError::Setup(err));
    }
    let mut stderr_pipe = if opts.capture_stderr {
        let pipe = probe
            .take_stderr()
            .ok_or_else(|| ProbeError::Setup(io::Error::other("missing child stderr")))?;
        if let Err(err) = set_nonblocking(pipe.as_fd()) {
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
    let mut stdout_truncated = false;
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
                            stdout_truncated = true;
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
                            stderr_truncated = true;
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
                stdout_truncated,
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
        assert!(probe.armed);
        let status = probe.reap_exited().unwrap();
        assert!(status.success());
        assert!(!probe.armed);
        assert!(probe.reaped);
        let err = wait_exited_nowait(pid).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ECHILD));

        let mut probe2 = ProbeChild::spawn(sh("exit 0"), false).unwrap();
        let _ = probe2.child.as_mut().unwrap().wait();
        let err2 = probe2.leader_exited().unwrap_err();
        assert_eq!(err2.raw_os_error(), Some(libc::ECHILD));
        assert!(!probe2.armed);
        probe2.terminate_and_reap();
        assert!(probe2.reaped);
    }

    #[test]
    fn set_nonblocking_preserves_existing_file_flags() {
        let mut probe = ProbeChild::spawn(sh("printf 'ok'"), false).unwrap();
        let pipe = probe.take_stdout().unwrap();
        let before = unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL) };
        assert!(before >= 0);
        set_nonblocking(pipe.as_fd()).unwrap();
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

    #[test]
    fn error_after_spawn_terminates_and_reaps_child_group() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("setup_err.pid");
        let script = format!("echo $$ > '{}'; sleep 30", pid_file.display());
        let mut probe = ProbeChild::spawn(sh(&script), false).unwrap();
        let pid = probe.pgid;
        let deadline = Instant::now() + Duration::from_secs(2);
        while !pid_file.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let invalid_fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(99_999) };
        assert!(set_nonblocking(invalid_fd).is_err());
        probe.terminate_and_reap();
        assert!(probe.reaped);
        assert!(!probe.armed);
        assert!(!process_alive(pid));
    }

    #[test]
    fn eintr_during_poll_is_retried_cleanly() {
        extern "C" fn noop(_: libc::c_int) {}
        let _sig = crate::os::terminal::SignalGuard::install(&[libc::SIGUSR1], noop).unwrap();
        let target = unsafe { libc::pthread_self() } as usize;
        let kicker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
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
}
