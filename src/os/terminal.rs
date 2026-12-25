#![allow(unsafe_code)]

#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::{self, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
pub(crate) struct NoEchoGuard {
    file: File,
    original: libc::termios,
}

#[cfg(unix)]
impl NoEchoGuard {
    pub(crate) fn disable_echo(file: File) -> io::Result<Self> {
        let fd = file.as_raw_fd();
        if fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid terminal descriptor",
            ));
        }
        // SAFETY: `libc::termios` is a C POD struct whose all-zero state is valid before `tcgetattr`.
        let mut original = unsafe { std::mem::zeroed::<libc::termios>() };
        // SAFETY: `fd` is validated non-negative and `original` is a valid mutable out-pointer.
        if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut hidden = original;
        hidden.c_lflag &= !(libc::ECHO | libc::ECHONL);
        // SAFETY: `fd` is an open terminal fd and `hidden` is an initialized `termios` struct.
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &hidden) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { file, original })
    }

    pub(crate) fn wait_readable(&self, timeout: Duration) -> io::Result<bool> {
        wait_fd_readable(self.file.as_raw_fd(), timeout)
    }

    pub(crate) fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }
}

#[cfg(target_os = "linux")]
fn wait_fd_readable(fd: libc::c_int, timeout: Duration) -> io::Result<bool> {
    if fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid terminal descriptor",
        ));
    }
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let timeout_ms = if timeout.is_zero() {
        0
    } else {
        i32::try_from(timeout.as_millis().max(1)).unwrap_or(i32::MAX)
    };
    // SAFETY: `&mut pfd` points to a single initialized `libc::pollfd` entry.
    let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if ready < 0 {
        return Err(io::Error::last_os_error());
    }
    if (pfd.revents & libc::POLLNVAL) != 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    Ok(ready > 0 && (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn wait_fd_readable(fd: libc::c_int, timeout: Duration) -> io::Result<bool> {
    if fd < 0 || (fd as usize) >= libc::FD_SETSIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "terminal descriptor exceeds FD_SETSIZE",
        ));
    }
    // SAFETY: `libc::fd_set` is a C POD bitmask initialized via `FD_ZERO` below.
    let mut readable = unsafe { std::mem::zeroed::<libc::fd_set>() };
    // SAFETY: `fd` is bounds-checked to `0..libc::FD_SETSIZE` above.
    unsafe {
        libc::FD_ZERO(&mut readable);
        libc::FD_SET(fd, &mut readable);
    }
    let mut tv = libc::timeval {
        tv_sec: timeout.as_secs().min(i64::MAX as u64) as libc::time_t,
        tv_usec: timeout.subsec_micros() as libc::suseconds_t,
    };
    // SAFETY: `fd + 1 <= FD_SETSIZE`, `readable` and `tv` are valid pointers, and unused sets are null.
    let ready = unsafe {
        libc::select(
            fd + 1,
            &mut readable,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut tv,
        )
    };
    if ready < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ready > 0)
}

#[cfg(unix)]
impl Drop for NoEchoGuard {
    fn drop(&mut self) {
        // SAFETY: `self.file` is still open and `self.original` was populated by `tcgetattr`.
        unsafe {
            libc::tcsetattr(self.file.as_raw_fd(), libc::TCSAFLUSH, &self.original);
        }
        let _ = self.file.write_all(b"\n");
    }
}

#[cfg(unix)]
pub(crate) struct SignalGuard {
    previous: Vec<(i32, libc::sigaction)>,
}

#[cfg(unix)]
impl SignalGuard {
    pub(crate) fn install(signals: &[i32], handler: extern "C" fn(i32)) -> io::Result<Self> {
        let mut guard = Self {
            previous: Vec::with_capacity(signals.len()),
        };
        for &signal in signals {
            // SAFETY: `libc::sigaction` is a C POD struct whose zeroed state is valid before populating fields.
            let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
            // SAFETY: `prev` is a C POD out-parameter overwritten by `sigaction`.
            let mut prev = unsafe { std::mem::zeroed::<libc::sigaction>() };
            action.sa_sigaction = handler as *const () as usize;
            // SAFETY: `action.sa_mask` is a valid mutable `sigset_t` pointer.
            unsafe {
                libc::sigemptyset(&mut action.sa_mask);
            }
            // SAFETY: `action` holds an async-signal-safe `extern "C" fn(i32)` handler and `prev` is writable.
            if unsafe { libc::sigaction(signal, &action, &mut prev) } != 0 {
                return Err(io::Error::last_os_error());
            }
            guard.previous.push((signal, prev));
        }
        Ok(guard)
    }
}

#[cfg(unix)]
impl Drop for SignalGuard {
    fn drop(&mut self) {
        for (signal, prev) in self.previous.iter().rev() {
            // SAFETY: `prev` was populated by a prior successful `libc::sigaction` call for `*signal`.
            unsafe {
                libc::sigaction(*signal, prev, std::ptr::null_mut());
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::FromRawFd;

    #[test]
    fn wait_fd_readable_handles_timeout_ready_and_invalid_fd() {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-element `c_int` array out-parameter for `pipe`.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let read_fd = fds[0];
        // SAFETY: `fds[1]` is a freshly created owned write-end pipe descriptor.
        let mut writer = unsafe { File::from_raw_fd(fds[1]) };
        // SAFETY: `fds[0]` is a freshly created owned read-end pipe descriptor.
        let _reader = unsafe { File::from_raw_fd(read_fd) };

        assert!(
            !wait_fd_readable(read_fd, Duration::from_millis(15)).unwrap(),
            "empty pipe must time out cleanly without spinning"
        );
        writer.write_all(b"x").unwrap();
        assert!(
            wait_fd_readable(read_fd, Duration::from_millis(50)).unwrap(),
            "readable pipe must report ready"
        );
        assert!(
            wait_fd_readable(-1, Duration::from_millis(5)).is_err(),
            "negative descriptor must fail closed"
        );
    }
}
