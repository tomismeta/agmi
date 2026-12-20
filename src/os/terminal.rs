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
        let mut original = unsafe { std::mem::zeroed::<libc::termios>() };
        if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut hidden = original;
        hidden.c_lflag &= !(libc::ECHO | libc::ECHONL);
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &hidden) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { file, original })
    }

    pub(crate) fn wait_readable(&self, timeout: Duration) -> io::Result<bool> {
        let fd = self.file.as_raw_fd();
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
        let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if ready < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(ready > 0 && (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0)
    }

    pub(crate) fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }
}

#[cfg(unix)]
impl Drop for NoEchoGuard {
    fn drop(&mut self) {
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
            let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
            let mut prev = unsafe { std::mem::zeroed::<libc::sigaction>() };
            action.sa_sigaction = handler as *const () as usize;
            unsafe {
                libc::sigemptyset(&mut action.sa_mask);
            }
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
            unsafe {
                libc::sigaction(*signal, prev, std::ptr::null_mut());
            }
        }
    }
}
