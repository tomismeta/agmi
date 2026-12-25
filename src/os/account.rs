#![allow(unsafe_code)]

#[cfg(unix)]
use std::ffi::{CStr, CString, OsStr};
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::path::{Path, PathBuf};

#[cfg(unix)]
pub(crate) fn euid() -> u32 {
    // SAFETY: `geteuid` takes no pointers and has no preconditions or failure modes.
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
pub(crate) fn account_home_for_uid(uid: u32) -> io::Result<PathBuf> {
    let mut cap = 16_384_usize;
    loop {
        let mut buf = vec![0_u8; cap];
        let mut record = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut result = std::ptr::null_mut();
        // SAFETY: `record`, `buf` (with its exact byte length), and `result` are valid
        // writable pointers for the duration of the `getpwuid_r` call.
        let rc = unsafe {
            libc::getpwuid_r(
                uid as libc::uid_t,
                record.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE {
            if cap >= 1_048_576 {
                return Err(io::Error::from_raw_os_error(libc::ERANGE));
            }
            cap *= 2;
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        if result.is_null() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "account not found"));
        }
        // SAFETY: `getpwuid_r` returned 0 with non-null `result`, initializing `record`.
        let record = unsafe { record.assume_init() };
        if record.pw_dir.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "account has no home directory",
            ));
        }
        // SAFETY: `record.pw_dir` is non-null and points to a NUL-terminated string stored
        // inside the still-live `buf` populated by `getpwuid_r`.
        let bytes = unsafe { CStr::from_ptr(record.pw_dir) }.to_bytes();
        return Ok(PathBuf::from(OsStr::from_bytes(bytes)));
    }
}

#[cfg(unix)]
pub(crate) fn is_executable(path: &Path) -> bool {
    CString::new(path.as_os_str().as_bytes()).is_ok_and(|cstr| {
        // SAFETY: `cstr` is a valid NUL-terminated path string for the call duration.
        unsafe { libc::access(cstr.as_ptr(), libc::X_OK) == 0 }
    })
}

#[cfg(unix)]
pub(crate) fn available_bytes(path: &Path) -> io::Result<u64> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in path"))?;
    let mut info = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `cpath` is a NUL-terminated path and `info` is a valid out-pointer for `statvfs`.
    if unsafe { libc::statvfs(cpath.as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `statvfs` returned 0, so `info` is fully initialized.
    let info = unsafe { info.assume_init() };
    let bytes = (info.f_bavail as u128).saturating_mul(info.f_frsize as u128);
    Ok(bytes.min(u64::MAX as u128) as u64)
}

#[cfg(unix)]
pub(crate) fn fill_entropy(buf: &mut [u8]) -> io::Result<()> {
    #[cfg(not(target_env = "musl"))]
    use libc::getentropy;
    #[cfg(target_env = "musl")]
    unsafe extern "C" {
        fn getentropy(buffer: *mut libc::c_void, length: libc::size_t) -> libc::c_int;
    }
    for chunk in buf.chunks_mut(256) {
        // SAFETY: `chunk` is a valid mutable slice of <= 256 bytes (POSIX `getentropy` limit).
        if unsafe { getentropy(chunk.as_mut_ptr().cast(), chunk.len()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(all(unix, test))]
mod tests {
    use super::*;

    #[test]
    fn account_primitives_succeed_for_current_user() {
        let uid = euid();
        let home = account_home_for_uid(uid).unwrap();
        assert!(home.is_absolute());
        assert!(available_bytes(&home).unwrap() > 0);
        let mut entropy = [0_u8; 32];
        fill_entropy(&mut entropy).unwrap();
        assert!(entropy.iter().any(|&b| b != 0));
    }
}
